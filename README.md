# tripwire

**tripwire** is a real-time fraud decisioning engine. Analysts write rules in a small, type-checked language (`distinct(card.id, txn.merchant_id, 10m) >= 4 and txn.amount < 10`). The engine scores each transaction in about a millisecond against exact sliding-window velocity features stored in PostgreSQL, and every decision comes with the concrete values that triggered it. Before a rule change goes live, the backtester replays real traffic through the same pipeline and shows the effect on fraud recall, false positives and dollars blocked. Analysts work a lease-based review queue. Their verdicts and chargebacks come back as labels, which drive per-rule precision and recall.

The live console at `/` shows KPIs, decisions with explanations, the analyst queue, per-rule precision/recall and a ruleset editor wired to validate → backtest → publish.

## Features

- **Rule language built from scratch.** It has a hand-written lexer, a Pratt parser, a static type checker and a tree-walking evaluator. Nothing runs through `eval`.
  - Errors point at the exact characters with compiler-style carets and offer "did you mean" hints. All errors in a ruleset are reported at once.
  - Velocity functions (`count`, `sum`, `avg`, `distinct`) are checked statically: the entity must be a field reference and the window must be a duration literal of at most 30 days.
- **Three-valued (Kleene) logic for missing data.** `not (ip.country in ["US"])` does not fire when there is no IP. A rule fires only when its condition is exactly `true`.
- **Explainable decisions.** Each fired rule records the value of every field and feature it actually read, for example `count(card.id, 1h)=11, ip.country="VN"`.
- **Exact sliding windows.** Windows are `(ts − w, ts]` in event time and include the current transaction. Every feature for an entity is computed in one indexed `FILTER` query.
- **Race-proof velocity.** Transaction-scoped advisory locks per entity, taken in sorted order, stop parallel card-testing bots from slipping past a threshold together.
- **Actions and scoring.** Rules can `block`, `review`, add `score` or `allow` (an allow-list override). Scores add up against review and block thresholds, so several weak signals can combine into a decision.
- **Shadow rules.** A rule can be trialled on live traffic: it is evaluated and recorded but never changes the outcome.
- **Versioned, immutable rulesets.** Activation is an atomic pointer swap with an audit trail.
- **Backtester.**
  - It replays all stored traffic, not just labelled transactions, because velocity depends on all of it.
  - It warms up for the longest window before scoring.
  - It compares candidate and baseline on the same feature store and reports per-rule precision, recall and sole-rule catches, plus the transactions whose decision would change.
- **Analyst case queue.** Analysts claim cases with `FOR UPDATE SKIP LOCKED`, so no case is ever handed out twice. Claims are 15-minute leases that return to the queue when they expire.
- **Label precedence.** Chargebacks are ground truth, and an analyst label never overwrites one.
- **Idempotent scoring.** Retrying the same `txn_id` returns the stored decision without counting the transaction twice. Reusing a `txn_id` with a different payload returns `409`.
- **Live dashboard.** It shows KPIs, decisions with explanations, the queue, rule performance and a ruleset editor with validate, backtest and publish.
- **Deterministic traffic simulator.** It produces labelled card testing, account takeover, account farms and legitimate travellers who trigger geo false positives.

## Architecture

```mermaid
flowchart LR
    C[Payment service] -- POST /v1/decisions --> API[FastAPI]
    subgraph Scoring transaction
        API --> L[advisory locks<br/>txn_id + entities]
        L --> R[record feature_events]
        R --> F[batched window query<br/>per entity]
        F --> E[DSL evaluator<br/>Kleene logic + facts]
        E --> K[combine: actions,<br/>scores, thresholds, allow]
    end
    K --> D[(decisions)]
    K -- review --> Q[(cases)]
    Q -- SKIP LOCKED claim --> A[Analyst console]
    A -- verdict --> LB[(labels)]
    CB[Chargeback feed] -- POST /v1/labels --> LB
    LB --> S[rule stats<br/>precision / recall]
    D --> BT[Backtester<br/>in-memory store, same pipeline]
    RS[(rulesets<br/>immutable versions)] --> E
    RS --> BT
```

| Module | Responsibility |
|---|---|
| `tripwire/dsl/` | lexer → Pratt parser → type checker (extracts `VelocitySpec`s) → evaluator |
| `tripwire/rules.py` | ruleset models, compilation, decision combination |
| `tripwire/engine.py` | the single record → features → evaluate pipeline used by live scoring and the backtester |
| `tripwire/features.py` / `pg_features.py` | in-memory and PostgreSQL feature stores with identical semantics |
| `tripwire/backtest.py` | warm-up-aware paired replay and metrics |
| `tripwire/service.py` | transactions, idempotency, cases, labels, stats |
| `tripwire/api.py` | HTTP API and dashboard |
| `tripwire/simulate.py` | labelled synthetic traffic |

## Tech stack

Python 3.13, FastAPI, Pydantic v2, psycopg 3 with psycopg-pool, PostgreSQL 16/17, vanilla JS dashboard, pytest, ruff, mypy, GitHub Actions and Docker Compose. There are no external API keys and no ML services, so everything runs offline.

## Quick start

With Docker:

```bash
docker compose up --build -d                       # Postgres + API on :8000
docker compose --profile demo run --rm simulator   # ~1.2k labelled transactions
open http://localhost:8000
```

Without Docker (needs a local PostgreSQL):

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
createdb tripwire        # or: psql -c "create database tripwire"
set -a && . ./.env.example && set +a   # DATABASE_URL etc.; edit to match your Postgres
tripwire &               # migrates, seeds and activates the default ruleset
tripwire-simulate --users 200 --hours 6
```

On first start the server applies migrations, seeds the bundled ruleset (`tripwire/default_ruleset.json`) and activates it.

### Example: score a transaction

```bash
curl -s localhost:8000/v1/decisions -H 'content-type: application/json' -d '{
  "txn_id": "demo_1", "timestamp": "2026-12-31T09:00:00-05:00",
  "amount": "900.00", "currency": "CAD", "merchant_id": "m_elec_1", "mcc": "5732", "channel": "web",
  "card": {"id": "card_1", "country": "CA", "bin": "411111"},
  "account": {"id": "acct_1", "age_days": 1, "email_domain": "gmail.com"},
  "device": {"id": "dev_1"}, "ip": {"address": "203.0.113.9", "country": "RO"}
}'
```

The response looks like this (trimmed):

```json
{
  "action": "review", "score": 60, "ruleset_version": 1,
  "reasons": ["score 60 >= review threshold 50"],
  "rules": [
    {"id": "new_account_high_value", "score": 35, "facts": {"account.age_days": 1, "txn.amount": 900.0}},
    {"id": "geo_mismatch", "score": 25, "facts": {"txn.channel": "web", "ip.country": "RO", "card.country": "CA"}}
  ],
  "features": {"count(card.id,3600s)": 1.0, "distinct(card.id,txn.merchant_id,600s)": 1.0}
}
```

### Example: backtest a rule before shipping it

With the simulated traffic loaded, take the active ruleset, add a takeover rule and replay:

```python
import httpx

c = httpx.Client(base_url="http://localhost:8000")
d = c.get("/v1/rulesets/1").json()["definition"]
d["rules"].append(
    {
        "id": "new_device_foreign_high_value",
        "action": "review",
        "score": 50,
        "when": "count(device.id, 30d) <= 4 and ip.country != card.country and txn.amount >= 500",
    }
)
r = c.post("/v1/backtest", json={"definition": d}).json()
```

Run against the bundled simulator traffic, this produced:

| metric | active v1 | candidate |
|---|---|---|
| fraud caught (block + review) recall | 53.3% | **80.0%** |
| block precision | 100% | 100% |
| review rate | 0.9% | 3.0% |
| legit review rate (labelled legit) | 0.74% | 0.74% |
| changed decisions | | 24 × allow→review |

If the numbers look good, publish it with `POST /v1/rulesets {"definition": d, "activate": true}`, or use **Publish & activate** in the dashboard.

## Rule language

```text
expr     := expr or expr | expr and expr | not expr
          | sum (== != < <= > >=) sum | sum [not] in list
sum      := sum (+|-) term | term ;  term := term (*|/) unary ;  unary := -unary | primary
primary  := number | "string" | true | false | 10m | 24h | 7d | [lit, ...]
          | field.path | func(args) | ( expr )
```

| Function | Meaning |
|---|---|
| `count(entity, window)` | events for this entity in `(ts − window, ts]` |
| `sum(entity, window)` / `avg(entity, window)` | of `txn.amount`, exact decimal |
| `distinct(entity, field, window)` | distinct values of `field` for this entity |
| `exists(field)`, `coalesce(x, default)` | missing-data handling |
| `lower`, `upper`, `abs`, `min`, `max`, `contains`, `starts_with`, `ends_with` | helpers |

Fields are listed at `GET /v1/schema`, for example `txn.amount`, `txn.mcc`, `txn.hour`, `card.country`, `account.age_days`, `device.id` and `ip.country`. `device` and `ip` are optional and evaluate to unknown when absent. `POST /v1/rulesets/validate` with `{"rule": "..."}` returns diagnostics shaped like this:

```text
unknown field 'txn.ammount'
  count(card.id, 1h) > 3 and txn.ammount > 5
                             ^^^^^^^^^^^
  hint: did you mean 'txn.amount'?
```

## API

| Method & path | Purpose |
|---|---|
| `POST /v1/decisions` | score a transaction (idempotent on `txn_id`; `Idempotent-Replayed` header) |
| `GET /v1/decisions[?action=]`, `GET /v1/decisions/{txn_id}` | decisions with explanations and labels |
| `POST /v1/rulesets`, `GET /v1/rulesets[/{v}]`, `POST /v1/rulesets/{v}/activate` | versioned rulesets |
| `POST /v1/rulesets/validate` | compile a rule or ruleset and return diagnostics and required features |
| `POST /v1/backtest`, `POST /v1/rulesets/{v}/backtest` | replay traffic for a draft or stored version vs the active one |
| `POST /v1/cases/claim`, `POST /v1/cases/{id}/resolve`, `GET /v1/cases` | analyst queue |
| `POST /v1/labels` | chargeback, customer or analyst labels |
| `GET /v1/stats/rules` | live per-rule hits, precision, recall and latency percentiles |
| `POST /v1/maintenance/prune` | delete feature events older than the 30-day maximum window |

OpenAPI docs are at `/docs`. Set `TRIPWIRE_API_KEY` to require an `X-API-Key` header.

## Testing

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy
pytest -q    # 82 tests
```

- **Unit tests (65)** cover the lexer, parser precedence and errors, type errors, Kleene truth tables, window boundaries, out-of-order inserts, decimal rounding, decision combination, shadow and allow semantics, runtime-error isolation, backtest warm-up, order independence and paired diffs.
- **Integration tests (17)** run against real PostgreSQL, selected with `TRIPWIRE_TEST_DATABASE_URL` (defaults to a local `tripwire_test` database, see `tests/integration/conftest.py`). They are skipped when the database is unreachable. They cover:
  - the full HTTP flow, idempotency and conflicts, case leases, label precedence, ruleset lifecycle, stats, backtest endpoints and auth
  - **concurrency:** 12 parallel requests for one card with identical timestamps see exactly counts 1…12, and 16 parallel claims receive 10 distinct cases
  - **parity:** the PostgreSQL and in-memory stores produce identical features and decisions on generated traffic, which is what makes backtests trustworthy

CI (`.github/workflows/ci.yml`) runs install, ruff, mypy, a compile step and the full suite against a Postgres service container.

## Design decisions and trade-offs

- **A DSL instead of Python or JSON-logic.** Rules are written by analysts, so they have to be safe to run (no `eval`), statically checkable before deploy, and able to explain themselves. Velocity functions are part of the grammar, so the checker knows every feature a ruleset needs. That allows features to be computed in one batched query per entity instead of one lazy query per rule.
- **Kleene logic.** Two-valued logic with `null → false` makes `not (x in list)` fire on missing data, a common source of false positives. Kleene logic costs a few extra branches in the evaluator.
- **Exact windows over raw events instead of pre-aggregated buckets.** Raw events give exact answers, support `distinct` over any field and allow historical replay, at the cost of storage (one row per entity per transaction) and query time that grows with entity activity. Bucketed counters or Redis would be the next step at very high volume (see roadmap).
- **The current transaction is included in its own window.** `count(...) >= 5` then means "this is the fifth attempt". Recording before computing makes this natural and keeps the live and replay semantics identical.
- **Per-entity advisory locks.** Unrelated cards score in parallel while the same card is serialised. Locks are taken in sorted order to prevent deadlocks. The cost is that hot entities, such as a merchant ID used as a group key, serialise, which is why merchant velocity should eventually move to approximate counters.
- **Event time instead of wall-clock time.** Out-of-order or late transactions are windowed by their own timestamp, so replays are deterministic. A late event cannot retroactively change decisions that were already made. That is accepted and documented.
- **Fail-open per rule.** A rule that errors at runtime is skipped and reported in `errors`. The rest of the ruleset still decides, so one bad rule never stops payments.
- **The backtester replays in memory.** It runs fast and has no side effects, and its parity with the database store is enforced by an integration test. It is synchronous and capped by `limit`; large replays should move to a worker.

## Roadmap

See the repository issues labelled "Feature idea" for details:

- first-seen and novelty features (`first_seen(account.id, device.id)`) for account-takeover detection
- asynchronous backtest jobs with a SKIP LOCKED worker and stored reports
- a promotion gate: activation refuses a ruleset whose backtest regresses recall or false-positive rate beyond a threshold
- an approximate counter tier (Redis or Count-Min Sketch) for high-cardinality, hot entities
- rule-editor diagnostics inline in the dashboard, with caret positions underlined in the textarea

## License

MIT
