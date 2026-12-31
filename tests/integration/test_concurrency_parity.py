"""Properties that only hold against a real PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

from tripwire import engine
from tripwire.api import load_default_ruleset
from tripwire.features import InMemoryFeatureStore
from tripwire.pg_features import PostgresFeatureStore
from tripwire.rules import RulesetDef, compile_ruleset
from tripwire.schema import Transaction, flatten
from tripwire.simulate import generate

T0 = datetime(2026, 3, 1, 15, 0, tzinfo=UTC)


def body(i: int, card: str = "card_race"):
    return {
        "txn_id": f"race_{card}_{i}",
        "timestamp": (T0 + timedelta(seconds=i)).isoformat(),
        "amount": "3.00",
        "currency": "USD",
        "merchant_id": f"m_{i}",
        "mcc": "5999",
        "channel": "web",
        "card": {"id": card, "country": "US", "bin": "411111"},
        "account": {"id": "acct_race", "age_days": 100},
    }


def test_parallel_burst_on_one_card_loses_no_events(seeded):
    n = 16
    with ThreadPoolExecutor(max_workers=n) as ex:
        list(ex.map(lambda i: seeded.decide(Transaction.model_validate(body(i))).body, range(n)))
    final = seeded.decide(Transaction.model_validate(body(n))).body
    assert final["features"]["count(card.id,3600s)"] == n + 1
    assert final["action"] == "block"


def test_parallel_requests_serialise_per_entity(seeded):
    """Bots fire card-testing probes in parallel. Without per-entity advisory locks,
    concurrent requests under READ COMMITTED see the same count and slip past a
    velocity threshold together. With them, the k-th request to commit sees exactly k."""
    n = 12

    def same_ts(i: int):
        b = body(i, card="card_same_ts")
        b["timestamp"] = T0.isoformat()
        return seeded.decide(Transaction.model_validate(b)).body

    with ThreadPoolExecutor(max_workers=n) as ex:
        results = list(ex.map(same_ts, range(n)))
    counts = sorted(r["features"]["count(card.id,3600s)"] for r in results)
    assert counts == [float(k) for k in range(1, n + 1)]


def test_parallel_claims_never_hand_out_the_same_case(seeded):
    for i in range(10):
        b = body(i, card=f"c{i}")
        b.update(
            amount="900.00",
            account={"id": f"a{i}", "age_days": 1},
            ip={"address": "1.1.1.1", "country": "RO"},
        )
        assert seeded.decide(Transaction.model_validate(b)).body["action"] == "review"
    with ThreadPoolExecutor(max_workers=16) as ex:
        claims = list(ex.map(lambda i: seeded.claim_case(f"analyst{i}"), range(16)))
    got = [c["id"] for c in claims if c is not None]
    assert len(got) == 10 and len(set(got)) == 10


def test_postgres_store_matches_in_memory_store(pool):
    """The backtester is only trustworthy if both stores agree exactly."""
    with pool.connection() as conn:
        conn.execute("TRUNCATE feature_events")
    rs = compile_ruleset(
        RulesetDef.model_validate(
            {
                **load_default_ruleset().model_dump(),
                "rules": [
                    *load_default_ruleset().model_dump()["rules"],
                    {"id": "avg_check", "when": "avg(account.id, 6h) > 100 or sum(device.id, 1h) > 5"},
                    {"id": "dist_ip", "when": "distinct(card.id, ip.address, 30d) > 2"},
                ],
            }
        )
    )
    mem = InMemoryFeatureStore()
    traffic = generate(seed=11, users=40, hours=4, end=T0)
    mismatches = []
    with pool.connection() as conn:
        pg = PostgresFeatureStore(conn)
        for g in traffic:
            t = Transaction.model_validate(g.txn)
            f = flatten(t)
            with conn.transaction():
                a = engine.score(rs, pg, t.txn_id, t.timestamp, f)
            b = engine.score(rs, mem, t.txn_id, t.timestamp, f)
            if a.features != b.features or a.decision.action != b.decision.action:
                mismatches.append((t.txn_id, a.features, b.features))
    assert mismatches == []
