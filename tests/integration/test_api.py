import secrets
from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient

from tripwire.api import Settings, create_app, load_default_ruleset

T0 = datetime(2026, 3, 1, 15, 0, tzinfo=UTC)


def txn(i: int, **over):
    body = {
        "txn_id": f"it_{i}",
        "timestamp": (T0 + timedelta(seconds=30 * i)).isoformat(),
        "amount": "42.00",
        "currency": "CAD",
        "merchant_id": "m_1",
        "mcc": "5411",
        "channel": "web",
        "card": {"id": "card_a", "country": "CA", "bin": "411111"},
        "account": {"id": "acct_a", "age_days": 400, "email_domain": "gmail.com"},
        "device": {"id": "dev_a"},
        "ip": {"address": "10.0.0.1", "country": "CA"},
    }
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(body.get(k), dict):
            body[k] = {**body[k], **v}  # type: ignore[dict-item]
        else:
            body[k] = v
    return body


def test_health_and_schema(client):
    assert client.get("/healthz").json() == {"status": "ok", "active_ruleset": 1}
    fields = client.get("/v1/schema").json()["fields"]
    assert fields["txn.amount"] == "number"
    assert "tripwire" in client.get("/").text


def test_clean_transaction_is_allowed_with_explanation(client):
    r = client.post("/v1/decisions", json=txn(1))
    assert r.status_code == 200
    d = r.json()
    assert d["action"] == "allow" and d["score"] == 0 and d["rules"] == []
    assert d["features"]["count(card.id,3600s)"] == 1.0
    assert r.headers["Idempotent-Replayed"] == "false"


def test_card_testing_burst_is_blocked_with_facts(client):
    actions = []
    for i in range(6):
        body = txn(i, amount="1.99", merchant_id=f"m_{i}", mcc="5999")
        actions.append(client.post("/v1/decisions", json=body).json())
    assert [a["action"] for a in actions[:3]] == ["allow", "allow", "allow"]
    blocked = actions[3]
    assert blocked["action"] == "block"
    hit = next(r for r in blocked["rules"] if r["id"] == "card_testing")
    assert hit["facts"]["distinct(card.id, txn.merchant_id, 10m)"] == 4.0
    assert hit["facts"]["txn.amount"] == 1.99
    assert "card_testing -> block" in blocked["reasons"]


def test_idempotent_replay_and_payload_conflict(client):
    first = client.post("/v1/decisions", json=txn(1)).json()
    again = client.post("/v1/decisions", json=txn(1))
    assert again.headers["Idempotent-Replayed"] == "true"
    assert again.json() == first
    conflict = client.post("/v1/decisions", json=txn(1, amount="99.00"))
    assert conflict.status_code == 409
    # replay must not double count velocity
    assert client.post("/v1/decisions", json=txn(2)).json()["features"]["count(card.id,3600s)"] == 2.0


def test_validation_errors(client):
    assert client.post("/v1/decisions", json={**txn(1), "amount": "-5"}).status_code == 422
    bad = client.post("/v1/decisions", json={**txn(1), "timestamp": "2026-03-01T15:00:00"})
    assert bad.status_code == 422


def test_review_opens_case_and_claim_resolve_labels(client):
    # big order on a new account from abroad: 35 + 25 = 60 >= review threshold 50
    body = txn(1, amount="900.00", account={"age_days": 1}, ip={"country": "RO"})
    d = client.post("/v1/decisions", json=body).json()
    assert d["action"] == "review" and d["score"] == 60

    cases = client.get("/v1/cases?status=open").json()
    assert len(cases) == 1 and cases[0]["priority"] == 60

    claimed = client.post("/v1/cases/claim", json={"analyst": "ana"}).json()
    assert claimed["txn_id"] == "it_1" and claimed["decision"]["action"] == "review"
    assert client.post("/v1/cases/claim", json={"analyst": "bob"}).status_code == 204

    wrong = client.post(f"/v1/cases/{claimed['id']}/resolve", json={"analyst": "bob", "resolution": "fraud"})
    assert wrong.status_code == 409
    ok = client.post(f"/v1/cases/{claimed['id']}/resolve", json={"analyst": "ana", "resolution": "fraud"})
    assert ok.json()["status"] == "resolved"
    assert client.get("/v1/decisions/it_1").json()["label"] == "fraud"
    again = client.post(f"/v1/cases/{claimed['id']}/resolve", json={"analyst": "ana", "resolution": "legit"})
    assert again.status_code == 409


def test_expired_lease_returns_case_to_queue(client, seeded):
    client.post("/v1/decisions", json=txn(1, amount="900.00", account={"age_days": 1}, ip={"country": "RO"}))
    c = client.post("/v1/cases/claim", json={"analyst": "ana"}).json()
    with seeded.pool.connection() as conn:
        conn.execute("UPDATE cases SET lease_until = now() - interval '1 second' WHERE id = %s", (c["id"],))
    stolen = client.post("/v1/cases/claim", json={"analyst": "bob"}).json()
    assert stolen["id"] == c["id"] and stolen["assignee"] == "bob"
    r = client.post(f"/v1/cases/{c['id']}/resolve", json={"analyst": "ana", "resolution": "legit"})
    assert r.status_code == 409


def test_chargeback_label_is_never_overwritten_by_analyst(client):
    client.post("/v1/decisions", json=txn(1))
    cb = client.post("/v1/labels", json={"txn_id": "it_1", "label": "fraud", "source": "chargeback"}).json()
    assert cb["applied"] is True
    analyst = client.post(
        "/v1/labels", json={"txn_id": "it_1", "label": "legit", "source": "analyst", "labeled_by": "ana"}
    ).json()
    assert analyst == {"txn_id": "it_1", "applied": False, "label": "fraud", "source": "chargeback"}
    assert client.post("/v1/labels", json={"txn_id": "nope", "label": "fraud"}).status_code == 404


def test_ruleset_lifecycle_and_compile_errors(client):
    bad = load_default_ruleset().model_dump()
    bad["rules"][0]["when"] = "distinct(card.id, txn.merchnt_id, 10m) >= 4"
    r = client.post("/v1/rulesets", json={"definition": bad})
    assert r.status_code == 422
    err = r.json()["errors"][0]
    assert err["rule_id"] == "card_testing" and err["hint"] == "did you mean 'txn.merchant_id'?"

    v = client.post(
        "/v1/rulesets/validate", json={"rule": "count(card.id, 1h) > 3 and txn.amount > 5"}
    ).json()
    assert v["valid"] and v["features"] == ["count(card.id,3600s)"]

    strict = {
        "name": "strict",
        "rules": [{"id": "big_spend", "when": "txn.amount > 40", "action": "block", "score": 90}],
    }
    created = client.post("/v1/rulesets", json={"definition": strict, "created_by": "ana"}).json()
    assert created["version"] == 2
    assert client.post("/v1/decisions", json=txn(1)).json()["action"] == "allow"  # v1 still active
    client.post("/v1/rulesets/2/activate", json={"activated_by": "ana"}).raise_for_status()
    d = client.post("/v1/decisions", json=txn(2)).json()
    assert d["action"] == "block" and d["ruleset_version"] == 2
    listing = client.get("/v1/rulesets").json()
    assert [(x["version"], x["active"]) for x in listing] == [(2, True), (1, False)]
    assert client.post("/v1/rulesets/99/activate", json={"activated_by": "a"}).status_code == 404


def test_stats_and_backtest_endpoints(client):
    for i in range(6):
        client.post("/v1/decisions", json=txn(i, amount="1.50", merchant_id=f"m_{i}", mcc="5999"))
    for i in range(3, 6):
        client.post("/v1/labels", json={"txn_id": f"it_{i}", "label": "fraud"})
    client.post("/v1/labels", json={"txn_id": "it_0", "label": "legit", "source": "customer"})

    stats = client.get("/v1/stats/rules").json()
    assert stats["totals"]["decisions"] == 6 and stats["totals"]["blocked"] == 3
    ct = next(r for r in stats["rules"] if r["rule_id"] == "card_testing")
    assert ct["true_positives"] == 3 and ct["precision"] == 1.0 and ct["recall"] == 1.0

    draft = load_default_ruleset().model_dump()
    draft["rules"][0]["when"] = "distinct(card.id, txn.merchant_id, 10m) >= 2 and txn.amount < 10"
    bt = client.post("/v1/backtest", json={"definition": draft}).json()
    assert bt["baseline_version"] == 1
    assert bt["candidate"]["actions"]["block"] == 5 and bt["baseline"]["actions"]["block"] == 3
    assert bt["transitions"] == {"allow->block": 2}
    assert {e["txn_id"] for e in bt["examples"]} == {"it_1", "it_2"}
    # it_0 (confirmed legit) is the first probe, so the looser rule still never blocks it
    assert bt["candidate"]["legit_block_rate"] == 0.0

    same = client.post("/v1/rulesets/1/backtest", json={}).json()
    assert same["baseline_version"] is None and same["candidate"]["actions"]["block"] == 3


def test_api_key_is_enforced(seeded):
    key = secrets.token_hex(16)  # generated per run; never a committed literal
    app = create_app(Settings(seed_default_ruleset=False, api_key=key), service=seeded)
    with TestClient(app) as c:
        assert c.post("/v1/decisions", json=txn(1)).status_code == 401
        assert c.post("/v1/decisions", json=txn(1), headers={"X-API-Key": "nope"}).status_code == 401
        assert c.post("/v1/decisions", json=txn(1), headers={"X-API-Key": key}).status_code == 200
        assert c.get("/healthz").status_code == 200


def test_no_active_ruleset_is_503(svc):
    app = create_app(Settings(seed_default_ruleset=False), service=svc)
    with TestClient(app) as c:
        assert c.post("/v1/decisions", json=txn(1)).status_code == 503


def test_startup_seeds_default_ruleset(svc):
    app = create_app(Settings(seed_default_ruleset=True), service=svc)
    with TestClient(app) as c:
        assert c.get("/healthz").json()["active_ruleset"] == 1
