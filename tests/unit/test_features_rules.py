from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from tripwire import engine
from tripwire.api import load_default_ruleset
from tripwire.dsl import VelocitySpec
from tripwire.features import Event, InMemoryFeatureStore
from tripwire.rules import RulesetCompileError, RulesetDef, compile_ruleset
from tripwire.schema import Transaction, flatten

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def ev(sec: float, txn: str, amount: float = 10.0, **fields) -> Event:
    return Event(T0 + timedelta(seconds=sec), txn, amount, {"card.id": "c1", **fields})


def test_window_is_left_open_right_closed():
    s = InMemoryFeatureStore()
    for sec, txn in [(0, "a"), (60, "b"), (120, "c"), (180, "d")]:
        s.record(["card.id"], ev(sec, txn))
    spec = VelocitySpec("count", "card.id", 120)
    # window at t=180 is (60, 180] -> c, d
    assert s.compute([spec], {"card.id": "c1"}, T0 + timedelta(seconds=180)) == {spec.key(): 2.0}
    # window at t=120 is (0, 120] -> b, c ; d is in the future and excluded
    assert s.compute([spec], {"card.id": "c1"}, T0 + timedelta(seconds=120)) == {spec.key(): 2.0}


def test_out_of_order_inserts_are_handled():
    s = InMemoryFeatureStore()
    for sec in [300, 100, 200, 0]:
        s.record(["card.id"], ev(sec, f"t{sec}", amount=sec))
    spec = VelocitySpec("sum", "card.id", 250)
    assert s.compute([spec], {"card.id": "c1"}, T0 + timedelta(seconds=300))[spec.key()] == 600.0


def test_distinct_avg_and_missing_entity():
    s = InMemoryFeatureStore()
    s.record(["card.id"], ev(0, "a", 10, **{"txn.merchant_id": "m1"}))
    s.record(["card.id"], ev(1, "b", 20, **{"txn.merchant_id": "m2"}))
    s.record(["card.id"], ev(2, "c", 30, **{"txn.merchant_id": "m1"}))
    d = VelocitySpec("distinct", "card.id", 60, "txn.merchant_id")
    a = VelocitySpec("avg", "card.id", 60)
    missing = VelocitySpec("count", "device.id", 60)
    out = s.compute([d, a, missing], {"card.id": "c1", "device.id": None}, T0 + timedelta(seconds=2))
    assert out == {d.key(): 2.0, a.key(): 20.0, missing.key(): None}


def test_prune_drops_old_events():
    s = InMemoryFeatureStore()
    for sec in range(10):
        s.record(["card.id"], ev(sec, f"t{sec}"))
    assert s.prune(T0 + timedelta(seconds=5)) == 5


def rs(*rules, **kw) -> RulesetDef:
    return RulesetDef(name="t", rules=list(rules), **kw)


def test_default_ruleset_compiles_with_expected_specs():
    compiled = compile_ruleset(load_default_ruleset())
    assert compiled.max_window == 86400
    assert "device.id" in compiled.group_fields
    assert VelocitySpec("distinct", "card.id", 600, "txn.merchant_id") in compiled.specs


def test_compile_collects_errors_across_rules():
    with pytest.raises(RulesetCompileError) as e:
        compile_ruleset(
            rs(
                {"id": "a_rule", "when": "txn.amout > 1"},
                {"id": "b_rule", "when": "txn.amount > 1"},
                {"id": "c_rule", "when": "count(card.id, 1h)"},
            )
        )
    assert [x.rule_id for x in e.value.errors] == ["a_rule", "c_rule"]
    assert "did you mean" in e.value.errors[0].rendered


def test_ruleset_validation():
    with pytest.raises(ValidationError, match="duplicate rule id"):
        rs({"id": "a_rule", "when": "true"}, {"id": "a_rule", "when": "true"})
    with pytest.raises(ValidationError, match="review_threshold"):
        rs({"id": "a_rule", "when": "true"}, review_threshold=95, block_threshold=90)


FIELDS = {"txn.amount": 100.0, "card.id": "c1", "ip.country": "US", "card.country": "CA"}


def test_scores_add_up_to_thresholds():
    compiled = compile_ruleset(
        rs(
            {"id": "geo", "when": "ip.country != card.country", "score": 30},
            {"id": "amt", "when": "txn.amount >= 100", "score": 25},
            review_threshold=50,
            block_threshold=90,
        )
    )
    d = compiled.evaluate(FIELDS, {})
    assert d.action == "review" and d.score == 55
    assert d.matched_active == ["geo", "amt"]
    assert any("review threshold" in r for r in d.reasons)


def test_block_beats_review_and_allow_overrides_everything():
    base = [
        {"id": "rev", "when": "true", "action": "review"},
        {"id": "blk", "when": "true", "action": "block"},
    ]
    assert compile_ruleset(rs(*base)).evaluate(FIELDS, {}).action == "block"
    d = compile_ruleset(rs(*base, {"id": "okay", "when": "card.id == 'c1'", "action": "allow"})).evaluate(
        FIELDS, {}
    )
    assert d.action == "allow" and d.reasons == ["allow-listed by okay"]


def test_shadow_rules_never_change_outcome():
    compiled = compile_ruleset(
        rs(
            {"id": "live", "when": "false", "action": "block"},
            {"id": "trial", "when": "true", "action": "block", "score": 100, "mode": "shadow"},
        )
    )
    d = compiled.evaluate(FIELDS, {})
    assert d.action == "allow" and d.score == 0
    assert d.matched_shadow == ["trial"]


def test_score_is_capped_at_100():
    compiled = compile_ruleset(
        rs({"id": "a_rule", "when": "true", "score": 80}, {"id": "b_rule", "when": "true", "score": 80})
    )
    assert compiled.evaluate(FIELDS, {}).score == 100


def test_runtime_error_in_one_rule_is_isolated():
    compiled = compile_ruleset(
        rs({"id": "vel", "when": "count(card.id, 1h) > 1", "action": "block"}, {"id": "okay", "when": "true"})
    )
    d = compiled.evaluate(FIELDS, {})  # feature deliberately not computed
    assert d.errors and d.errors[0]["rule_id"] == "vel"
    assert d.matched_active == ["okay"]


def test_engine_counts_current_transaction():
    compiled = compile_ruleset(rs({"id": "burst", "when": "count(card.id, 1h) >= 3", "action": "block"}))
    store = InMemoryFeatureStore()
    actions = []
    for i in range(4):
        fields = {**FIELDS, "txn.amount": 5.0}
        actions.append(
            engine.score(compiled, store, f"t{i}", T0 + timedelta(minutes=i), fields).decision.action
        )
    assert actions == ["allow", "allow", "block", "block"]


def test_transaction_schema_validation_and_flatten():
    body = {
        "txn_id": "t1",
        "timestamp": "2026-01-01T07:30:00-05:00",
        "amount": "12.50",
        "currency": "CAD",
        "merchant_id": "m1",
        "mcc": "5411",
        "channel": "web",
        "card": {"id": "c1", "country": "CA", "bin": "411111"},
        "account": {"id": "a1", "age_days": 10},
    }
    t = Transaction.model_validate(body)
    f = flatten(t)
    assert f["txn.hour"] == 12 and f["txn.amount"] == 12.5
    assert f["device.id"] is None and f["ip.country"] is None
    with pytest.raises(ValidationError):
        Transaction.model_validate({**body, "timestamp": "2026-01-01T07:30:00"})
    with pytest.raises(ValidationError):
        Transaction.model_validate({**body, "amount": "-1"})
    with pytest.raises(ValidationError):
        Transaction.model_validate({**body, "surprise": 1})
