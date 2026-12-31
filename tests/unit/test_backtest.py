from datetime import UTC, datetime, timedelta

from tripwire.api import load_default_ruleset
from tripwire.backtest import ReplayTxn, run_backtest
from tripwire.rules import RuleDef, RulesetDef, compile_ruleset
from tripwire.schema import Transaction, flatten
from tripwire.simulate import generate

END = datetime(2026, 6, 1, 18, 0, tzinfo=UTC)


def replay_set(seed=3, users=120, hours=6.0):
    out = []
    for g in generate(seed=seed, users=users, hours=hours, end=END):
        t = Transaction.model_validate(g.txn)
        out.append(ReplayTxn(t.txn_id, t.timestamp, flatten(t), g.label))
    return out


def test_generator_is_deterministic_and_has_all_patterns():
    a = generate(seed=5, users=50, end=END)
    b = generate(seed=5, users=50, end=END)
    assert [g.txn for g in a] == [g.txn for g in b]
    assert {g.pattern for g in a} >= {"legit", "card_testing", "takeover", "account_farm"}
    for g in a:
        Transaction.model_validate(g.txn)


def test_default_ruleset_catches_card_testing_without_blocking_legit():
    txns = replay_set()
    report = run_backtest(compile_ruleset(load_default_ruleset()), txns, txns[0].ts)
    c = report["candidate"]
    assert c["scored"] == len(txns)
    assert c["rules"]["card_testing"]["precision"] == 1.0
    assert c["block_precision"] >= 0.9
    assert c["legit_block_rate"] <= 0.01


def test_warmup_transactions_feed_features_but_are_not_scored():
    txns = replay_set()
    start = txns[0].ts + timedelta(hours=3)
    report = run_backtest(compile_ruleset(load_default_ruleset()), txns, start)
    warm = sum(1 for t in txns if t.ts < start)
    assert report["warmup_transactions"] == warm
    assert report["candidate"]["scored"] == len(txns) - warm


def test_paired_comparison_reports_diff():
    txns = replay_set()
    base_def = load_default_ruleset()
    takeover_rule = RuleDef(
        id="new_device_foreign_high_value",
        when="count(device.id, 30d) <= 4 and ip.country != card.country and txn.amount >= 500",
        action="review",
        score=50,
    )
    cand_def = RulesetDef(**{**base_def.model_dump(), "rules": [*base_def.rules, takeover_rule]})
    report = run_backtest(compile_ruleset(cand_def), txns, txns[0].ts, baseline=compile_ruleset(base_def))
    assert report["changed_decisions"] > 0
    assert report["candidate"]["fraud_caught_recall"] > report["baseline"]["fraud_caught_recall"]
    assert all(ex["candidate"] != ex["baseline"] for ex in report["examples"])


def test_backtest_is_order_independent():
    txns = replay_set(users=60)
    rs = compile_ruleset(load_default_ruleset())
    a = run_backtest(rs, txns, txns[0].ts)
    b = run_backtest(rs, list(reversed(txns)), txns[0].ts)
    assert a == b
