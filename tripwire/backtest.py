"""Replay historical traffic through a candidate ruleset before activating it.

Correctness details that matter:

* **Full history, not just labels.** Velocity features depend on *every*
  transaction, so all stored traffic in the range is replayed; labels are only
  used for scoring the outcome.
* **Warm-up.** Transactions near the start of the range would see artificially
  empty windows. The replay starts ``max_window`` earlier and only *scores*
  transactions from ``start`` onward.
* **Same pipeline.** Uses ``engine.score`` with an in-memory store that has
  identical window semantics to the Postgres store.
* **Paired comparison.** Baseline and candidate are evaluated on the same
  feature store, so the diff isolates the rule change.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from . import engine
from .features import InMemoryFeatureStore
from .rules import CompiledRuleset, Decision


@dataclass
class ReplayTxn:
    txn_id: str
    ts: datetime
    fields: dict[str, Any]
    label: str | None  # "fraud" | "legit" | None


@dataclass
class RuleStats:
    hits: int = 0
    tp: int = 0
    fp: int = 0
    sole_tp: int = 0

    def to_dict(self, fraud_total: int) -> dict[str, Any]:
        labeled = self.tp + self.fp
        return {
            "hits": self.hits,
            "true_positives": self.tp,
            "false_positives": self.fp,
            "precision": round(self.tp / labeled, 4) if labeled else None,
            "recall": round(self.tp / fraud_total, 4) if fraud_total else None,
            "sole_rule_fraud_hits": self.sole_tp,
        }


@dataclass
class Outcome:
    scored: int = 0
    actions: Counter[str] = field(default_factory=Counter)
    fraud_total: int = 0
    legit_total: int = 0
    fraud_amount: float = 0.0
    fraud_blocked: int = 0
    fraud_reviewed: int = 0
    fraud_blocked_amount: float = 0.0
    legit_blocked: int = 0
    legit_reviewed: int = 0
    legit_blocked_amount: float = 0.0
    rules: dict[str, RuleStats] = field(default_factory=dict)
    rule_errors: int = 0

    def add(self, t: ReplayTxn, d: Decision) -> None:
        self.scored += 1
        self.actions[d.action] += 1
        self.rule_errors += len(d.errors)
        amount = float(t.fields["txn.amount"])
        fraud_rules = []
        for h in [*d.hits, *d.shadow_hits]:
            st = self.rules.setdefault(h.id, RuleStats())
            st.hits += 1
            if t.label == "fraud":
                st.tp += 1
                if h.mode == "active":
                    fraud_rules.append(h.id)
            elif t.label == "legit":
                st.fp += 1
        if len(fraud_rules) == 1:
            self.rules[fraud_rules[0]].sole_tp += 1
        if t.label == "fraud":
            self.fraud_total += 1
            self.fraud_amount += amount
            if d.action == "block":
                self.fraud_blocked += 1
                self.fraud_blocked_amount += amount
            elif d.action == "review":
                self.fraud_reviewed += 1
        elif t.label == "legit":
            self.legit_total += 1
            if d.action == "block":
                self.legit_blocked += 1
                self.legit_blocked_amount += amount
            elif d.action == "review":
                self.legit_reviewed += 1

    def to_dict(self) -> dict[str, Any]:
        def ratio(a: float, b: float) -> float | None:
            return round(a / b, 4) if b else None

        flagged = self.fraud_blocked + self.legit_blocked
        return {
            "scored": self.scored,
            "actions": dict(self.actions),
            "block_rate": ratio(self.actions["block"], self.scored),
            "review_rate": ratio(self.actions["review"], self.scored),
            "labeled": {"fraud": self.fraud_total, "legit": self.legit_total},
            "fraud_block_recall": ratio(self.fraud_blocked, self.fraud_total),
            "fraud_caught_recall": ratio(self.fraud_blocked + self.fraud_reviewed, self.fraud_total),
            "block_precision": ratio(self.fraud_blocked, flagged),
            "legit_block_rate": ratio(self.legit_blocked, self.legit_total),
            "legit_review_rate": ratio(self.legit_reviewed, self.legit_total),
            "fraud_amount": round(self.fraud_amount, 2),
            "fraud_amount_blocked": round(self.fraud_blocked_amount, 2),
            "legit_amount_blocked": round(self.legit_blocked_amount, 2),
            "rule_errors": self.rule_errors,
            "rules": {k: v.to_dict(self.fraud_total) for k, v in sorted(self.rules.items())},
        }


def run_backtest(
    candidate: CompiledRuleset,
    txns: Sequence[ReplayTxn],
    start: datetime,
    baseline: CompiledRuleset | None = None,
    max_examples: int = 25,
) -> dict[str, Any]:
    ordered = sorted(txns, key=lambda t: (t.ts, t.txn_id))
    store = InMemoryFeatureStore()
    groups = set(candidate.group_fields)
    if baseline is not None:
        groups |= set(baseline.group_fields)
    group_list = sorted(groups)

    cand = Outcome()
    base = Outcome() if baseline is not None else None
    transitions: Counter[str] = Counter()
    examples: list[dict[str, Any]] = []
    warmup = 0
    for t in ordered:
        engine.record(store, group_list, t.txn_id, t.ts, t.fields)
        if t.ts < start:
            warmup += 1
            continue
        cd = engine.evaluate_with_store(candidate, store, t.fields, t.ts).decision
        cand.add(t, cd)
        if baseline is not None and base is not None:
            bd = engine.evaluate_with_store(baseline, store, t.fields, t.ts).decision
            base.add(t, bd)
            if bd.action != cd.action:
                transitions[f"{bd.action}->{cd.action}"] += 1
                if len(examples) < max_examples:
                    examples.append(
                        {
                            "txn_id": t.txn_id,
                            "ts": t.ts.isoformat(),
                            "label": t.label,
                            "baseline": bd.action,
                            "candidate": cd.action,
                            "candidate_rules": cd.matched_active,
                            "baseline_rules": bd.matched_active,
                        }
                    )

    report: dict[str, Any] = {
        "window_start": start.isoformat(),
        "warmup_transactions": warmup,
        "candidate": cand.to_dict(),
    }
    if base is not None:
        report["baseline"] = base.to_dict()
        report["changed_decisions"] = sum(transitions.values())
        report["transitions"] = dict(transitions)
        report["examples"] = examples
    return report
