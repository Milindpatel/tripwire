"""The scoring pipeline shared by the live API and the backtester.

record event -> compute batched velocity features -> evaluate rules -> combine

Sharing one code path is what makes backtest numbers trustworthy: a rule
change is replayed through exactly the logic that will run in production.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .features import Event, FeatureStore
from .rules import CompiledRuleset, Decision


@dataclass
class Scored:
    decision: Decision
    features: dict[str, float | None]


def record(
    store: FeatureStore,
    groups: Iterable[str],
    txn_id: str,
    ts: datetime,
    fields: Mapping[str, Any],
) -> None:
    store.record(groups, Event(ts, txn_id, float(fields["txn.amount"]), fields))


def evaluate_with_store(
    ruleset: CompiledRuleset, store: FeatureStore, fields: Mapping[str, Any], ts: datetime
) -> Scored:
    features = store.compute(ruleset.specs, fields, ts)
    return Scored(ruleset.evaluate(fields, features), features)


def score(
    ruleset: CompiledRuleset,
    store: FeatureStore,
    txn_id: str,
    ts: datetime,
    fields: Mapping[str, Any],
) -> Scored:
    record(store, ruleset.group_fields, txn_id, ts, fields)
    return evaluate_with_store(ruleset, store, fields, ts)
