"""Exact sliding-window velocity features.

A feature store records one *event* per (entity field, entity value) for each
scored transaction and answers windowed aggregates over event time. Windows
are half-open on the left: ``(ts - window, ts]``, and always include the
transaction being scored (it is recorded before features are computed), so a
threshold like ``count(card.id, 1h) >= 5`` reads naturally as "this is at least
the fifth attempt in the last hour".

Two implementations share the semantics exactly:
  * ``InMemoryFeatureStore`` - used by the backtester and unit tests;
    handles out-of-order inserts with bisect.
  * ``PostgresFeatureStore`` (in ``pg_features``) - the live path.
"""

from __future__ import annotations

import bisect
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Protocol

from .dsl import VelocitySpec

CENT = Decimal("0.01")


@dataclass(frozen=True)
class Event:
    ts: datetime
    txn_id: str
    amount: float
    fields: Mapping[str, Any]


class FeatureStore(Protocol):
    def record(self, groups: Iterable[str], event: Event) -> None: ...

    def compute(
        self, specs: Iterable[VelocitySpec], fields: Mapping[str, Any], ts: datetime
    ) -> dict[str, float | None]: ...


def aggregate(spec: VelocitySpec, events: Iterable[Event]) -> float:
    """Reference aggregate over events already filtered to the window."""
    evs = list(events)
    if spec.op == "count":
        return float(len(evs))
    if spec.op in ("sum", "avg"):
        # exact decimal arithmetic, rounded half-up: identical to PostgreSQL numeric round()
        total = sum((Decimal(str(e.amount)) for e in evs), Decimal(0))
        if spec.op == "avg":
            total = total / len(evs) if evs else Decimal(0)
        return float(total.quantize(CENT, rounding=ROUND_HALF_UP))
    if spec.op == "distinct":
        assert spec.of is not None
        return float(len({e.fields.get(spec.of) for e in evs if e.fields.get(spec.of) is not None}))
    raise ValueError(spec.op)


class InMemoryFeatureStore:
    def __init__(self) -> None:
        # (group field, group value) -> events sorted by (ts, txn_id)
        self._events: dict[tuple[str, str], list[tuple[datetime, str, int, Event]]] = defaultdict(list)
        self._seq = 0

    def record(self, groups: Iterable[str], event: Event) -> None:
        for g in groups:
            v = event.fields.get(g)
            if v is None:
                continue
            self._seq += 1
            bisect.insort(self._events[(g, str(v))], (event.ts, event.txn_id, self._seq, event))

    def window(self, group: str, value: Any, ts: datetime, seconds: int) -> list[Event]:
        evs = self._events.get((group, str(value)), [])
        lo_ts = ts - timedelta(seconds=seconds)
        # (lo_ts, ts]: skip everything <= lo_ts, keep everything <= ts
        lo = bisect.bisect_right(evs, (lo_ts, "\uffff"))
        hi = bisect.bisect_right(evs, (ts, "\uffff"))
        return [e for _, _, _, e in evs[lo:hi]]

    def compute(
        self, specs: Iterable[VelocitySpec], fields: Mapping[str, Any], ts: datetime
    ) -> dict[str, float | None]:
        out: dict[str, float | None] = {}
        for spec in specs:
            v = fields.get(spec.group)
            if v is None:
                out[spec.key()] = None
                continue
            out[spec.key()] = aggregate(spec, self.window(spec.group, v, ts, spec.window))
        return out

    def prune(self, before: datetime) -> int:
        removed = 0
        for key, evs in self._events.items():
            cut = bisect.bisect_left(evs, (before, ""))
            removed += cut
            self._events[key] = evs[cut:]
        return removed
