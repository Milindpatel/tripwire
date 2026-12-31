"""PostgreSQL feature store: exact windows with per-entity serialisation.

Race the naive version loses: two concurrent transactions on the same card
each insert their event and count under READ COMMITTED; neither sees the
other's uncommitted row, so both count N instead of N and N+1 and a velocity
rule can be bypassed by firing requests in parallel (which is exactly what
card-testing bots do). ``lock_entities`` takes a transaction-scoped advisory
lock per (field, value) in a global sorted order (no deadlocks) before the
insert, so scoring for the same entity is serialised while unrelated entities
proceed in parallel.

Features for one entity are computed in a single query with ``FILTER``
clauses, one column per (op, window), over an index range scan.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

import psycopg
from psycopg import sql

from .dsl import VelocitySpec
from .features import Event


def entity_key(group: str, value: Any) -> str:
    return f"{group}={value}"


class PostgresFeatureStore:
    def __init__(self, conn: psycopg.Connection[Any]):
        self.conn = conn

    def lock_entities(self, groups: Iterable[str], fields: Mapping[str, Any]) -> None:
        keys = sorted({entity_key(g, fields[g]) for g in groups if fields.get(g) is not None})
        for k in keys:
            self.conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 7))", (k,))

    def record(self, groups: Iterable[str], event: Event) -> None:
        rows = [
            (g, str(event.fields[g]), event.ts, event.txn_id, event.amount, json.dumps(dict(event.fields)))
            for g in groups
            if event.fields.get(g) is not None
        ]
        if not rows:
            return
        with self.conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO feature_events (group_field, group_value, ts, txn_id, amount, fields)"
                " VALUES (%s, %s, %s, %s, %s, %s::jsonb)",
                rows,
            )

    def compute(
        self, specs: Iterable[VelocitySpec], fields: Mapping[str, Any], ts: datetime
    ) -> dict[str, float | None]:
        by_group: dict[str, list[VelocitySpec]] = defaultdict(list)
        out: dict[str, float | None] = {}
        for s in specs:
            if fields.get(s.group) is None:
                out[s.key()] = None
            else:
                by_group[s.group].append(s)
        for group, group_specs in by_group.items():
            ordered = sorted(group_specs, key=lambda s: s.key())
            cols: list[sql.Composable] = []
            params: list[Any] = []
            for s in ordered:
                in_window = sql.SQL("ts > %s::timestamptz - make_interval(secs => %s)")
                params_w = [ts, s.window]
                if s.op == "count":
                    expr = sql.SQL("count(*) FILTER (WHERE {w})").format(w=in_window)
                elif s.op == "sum":
                    expr = sql.SQL("round(coalesce(sum(amount) FILTER (WHERE {w}), 0), 2)").format(
                        w=in_window
                    )
                elif s.op == "avg":
                    expr = sql.SQL("round(coalesce(avg(amount) FILTER (WHERE {w}), 0), 2)").format(
                        w=in_window
                    )
                elif s.op == "distinct":
                    expr = sql.SQL("count(DISTINCT fields->>%s) FILTER (WHERE {w})").format(w=in_window)
                    params_w = [s.of, ts, s.window]
                else:
                    raise ValueError(s.op)
                cols.append(expr)
                params.extend(params_w)
            max_window = max(s.window for s in ordered)
            query = sql.SQL(
                "SELECT {cols} FROM feature_events"
                " WHERE group_field = %s AND group_value = %s"
                " AND ts > %s::timestamptz - make_interval(secs => %s) AND ts <= %s"
            ).format(cols=sql.SQL(", ").join(cols))
            params.extend([group, str(fields[group]), ts, max_window, ts])
            with self.conn.cursor(row_factory=psycopg.rows.tuple_row) as cur:
                cur.execute(query, params)
                row = cur.fetchone()
            assert row is not None
            for s, v in zip(ordered, row, strict=True):
                out[s.key()] = float(v)
        return out

    def prune(self, before: datetime) -> int:
        cur = self.conn.execute("DELETE FROM feature_events WHERE ts <= %s", (before,))
        return cur.rowcount
