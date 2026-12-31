"""Persistence-backed services: decisioning, rulesets, cases, labels and stats."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from psycopg.types.json import Jsonb

from . import engine
from .backtest import ReplayTxn, run_backtest
from .db import Conn, Pool
from .pg_features import PostgresFeatureStore
from .rules import CompiledRuleset, RulesetDef, compile_ruleset
from .schema import Transaction, canonical_json, flatten, payload_hash

CASE_LEASE = timedelta(minutes=15)


class NotFound(Exception):
    pass


class Conflict(Exception):
    pass


class NoActiveRuleset(Exception):
    pass


@dataclass
class DecisionOutcome:
    body: dict[str, Any]
    replayed: bool


class RulesetCache:
    """Caches compiled rulesets by version (versions are immutable)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_version: dict[int, CompiledRuleset] = {}

    def get(self, conn: Conn, version: int) -> CompiledRuleset:
        with self._lock:
            hit = self._by_version.get(version)
        if hit is not None:
            return hit
        row = conn.execute("SELECT definition FROM rulesets WHERE version = %s", (version,)).fetchone()
        if row is None:
            raise NotFound(f"ruleset version {version} not found")
        compiled = compile_ruleset(RulesetDef.model_validate(row["definition"]), version)
        with self._lock:
            self._by_version[version] = compiled
        return compiled


def _decision_body(row: dict[str, Any]) -> dict[str, Any]:
    explanation = row["explanation"]
    return {
        "txn_id": row["txn_id"],
        "action": row["action"],
        "score": row["score"],
        "ruleset_version": row["ruleset_version"],
        "reasons": explanation["reasons"],
        "rules": explanation["rules"],
        "shadow_rules": explanation["shadow_rules"],
        "features": explanation["features"],
        "errors": row["errors"],
        "latency_ms": row["latency_ms"],
        "ts": row["ts"].isoformat(),
        "created_at": row["created_at"].isoformat(),
        "label": row.get("label"),
    }


class Tripwire:
    def __init__(self, pool: Pool):
        self.pool = pool
        self.cache = RulesetCache()

    # -- rulesets -----------------------------------------------------------
    def create_ruleset(self, definition: RulesetDef, created_by: str, notes: str = "") -> dict[str, Any]:
        compile_ruleset(definition)  # raises RulesetCompileError
        with self.pool.connection() as conn:
            row = conn.execute(
                "INSERT INTO rulesets (name, definition, notes, created_by) VALUES (%s, %s, %s, %s)"
                " RETURNING version, name, created_at",
                (definition.name, Jsonb(definition.model_dump(mode="json")), notes, created_by),
            ).fetchone()
        assert row is not None
        return {"version": row["version"], "name": row["name"], "created_at": row["created_at"].isoformat()}

    def list_rulesets(self) -> list[dict[str, Any]]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT r.version, r.name, r.notes, r.created_by, r.created_at,"
                " jsonb_array_length(r.definition->'rules') AS rule_count,"
                " (a.version IS NOT NULL) AS active"
                " FROM rulesets r LEFT JOIN ruleset_active a ON a.version = r.version"
                " ORDER BY r.version DESC"
            ).fetchall()
        return [{**r, "created_at": r["created_at"].isoformat()} for r in rows]

    def get_ruleset(self, version: int) -> dict[str, Any]:
        with self.pool.connection() as conn:
            row = conn.execute(
                "SELECT r.version, r.definition, r.notes, r.created_by, r.created_at,"
                " (a.version IS NOT NULL) AS active"
                " FROM rulesets r LEFT JOIN ruleset_active a ON a.version = r.version"
                " WHERE r.version = %s",
                (version,),
            ).fetchone()
        if row is None:
            raise NotFound(f"ruleset version {version} not found")
        return {**row, "created_at": row["created_at"].isoformat()}

    def active_version(self, conn: Conn) -> int | None:
        row = conn.execute("SELECT version FROM ruleset_active").fetchone()
        return int(row["version"]) if row else None

    def activate(self, version: int, activated_by: str) -> dict[str, Any]:
        with self.pool.connection() as conn, conn.transaction():
            if conn.execute("SELECT 1 FROM rulesets WHERE version = %s", (version,)).fetchone() is None:
                raise NotFound(f"ruleset version {version} not found")
            prev_row = conn.execute("SELECT version FROM ruleset_active FOR UPDATE").fetchone()
            previous = prev_row["version"] if prev_row else None
            conn.execute(
                "INSERT INTO ruleset_active (id, version, activated_by, activated_at)"
                " VALUES (true, %s, %s, now())"
                " ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version,"
                " activated_by = EXCLUDED.activated_by, activated_at = now()",
                (version, activated_by),
            )
            conn.execute(
                "INSERT INTO ruleset_activations (version, previous, activated_by) VALUES (%s, %s, %s)",
                (version, previous, activated_by),
            )
        return {"active_version": version, "previous_version": previous}

    # -- decisions ----------------------------------------------------------
    def decide(self, txn: Transaction) -> DecisionOutcome:
        started = time.perf_counter()
        fields = flatten(txn)
        phash = payload_hash(txn)
        with self.pool.connection() as conn, conn.transaction():
            # Serialise retries of the same txn_id so idempotency holds under races.
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 11))", ("txn:" + txn.txn_id,))
            existing = conn.execute(
                "SELECT d.*, l.label FROM decisions d LEFT JOIN labels l USING (txn_id) WHERE d.txn_id = %s",
                (txn.txn_id,),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != phash:
                    raise Conflict(f"txn_id {txn.txn_id} was already scored with a different payload")
                return DecisionOutcome(_decision_body(existing), replayed=True)

            version = self.active_version(conn)
            if version is None:
                raise NoActiveRuleset("no ruleset is active; create and activate one first")
            ruleset = self.cache.get(conn, version)
            store = PostgresFeatureStore(conn)
            store.lock_entities(ruleset.group_fields, fields)
            scored = engine.score(ruleset, store, txn.txn_id, txn.timestamp, fields)
            d = scored.decision
            latency = round((time.perf_counter() - started) * 1000, 3)
            explanation = {
                "reasons": d.reasons,
                "rules": [h.to_dict() for h in d.hits],
                "shadow_rules": [h.to_dict() for h in d.shadow_hits],
                "features": scored.features,
            }
            row = conn.execute(
                "INSERT INTO decisions (txn_id, ts, payload, payload_hash, fields, action, score,"
                " ruleset_version, matched_active, matched_shadow, explanation, errors, latency_ms)"
                " VALUES (%s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *",
                (
                    txn.txn_id,
                    txn.timestamp,
                    canonical_json(txn),
                    phash,
                    Jsonb(fields),
                    d.action,
                    d.score,
                    version,
                    d.matched_active,
                    d.matched_shadow,
                    Jsonb(explanation),
                    Jsonb(d.errors),
                    latency,
                ),
            ).fetchone()
            assert row is not None
            if d.action == "review":
                conn.execute(
                    "INSERT INTO cases (txn_id, status, priority) VALUES (%s, 'open', %s)",
                    (txn.txn_id, d.score),
                )
        return DecisionOutcome(_decision_body({**row, "label": None}), replayed=False)

    def get_decision(self, txn_id: str) -> dict[str, Any]:
        with self.pool.connection() as conn:
            row = conn.execute(
                "SELECT d.*, l.label FROM decisions d LEFT JOIN labels l USING (txn_id) WHERE d.txn_id = %s",
                (txn_id,),
            ).fetchone()
        if row is None:
            raise NotFound(f"decision {txn_id} not found")
        return _decision_body(row)

    def list_decisions(self, action: str | None, limit: int) -> list[dict[str, Any]]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT d.*, l.label FROM decisions d LEFT JOIN labels l USING (txn_id)"
                " WHERE (%(action)s::text IS NULL OR d.action = %(action)s)"
                " ORDER BY d.created_at DESC, d.txn_id LIMIT %(limit)s",
                {"action": action, "limit": limit},
            ).fetchall()
        return [_decision_body(r) for r in rows]

    # -- labels -------------------------------------------------------------
    @staticmethod
    def _upsert_label(conn: Conn, txn_id: str, label: str, source: str, by: str) -> bool:
        """Chargebacks are ground truth: an analyst label never overwrites one."""
        cur = conn.execute(
            "INSERT INTO labels (txn_id, label, source, labeled_by) VALUES (%s, %s, %s, %s)"
            " ON CONFLICT (txn_id) DO UPDATE SET label = EXCLUDED.label, source = EXCLUDED.source,"
            " labeled_by = EXCLUDED.labeled_by, labeled_at = now()"
            " WHERE labels.source <> 'chargeback' OR EXCLUDED.source = 'chargeback'",
            (txn_id, label, source, by),
        )
        return cur.rowcount == 1

    def add_label(self, txn_id: str, label: str, source: str, by: str) -> dict[str, Any]:
        with self.pool.connection() as conn, conn.transaction():
            if conn.execute("SELECT 1 FROM decisions WHERE txn_id = %s", (txn_id,)).fetchone() is None:
                raise NotFound(f"decision {txn_id} not found")
            applied = self._upsert_label(conn, txn_id, label, source, by)
            current = conn.execute("SELECT label, source FROM labels WHERE txn_id = %s", (txn_id,)).fetchone()
        assert current is not None
        return {"txn_id": txn_id, "applied": applied, "label": current["label"], "source": current["source"]}

    # -- cases --------------------------------------------------------------
    def claim_case(self, analyst: str) -> dict[str, Any] | None:
        """Hand the highest-priority open (or lease-expired) case to an analyst.

        FOR UPDATE SKIP LOCKED lets many analysts claim concurrently without
        ever receiving the same case; expired leases are reclaimed so a case
        abandoned by a closed browser tab returns to the queue.
        """
        with self.pool.connection() as conn, conn.transaction():
            row = conn.execute(
                "WITH next AS ("
                "  SELECT id FROM cases"
                "  WHERE status = 'open' OR (status = 'claimed' AND lease_until < now())"
                "  ORDER BY priority DESC, created_at, id"
                "  LIMIT 1 FOR UPDATE SKIP LOCKED)"
                " UPDATE cases c SET status = 'claimed', assignee = %s, lease_until = now() + %s"
                " FROM next WHERE c.id = next.id RETURNING c.*",
                (analyst, CASE_LEASE),
            ).fetchone()
        if row is None:
            return None
        return self._case_body(row, include_decision=True)

    def resolve_case(self, case_id: int, analyst: str, resolution: str, note: str | None) -> dict[str, Any]:
        with self.pool.connection() as conn, conn.transaction():
            row = conn.execute(
                "SELECT *, lease_until < now() AS expired FROM cases WHERE id = %s FOR UPDATE",
                (case_id,),
            ).fetchone()
            if row is None:
                raise NotFound(f"case {case_id} not found")
            if row["status"] == "resolved":
                raise Conflict(f"case {case_id} is already resolved")
            if row["status"] != "claimed" or row["assignee"] != analyst:
                raise Conflict(f"case {case_id} is not claimed by {analyst}")
            if row["expired"]:
                raise Conflict(f"lease on case {case_id} expired; claim it again")
            updated = conn.execute(
                "UPDATE cases SET status = 'resolved', resolution = %s, note = %s, resolved_at = now(),"
                " lease_until = NULL WHERE id = %s RETURNING *",
                (resolution, note, case_id),
            ).fetchone()
            self._upsert_label(conn, row["txn_id"], resolution, "analyst", analyst)
        assert updated is not None
        return self._case_body(updated)

    def list_cases(self, status: str | None, limit: int) -> list[dict[str, Any]]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM cases WHERE (%(s)s::text IS NULL OR status = %(s)s)"
                " ORDER BY (status = 'resolved'), priority DESC, created_at LIMIT %(l)s",
                {"s": status, "l": limit},
            ).fetchall()
        return [self._case_body(r) for r in rows]

    def _case_body(self, row: dict[str, Any], include_decision: bool = False) -> dict[str, Any]:
        body = {
            "id": row["id"],
            "txn_id": row["txn_id"],
            "status": row["status"],
            "priority": row["priority"],
            "assignee": row["assignee"],
            "lease_until": row["lease_until"].isoformat() if row["lease_until"] else None,
            "resolution": row["resolution"],
            "note": row["note"],
            "created_at": row["created_at"].isoformat(),
        }
        if include_decision:
            body["decision"] = self.get_decision(row["txn_id"])
        return body

    # -- stats --------------------------------------------------------------
    def rule_stats(self, version: int | None) -> dict[str, Any]:
        with self.pool.connection() as conn:
            if version is None:
                version = self.active_version(conn)
            if version is None:
                return {"ruleset_version": None, "totals": {}, "rules": []}
            totals = conn.execute(
                "SELECT count(*) AS decisions,"
                " count(*) FILTER (WHERE action = 'block') AS blocked,"
                " count(*) FILTER (WHERE action = 'review') AS reviewed,"
                " count(l.label) FILTER (WHERE l.label = 'fraud') AS fraud_labeled,"
                " count(l.label) FILTER (WHERE l.label = 'legit') AS legit_labeled,"
                " coalesce(percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms), 0) AS p50_ms,"
                " coalesce(percentile_cont(0.99) WITHIN GROUP (ORDER BY latency_ms), 0) AS p99_ms"
                " FROM decisions d LEFT JOIN labels l USING (txn_id) WHERE d.ruleset_version = %s",
                (version,),
            ).fetchone()
            rows = conn.execute(
                "WITH hits AS ("
                "  SELECT unnest(matched_active) AS rule_id, 'active' AS mode, txn_id"
                "  FROM decisions WHERE ruleset_version = %(v)s"
                "  UNION ALL"
                "  SELECT unnest(matched_shadow), 'shadow', txn_id"
                "  FROM decisions WHERE ruleset_version = %(v)s)"
                " SELECT rule_id, mode, count(*) AS hits,"
                " count(*) FILTER (WHERE l.label = 'fraud') AS true_positives,"
                " count(*) FILTER (WHERE l.label = 'legit') AS false_positives"
                " FROM hits LEFT JOIN labels l USING (txn_id)"
                " GROUP BY rule_id, mode ORDER BY hits DESC, rule_id",
                {"v": version},
            ).fetchall()
        assert totals is not None
        fraud = totals["fraud_labeled"]
        out = []
        for r in rows:
            labeled = r["true_positives"] + r["false_positives"]
            out.append(
                {
                    **r,
                    "precision": round(r["true_positives"] / labeled, 4) if labeled else None,
                    "recall": round(r["true_positives"] / fraud, 4) if fraud else None,
                }
            )
        totals_out = {
            **totals,
            "p50_ms": round(float(totals["p50_ms"]), 2),
            "p99_ms": round(float(totals["p99_ms"]), 2),
        }
        return {"ruleset_version": version, "totals": totals_out, "rules": out}

    # -- backtest -----------------------------------------------------------
    def backtest(
        self,
        candidate_version: int | None,
        candidate_def: RulesetDef | None,
        start: datetime | None,
        end: datetime | None,
        limit: int,
    ) -> dict[str, Any]:
        with self.pool.connection() as conn:
            if candidate_def is not None:
                candidate = compile_ruleset(candidate_def)
            else:
                assert candidate_version is not None
                candidate = self.cache.get(conn, candidate_version)
            active = self.active_version(conn)
            baseline = self.cache.get(conn, active) if active is not None else None
            if baseline is not None and candidate_version == active:
                baseline = None
            bounds = conn.execute("SELECT min(ts) AS lo, max(ts) AS hi FROM decisions").fetchone()
            assert bounds is not None
            if bounds["lo"] is None:
                return {"error": "no traffic recorded yet", "candidate": None}
            start = start or bounds["lo"]
            end = end or bounds["hi"]
            assert start is not None and end is not None
            warm = max(candidate.max_window, baseline.max_window if baseline else 0)
            rows = conn.execute(
                "SELECT d.txn_id, d.ts, d.fields, l.label FROM decisions d"
                " LEFT JOIN labels l USING (txn_id)"
                " WHERE d.ts > %s::timestamptz - make_interval(secs => %s) AND d.ts <= %s"
                " ORDER BY d.ts, d.txn_id LIMIT %s",
                (start, warm, end, limit),
            ).fetchall()
        txns = [ReplayTxn(r["txn_id"], r["ts"], r["fields"], r["label"]) for r in rows]
        report = run_backtest(candidate, txns, start, baseline)
        report["candidate_version"] = candidate_version
        report["baseline_version"] = baseline.version if baseline else None
        report["window_end"] = end.isoformat()
        report["truncated"] = len(rows) >= limit
        return report

    # -- maintenance --------------------------------------------------------
    def prune_features(self, now: datetime) -> int:
        from .dsl import MAX_WINDOW_SECONDS

        with self.pool.connection() as conn:
            return PostgresFeatureStore(conn).prune(now - timedelta(seconds=MAX_WINDOW_SECONDS))
