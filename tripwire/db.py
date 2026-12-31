"""Connection pool and forward-only, advisory-locked schema migrations."""

from __future__ import annotations

import psycopg
from psycopg.rows import DictRow, dict_row
from psycopg_pool import ConnectionPool

Conn = psycopg.Connection[DictRow]
Pool = ConnectionPool[Conn]

MIGRATION_LOCK = 0x7419_7731  # arbitrary constant: serialises concurrent migrators

MIGRATIONS: list[str] = [
    # 1: core schema
    """
    CREATE TABLE rulesets (
        version     serial PRIMARY KEY,
        name        text NOT NULL,
        definition  jsonb NOT NULL,
        notes       text NOT NULL DEFAULT '',
        created_by  text NOT NULL DEFAULT 'system',
        created_at  timestamptz NOT NULL DEFAULT now()
    );

    -- single-row pointer to the live version
    CREATE TABLE ruleset_active (
        id            boolean PRIMARY KEY DEFAULT true CHECK (id),
        version       integer NOT NULL REFERENCES rulesets(version),
        activated_by  text NOT NULL,
        activated_at  timestamptz NOT NULL DEFAULT now()
    );

    CREATE TABLE ruleset_activations (
        id            bigserial PRIMARY KEY,
        version       integer NOT NULL REFERENCES rulesets(version),
        previous      integer REFERENCES rulesets(version),
        activated_by  text NOT NULL,
        activated_at  timestamptz NOT NULL DEFAULT now()
    );

    CREATE TABLE feature_events (
        id           bigserial PRIMARY KEY,
        group_field  text NOT NULL,
        group_value  text NOT NULL,
        ts           timestamptz NOT NULL,
        txn_id       text NOT NULL,
        amount       numeric(16, 2) NOT NULL,
        fields       jsonb NOT NULL
    );
    CREATE INDEX feature_events_lookup ON feature_events (group_field, group_value, ts);
    CREATE INDEX feature_events_ts ON feature_events (ts);

    CREATE TABLE decisions (
        txn_id           text PRIMARY KEY,
        ts               timestamptz NOT NULL,
        payload          jsonb NOT NULL,
        payload_hash     text NOT NULL,
        fields           jsonb NOT NULL,
        action           text NOT NULL CHECK (action IN ('allow', 'review', 'block')),
        score            integer NOT NULL,
        ruleset_version  integer NOT NULL REFERENCES rulesets(version),
        matched_active   text[] NOT NULL,
        matched_shadow   text[] NOT NULL,
        explanation      jsonb NOT NULL,
        errors           jsonb NOT NULL,
        latency_ms       real NOT NULL,
        created_at       timestamptz NOT NULL DEFAULT now()
    );
    CREATE INDEX decisions_ts ON decisions (ts);
    CREATE INDEX decisions_recent ON decisions (created_at DESC);
    CREATE INDEX decisions_action ON decisions (action, created_at DESC);

    CREATE TABLE labels (
        txn_id      text PRIMARY KEY REFERENCES decisions(txn_id),
        label       text NOT NULL CHECK (label IN ('fraud', 'legit')),
        source      text NOT NULL CHECK (source IN ('analyst', 'chargeback', 'customer')),
        labeled_by  text NOT NULL,
        labeled_at  timestamptz NOT NULL DEFAULT now()
    );

    CREATE TABLE cases (
        id           bigserial PRIMARY KEY,
        txn_id       text NOT NULL UNIQUE REFERENCES decisions(txn_id),
        status       text NOT NULL CHECK (status IN ('open', 'claimed', 'resolved')),
        priority     integer NOT NULL,
        assignee     text,
        lease_until  timestamptz,
        resolution   text CHECK (resolution IN ('fraud', 'legit')),
        note         text,
        created_at   timestamptz NOT NULL DEFAULT now(),
        resolved_at  timestamptz
    );
    CREATE INDEX cases_queue ON cases (priority DESC, created_at) WHERE status <> 'resolved';
    """,
]


def migrate(conn: Conn) -> int:
    """Apply pending migrations. Safe to call from many replicas at once."""
    applied = 0
    with conn.transaction():
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (MIGRATION_LOCK,))
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            " version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
        )
        row = conn.execute("SELECT coalesce(max(version), 0) AS v FROM schema_migrations").fetchone()
        current = int(row["v"]) if row else 0
        for i, sql in enumerate(MIGRATIONS, start=1):
            if i <= current:
                continue
            conn.execute(sql)
            conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (i,))
            applied += 1
    return applied


def make_pool(dsn: str, min_size: int = 1, max_size: int = 10) -> Pool:
    pool = ConnectionPool(
        dsn,
        connection_class=Conn,
        min_size=min_size,
        max_size=max_size,
        kwargs={"row_factory": dict_row, "autocommit": True},
        open=True,
    )
    pool.wait()
    return pool
