import os

import psycopg
import pytest
from fastapi.testclient import TestClient

from tripwire.api import Settings, create_app, load_default_ruleset
from tripwire.db import make_pool, migrate
from tripwire.service import Tripwire

DSN = os.environ.get(
    "TRIPWIRE_TEST_DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/tripwire_test"
)


def _available() -> bool:
    try:
        with psycopg.connect(DSN, connect_timeout=3):
            return True
    except psycopg.OperationalError:
        return False


pytestmark = pytest.mark.integration

if not _available():  # pragma: no cover
    pytest.skip(f"PostgreSQL not reachable at {DSN}", allow_module_level=True)


@pytest.fixture(scope="session")
def pool():
    p = make_pool(DSN, max_size=20)
    with p.connection() as conn:
        conn.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        migrate(conn)
    yield p
    p.close()


@pytest.fixture()
def svc(pool):
    with pool.connection() as conn:
        conn.execute(
            "TRUNCATE cases, labels, decisions, feature_events, ruleset_activations, ruleset_active,"
            " rulesets RESTART IDENTITY CASCADE"
        )
    return Tripwire(pool)


@pytest.fixture()
def seeded(svc):
    created = svc.create_ruleset(load_default_ruleset(), "test")
    svc.activate(created["version"], "test")
    return svc


@pytest.fixture()
def client(seeded):
    app = create_app(Settings(seed_default_ruleset=False), service=seeded)
    with TestClient(app) as c:
        yield c
