"""HTTP API (FastAPI)."""

from __future__ import annotations

import hmac
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from importlib import resources
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .db import make_pool, migrate
from .rules import RuleDef, RulesetCompileError, RulesetDef, compile_ruleset
from .schema import FIELD_SCHEMA, Transaction
from .service import Conflict, NoActiveRuleset, NotFound, Tripwire


class Settings(BaseModel):
    database_url: str = "postgresql://localhost:5432/tripwire"  # override with DATABASE_URL
    api_key: str | None = None
    seed_default_ruleset: bool = True
    pool_size: int = 10

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            database_url=os.environ.get("DATABASE_URL", cls.model_fields["database_url"].default),
            api_key=os.environ.get("TRIPWIRE_API_KEY") or None,
            seed_default_ruleset=os.environ.get("TRIPWIRE_SEED_DEFAULT", "1") not in ("0", "false"),
            pool_size=int(os.environ.get("TRIPWIRE_POOL_SIZE", "10")),
        )


def load_default_ruleset() -> RulesetDef:
    text = resources.files("tripwire").joinpath("default_ruleset.json").read_text()
    return RulesetDef.model_validate_json(text)


# -- request models -------------------------------------------------------------
class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateRuleset(_In):
    definition: RulesetDef
    notes: str = Field(default="", max_length=1000)
    created_by: str = Field(default="api", min_length=1, max_length=100)
    activate: bool = False


class Activate(_In):
    activated_by: str = Field(min_length=1, max_length=100)


class BacktestRequest(_In):
    definition: RulesetDef | None = None
    start: datetime | None = None
    end: datetime | None = None
    limit: int = Field(default=50_000, ge=1, le=500_000)


class LabelIn(_In):
    txn_id: str = Field(min_length=1, max_length=64)
    label: Literal["fraud", "legit"]
    source: Literal["analyst", "chargeback", "customer"] = "chargeback"
    labeled_by: str = Field(default="api", min_length=1, max_length=100)


class ClaimIn(_In):
    analyst: str = Field(min_length=1, max_length=100)


class ResolveIn(_In):
    analyst: str = Field(min_length=1, max_length=100)
    resolution: Literal["fraud", "legit"]
    note: str | None = Field(default=None, max_length=2000)


class ValidateIn(_In):
    definition: RulesetDef | None = None
    rule: str | None = Field(default=None, max_length=4000)

    @model_validator(mode="after")
    def _one(self) -> ValidateIn:
        if (self.definition is None) == (self.rule is None):
            raise ValueError("provide exactly one of 'definition' or 'rule'")
        return self


def _service(request: Request) -> Tripwire:
    return request.app.state.svc


# Module level so FastAPI can resolve the (postponed) annotation.
Svc = Annotated[Tripwire, Depends(_service)]


def create_app(settings: Settings | None = None, service: Tripwire | None = None) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        owned = None
        svc = service
        if svc is None:
            owned = make_pool(settings.database_url, max_size=settings.pool_size)
            with owned.connection() as conn:
                migrate(conn)
            svc = Tripwire(owned)
        if settings.seed_default_ruleset and not svc.list_rulesets():
            created = svc.create_ruleset(load_default_ruleset(), "seed", "bundled default ruleset")
            svc.activate(created["version"], "seed")
        app.state.svc = svc
        try:
            yield
        finally:
            if owned is not None:
                owned.close()

    app = FastAPI(
        title="tripwire",
        version="0.1.0",
        summary="Real-time fraud decisioning with an explainable rule language",
        lifespan=lifespan,
    )

    def auth(x_api_key: Annotated[str | None, Header()] = None) -> None:
        if settings.api_key and not (
            x_api_key and hmac.compare_digest(x_api_key.encode(), settings.api_key.encode())
        ):
            raise HTTPException(401, "missing or invalid X-API-Key")

    guarded = [Depends(auth)]

    @app.exception_handler(NotFound)
    async def _nf(_: Request, exc: NotFound) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=404)

    @app.exception_handler(Conflict)
    async def _cf(_: Request, exc: Conflict) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.exception_handler(NoActiveRuleset)
    async def _na(_: Request, exc: NoActiveRuleset) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=503)

    @app.exception_handler(RulesetCompileError)
    async def _ce(_: Request, exc: RulesetCompileError) -> JSONResponse:
        return JSONResponse(
            {"detail": "ruleset failed to compile", "errors": [e.to_dict() for e in exc.errors]},
            status_code=422,
        )

    @app.get("/healthz")
    def healthz(s: Svc) -> dict[str, Any]:
        with s.pool.connection() as conn:
            version = s.active_version(conn)
        return {"status": "ok", "active_ruleset": version}

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard() -> str:
        return resources.files("tripwire").joinpath("static/index.html").read_text()

    # decisions
    @app.post("/v1/decisions", dependencies=guarded)
    def decide(txn: Transaction, s: Svc, response: Response) -> dict[str, Any]:
        outcome = s.decide(txn)
        response.headers["Idempotent-Replayed"] = "true" if outcome.replayed else "false"
        return outcome.body

    @app.get("/v1/decisions", dependencies=guarded)
    def list_decisions(
        s: Svc,
        action: Literal["allow", "review", "block"] | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
    ) -> list[dict[str, Any]]:
        return s.list_decisions(action, limit)

    @app.get("/v1/decisions/{txn_id}", dependencies=guarded)
    def get_decision(txn_id: str, s: Svc) -> dict[str, Any]:
        return s.get_decision(txn_id)

    # rulesets
    @app.get("/v1/schema")
    def schema() -> dict[str, Any]:
        return {"fields": {k: str(v) for k, v in FIELD_SCHEMA.items()}}

    @app.post("/v1/rulesets/validate", dependencies=guarded)
    def validate(body: ValidateIn) -> dict[str, Any]:
        definition = body.definition or RulesetDef(
            name="adhoc",
            rules=[RuleDef(id="adhoc_rule", when=body.rule or "")],
        )
        try:
            compiled = compile_ruleset(definition)
        except RulesetCompileError as e:
            return {"valid": False, "errors": [x.to_dict() for x in e.errors]}
        return {
            "valid": True,
            "errors": [],
            "features": sorted(s.key() for s in compiled.specs),
            "max_window_seconds": compiled.max_window,
        }

    @app.post("/v1/rulesets", status_code=201, dependencies=guarded)
    def create_ruleset(body: CreateRuleset, s: Svc) -> dict[str, Any]:
        created = s.create_ruleset(body.definition, body.created_by, body.notes)
        if body.activate:
            s.activate(created["version"], body.created_by)
            created["active"] = True
        return created

    @app.get("/v1/rulesets", dependencies=guarded)
    def list_rulesets(s: Svc) -> list[dict[str, Any]]:
        return s.list_rulesets()

    @app.get("/v1/rulesets/{version}", dependencies=guarded)
    def get_ruleset(version: int, s: Svc) -> dict[str, Any]:
        return s.get_ruleset(version)

    @app.post("/v1/rulesets/{version}/activate", dependencies=guarded)
    def activate(version: int, body: Activate, s: Svc) -> dict[str, Any]:
        return s.activate(version, body.activated_by)

    @app.post("/v1/rulesets/{version}/backtest", dependencies=guarded)
    def backtest_version(version: int, body: BacktestRequest, s: Svc) -> dict[str, Any]:
        s.get_ruleset(version)
        return s.backtest(version, None, body.start, body.end, body.limit)

    @app.post("/v1/backtest", dependencies=guarded)
    def backtest_draft(body: BacktestRequest, s: Svc) -> dict[str, Any]:
        if body.definition is None:
            raise HTTPException(422, "definition is required for a draft backtest")
        return s.backtest(None, body.definition, body.start, body.end, body.limit)

    # labels & cases
    @app.post("/v1/labels", dependencies=guarded)
    def add_label(body: LabelIn, s: Svc) -> dict[str, Any]:
        return s.add_label(body.txn_id, body.label, body.source, body.labeled_by)

    @app.post("/v1/cases/claim", dependencies=guarded)
    def claim(body: ClaimIn, s: Svc) -> Any:
        case = s.claim_case(body.analyst)
        if case is None:
            return Response(status_code=204)
        return case

    @app.post("/v1/cases/{case_id}/resolve", dependencies=guarded)
    def resolve(case_id: int, body: ResolveIn, s: Svc) -> dict[str, Any]:
        return s.resolve_case(case_id, body.analyst, body.resolution, body.note)

    @app.get("/v1/cases", dependencies=guarded)
    def list_cases(
        s: Svc,
        status: Literal["open", "claimed", "resolved"] | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
    ) -> list[dict[str, Any]]:
        return s.list_cases(status, limit)

    @app.get("/v1/stats/rules", dependencies=guarded)
    def rule_stats(s: Svc, version: int | None = None) -> dict[str, Any]:
        return s.rule_stats(version)

    @app.post("/v1/maintenance/prune", dependencies=guarded)
    def prune(s: Svc) -> dict[str, Any]:
        return {"deleted_events": s.prune_features(datetime.now(UTC))}

    return app


def main() -> None:  # pragma: no cover
    import uvicorn

    uvicorn.run(
        "tripwire.api:create_app",
        factory=True,
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", "8000")),
    )
