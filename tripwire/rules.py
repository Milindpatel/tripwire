"""Rulesets: definition, compilation and decisioning.

A ruleset is an immutable, versioned list of rules plus score thresholds.
Each rule has a condition in the tripwire DSL, an action and a score:

    action   effect when the rule fires (mode=active)
    ------   ----------------------------------------
    block    decision is at least BLOCK
    review   decision is at least REVIEW (opens an analyst case)
    score    only contributes its score
    allow    hard override: decision is ALLOW regardless of other rules
             (used for allow-lists; still recorded for audit)

Scores of firing active rules are summed (capped at 100) and compared to the
ruleset's review/block thresholds, so several weak signals can add up to a
block without any single rule being decisive. ``mode: shadow`` rules are
evaluated and recorded but never affect the outcome, which is how new rules
are trialled on live traffic before activation.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .dsl import Diagnostic, DSLError, VelocitySpec, check, evaluate, parse
from .dsl.ast import Node
from .schema import DEFAULT_GROUP_FIELDS, FIELD_SCHEMA

ACTION_SEVERITY = {"allow": 0, "review": 1, "block": 2}


class RuleDef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    description: str = Field(default="", max_length=500)
    when: str = Field(min_length=1, max_length=4000)
    action: Literal["block", "review", "score", "allow"] = "score"
    score: int = Field(default=0, ge=0, le=100)
    mode: Literal["active", "shadow"] = "active"
    tags: list[str] = Field(default_factory=list, max_length=10)


class RulesetDef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    review_threshold: int = Field(default=50, ge=1, le=100)
    block_threshold: int = Field(default=90, ge=1, le=100)
    rules: list[RuleDef] = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def _consistent(self) -> RulesetDef:
        if self.review_threshold > self.block_threshold:
            raise ValueError("review_threshold must not exceed block_threshold")
        seen: set[str] = set()
        for r in self.rules:
            if r.id in seen:
                raise ValueError(f"duplicate rule id '{r.id}'")
            seen.add(r.id)
        return self


@dataclass
class RuleDiagnostic:
    rule_id: str
    diagnostic: Diagnostic
    rendered: str

    def to_dict(self) -> dict[str, object]:
        return {"rule_id": self.rule_id, **self.diagnostic.to_dict(), "rendered": self.rendered}


class RulesetCompileError(Exception):
    def __init__(self, errors: list[RuleDiagnostic]):
        self.errors = errors
        super().__init__(f"{len(errors)} rule error(s)")


@dataclass
class CompiledRule:
    definition: RuleDef
    ast: Node
    specs: set[VelocitySpec]


@dataclass
class RuleHit:
    id: str
    action: str
    score: int
    mode: str
    facts: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "action": self.action,
            "score": self.score,
            "mode": self.mode,
            "facts": self.facts,
        }


@dataclass
class Decision:
    action: str
    score: int
    reasons: list[str]
    hits: list[RuleHit]
    shadow_hits: list[RuleHit]
    errors: list[dict[str, str]] = field(default_factory=list)
    eval_ms: float = 0.0

    @property
    def matched_active(self) -> list[str]:
        return [h.id for h in self.hits]

    @property
    def matched_shadow(self) -> list[str]:
        return [h.id for h in self.shadow_hits]


@dataclass
class CompiledRuleset:
    definition: RulesetDef
    rules: list[CompiledRule]
    version: int | None = None

    @property
    def specs(self) -> set[VelocitySpec]:
        out: set[VelocitySpec] = set()
        for r in self.rules:
            out |= r.specs
        return out

    @property
    def group_fields(self) -> list[str]:
        groups = set(DEFAULT_GROUP_FIELDS) | {s.group for s in self.specs}
        return sorted(groups)

    @property
    def max_window(self) -> int:
        return max((s.window for s in self.specs), default=0)

    def evaluate(self, fields: Mapping[str, Any], features: Mapping[str, float | None]) -> Decision:
        started = time.perf_counter()
        hits: list[RuleHit] = []
        shadow: list[RuleHit] = []
        errors: list[dict[str, str]] = []
        for rule in self.rules:
            d = rule.definition
            try:
                result = evaluate(d.when, rule.ast, fields, features)
            except Exception as exc:  # a broken rule must never take down scoring
                errors.append({"rule_id": d.id, "error": f"{type(exc).__name__}: {exc}"})
                continue
            if result.value is True:
                hit = RuleHit(d.id, d.action, d.score, d.mode, result.facts)
                (hits if d.mode == "active" else shadow).append(hit)
        decision = combine(self.definition, hits)
        decision.shadow_hits = shadow
        decision.errors = errors
        decision.eval_ms = round((time.perf_counter() - started) * 1000, 3)
        return decision


def combine(ruleset: RulesetDef, hits: list[RuleHit]) -> Decision:
    score = min(100, sum(h.score for h in hits))
    allow = [h for h in hits if h.action == "allow"]
    if allow:
        return Decision("allow", score, [f"allow-listed by {h.id}" for h in allow], hits, [])
    action = "allow"
    reasons: list[str] = []
    for h in hits:
        if h.action in ("block", "review"):
            reasons.append(f"{h.id} -> {h.action}")
            if ACTION_SEVERITY[h.action] > ACTION_SEVERITY[action]:
                action = h.action
    if score >= ruleset.block_threshold:
        reasons.append(f"score {score} >= block threshold {ruleset.block_threshold}")
        action = "block"
    elif score >= ruleset.review_threshold and ACTION_SEVERITY[action] < ACTION_SEVERITY["review"]:
        reasons.append(f"score {score} >= review threshold {ruleset.review_threshold}")
        action = "review"
    return Decision(action, score, reasons, hits, [])


def compile_ruleset(definition: RulesetDef, version: int | None = None) -> CompiledRuleset:
    """Parse and type-check every rule, collecting *all* errors before failing."""
    compiled: list[CompiledRule] = []
    errors: list[RuleDiagnostic] = []
    for r in definition.rules:
        try:
            ast = parse(r.when)
            specs = check(ast, FIELD_SCHEMA)
        except DSLError as e:
            errors.extend(RuleDiagnostic(r.id, d, d.render(r.when)) for d in e.diagnostics)
            continue
        compiled.append(CompiledRule(r, ast, specs))
    if errors:
        raise RulesetCompileError(errors)
    return CompiledRuleset(definition, compiled, version)


def describe_window(seconds: int) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"
