"""Type checker and static analysis.

Besides assigning a type to every node it:
  * rejects unknown fields with a "did you mean" hint,
  * enforces that velocity functions take *field references* (not computed
    values) for their entity key, and *duration literals* for their window,
  * caps windows at MAX_WINDOW so storage retention is bounded,
  * extracts the set of VelocitySpecs a rule needs, so features can be
    computed in one batched query per entity before evaluation.
"""

from __future__ import annotations

import difflib
from collections.abc import Mapping
from dataclasses import dataclass

from .ast import Binary, Call, Duration, FieldRef, ListLit, Literal, Node, Unary
from .errors import Diagnostic, DSLError
from .types import BOOL, DURATION, EMPTY_LIST, NUMBER, STRING, Type, list_of

MAX_WINDOW_SECONDS = 30 * 86400
VELOCITY_FUNCS = {"count", "sum", "avg", "distinct"}


@dataclass(frozen=True)
class VelocitySpec:
    """One windowed aggregate over the event history of an entity.

    op:       count | sum | avg | distinct
    group:    field path whose value identifies the entity (e.g. card.id)
    window:   seconds; the window is (ts - window, ts], inclusive of the
              transaction being scored
    of:       for distinct: field path whose distinct values are counted
    """

    op: str
    group: str
    window: int
    of: str | None = None

    def key(self) -> str:
        of = f",{self.of}" if self.of else ""
        return f"{self.op}({self.group}{of},{self.window}s)"


FieldSchema = Mapping[str, Type]


class Checker:
    def __init__(self, schema: FieldSchema):
        self.schema = schema
        self.diagnostics: list[Diagnostic] = []
        self.specs: set[VelocitySpec] = set()

    def fail(self, node: Node, message: str, hint: str | None = None) -> None:
        self.diagnostics.append(Diagnostic(message, node.span, hint))

    def check_root(self, node: Node) -> None:
        t = self.check(node)
        if t is not None and t != BOOL:
            self.fail(node, f"rule condition must be bool, but this expression is {t}")
        if self.diagnostics:
            raise DSLError(self.diagnostics)

    def check(self, node: Node) -> Type | None:
        t = self._check(node)
        node.type = t
        return t

    # Each branch returns None after recording a diagnostic so checking can
    # continue and report several independent errors at once.
    def _check(self, node: Node) -> Type | None:
        if isinstance(node, Literal):
            if isinstance(node.value, bool):
                return BOOL
            if isinstance(node.value, (int, float)):
                return NUMBER
            return STRING
        if isinstance(node, Duration):
            if node.seconds <= 0:
                self.fail(node, "duration must be positive")
            return DURATION
        if isinstance(node, FieldRef):
            return self.check_field(node)
        if isinstance(node, ListLit):
            return self.check_list(node)
        if isinstance(node, Unary):
            t = self.check(node.operand)
            want = BOOL if node.op == "not" else NUMBER
            if t is not None and t != want:
                self.fail(node, f"'{node.op}' expects {want}, got {t}")
                return None
            return want
        if isinstance(node, Binary):
            return self.check_binary(node)
        if isinstance(node, Call):
            return self.check_call(node)
        raise AssertionError(f"unknown node {node!r}")

    def check_field(self, node: FieldRef) -> Type | None:
        t = self.schema.get(node.path)
        if t is None:
            close = difflib.get_close_matches(node.path, list(self.schema), n=1, cutoff=0.6)
            hint = f"did you mean '{close[0]}'?" if close else None
            self.fail(node, f"unknown field '{node.path}'", hint)
        return t

    def check_list(self, node: ListLit) -> Type | None:
        if not node.items:
            return EMPTY_LIST
        types = [self.check(it) for it in node.items]
        for it in node.items:
            if not isinstance(it, Literal):
                self.fail(it, "list elements must be literals")
                return None
        first = types[0]
        if first not in (NUMBER, STRING):
            self.fail(node, "lists may only contain numbers or strings")
            return None
        for it, t in zip(node.items, types, strict=True):
            if t != first:
                self.fail(it, f"list mixes {first} and {t}")
                return None
        return list_of(first)

    def check_binary(self, node: Binary) -> Type | None:
        lt = self.check(node.left)
        rt = self.check(node.right)
        if lt is None or rt is None:
            return None
        op = node.op
        if op in ("and", "or"):
            for side, t in ((node.left, lt), (node.right, rt)):
                if t != BOOL:
                    self.fail(side, f"'{op}' expects bool operands, got {t}")
                    return None
            return BOOL
        if op in ("+", "-", "*", "/"):
            if lt != NUMBER or rt != NUMBER:
                self.fail(node, f"'{op}' expects numbers, got {lt} and {rt}")
                return None
            return NUMBER
        if op in ("==", "!="):
            if lt != rt or lt.name in ("list", "duration"):
                self.fail(node, f"cannot compare {lt} with {rt} using '{op}'")
                return None
            return BOOL
        if op in ("<", "<=", ">", ">="):
            if lt != NUMBER or rt != NUMBER:
                self.fail(node, f"'{op}' expects numbers, got {lt} and {rt}")
                return None
            return BOOL
        if op in ("in", "not in"):
            if rt.name != "list":
                self.fail(node.right, f"right side of '{op}' must be a list, got {rt}")
                return None
            if rt.elem is not None and rt.elem != lt:
                self.fail(node, f"cannot test {lt} membership in {rt}")
                return None
            return BOOL
        raise AssertionError(op)

    def check_call(self, node: Call) -> Type | None:
        name, args = node.name, node.args
        if name in VELOCITY_FUNCS:
            return self.check_velocity(node)
        sigs: dict[str, tuple[list[Type | None], Type | None]] = {
            "lower": ([STRING], STRING),
            "upper": ([STRING], STRING),
            "abs": ([NUMBER], NUMBER),
            "min": ([NUMBER, NUMBER], NUMBER),
            "max": ([NUMBER, NUMBER], NUMBER),
            "contains": ([STRING, STRING], BOOL),
            "starts_with": ([STRING, STRING], BOOL),
            "ends_with": ([STRING, STRING], BOOL),
            "exists": ([None], BOOL),
            "coalesce": ([None, None], None),
        }
        if name not in sigs:
            known = sorted([*sigs, *VELOCITY_FUNCS])
            close = difflib.get_close_matches(name, known, n=1)
            hint = f"did you mean '{close[0]}'?" if close else f"available: {', '.join(known)}"
            self.diagnostics.append(Diagnostic(f"unknown function '{name}'", node.name_span, hint))
            return None
        params, ret = sigs[name]
        if len(args) != len(params):
            self.fail(node, f"{name}() takes {len(params)} argument(s), got {len(args)}")
            return None
        types = [self.check(a) for a in args]
        if any(t is None for t in types):
            return None
        for a, t, p in zip(args, types, params, strict=True):
            if p is not None and t != p:
                self.fail(a, f"{name}() expects {p}, got {t}")
                return None
        if name == "exists":
            if not isinstance(args[0], FieldRef):
                self.fail(args[0], "exists() takes a field reference")
                return None
            return BOOL
        if name == "coalesce":
            if types[0] != types[1]:
                self.fail(node, f"coalesce() arguments must share a type, got {types[0]} and {types[1]}")
                return None
            return types[0]
        return ret

    def check_velocity(self, node: Call) -> Type | None:
        name, args = node.name, node.args
        arity = 3 if name == "distinct" else 2
        usage = (
            "distinct(entity_field, value_field, window)"
            if name == "distinct"
            else f"{name}(entity_field, window)"
        )
        if len(args) != arity:
            self.fail(node, f"{name}() takes {arity} arguments", f"usage: {usage}")
            return None
        refs = args[:-1]
        window = args[-1]
        ok = True
        for r in refs:
            t = self.check(r)
            if not isinstance(r, FieldRef):
                self.fail(r, f"{name}() needs a field reference here", f"usage: {usage}")
                ok = False
            elif t is not None and t not in (STRING, NUMBER):
                self.fail(r, f"{name}() keys must be string or number fields, got {t}")
                ok = False
            elif t is None:
                ok = False
        self.check(window)
        if not isinstance(window, Duration):
            self.fail(window, "window must be a duration literal such as 10m or 24h")
            return None
        if window.seconds > MAX_WINDOW_SECONDS:
            self.fail(window, "window exceeds the 30d retention limit")
            return None
        if not ok:
            return None
        group = refs[0]
        assert isinstance(group, FieldRef)
        of = None
        if name == "distinct":
            of_ref = refs[1]
            assert isinstance(of_ref, FieldRef)
            of = of_ref.path
        self.specs.add(VelocitySpec(name, group.path, window.seconds, of))
        return NUMBER


def velocity_spec_of(node: Call) -> VelocitySpec:
    """Reconstruct the spec for an already-checked velocity call."""
    group = node.args[0]
    window = node.args[-1]
    assert isinstance(group, FieldRef) and isinstance(window, Duration)
    of = None
    if node.name == "distinct":
        of_ref = node.args[1]
        assert isinstance(of_ref, FieldRef)
        of = of_ref.path
    return VelocitySpec(node.name, group.path, window.seconds, of)


def check(node: Node, schema: FieldSchema) -> set[VelocitySpec]:
    c = Checker(schema)
    c.check_root(node)
    return c.specs
