"""Tree-walking evaluator with three-valued (Kleene) logic and explanation facts.

Missing data is ``None`` ("unknown"). Unknown propagates through arithmetic
and comparisons, and ``and``/``or`` follow Kleene's strong logic:

    false and unknown -> false        true or unknown -> true
    true  and unknown -> unknown      false or unknown -> unknown
    not unknown       -> unknown

A rule fires only when its condition is exactly ``True``. This means
``not (ip.country in ["US"])`` does **not** fire for a transaction with no IP
data, which is the behaviour a fraud analyst expects and a naive two-valued
evaluator gets wrong.

While evaluating, the evaluator records *facts*: the concrete value of every
field and function call it actually looked at. They become the human-readable
explanation attached to each decision.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .ast import Binary, Call, Duration, FieldRef, ListLit, Literal, Node, Unary
from .checker import VELOCITY_FUNCS, velocity_spec_of


class EvalError(Exception):
    pass


@dataclass
class EvalResult:
    value: Any
    facts: dict[str, Any] = field(default_factory=dict)


class Evaluator:
    def __init__(
        self,
        source: str,
        fields: Mapping[str, Any],
        features: Mapping[str, float | None],
    ):
        self.source = source
        self.fields = fields
        self.features = features
        self.facts: dict[str, Any] = {}

    def text(self, node: Node) -> str:
        return self.source[node.span.start : node.span.end]

    def run(self, node: Node) -> EvalResult:
        value = self.eval(node)
        return EvalResult(value, self.facts)

    def eval(self, node: Node) -> Any:
        if isinstance(node, Literal):
            return node.value
        if isinstance(node, Duration):
            return node.seconds
        if isinstance(node, ListLit):
            return [self.eval(i) for i in node.items]
        if isinstance(node, FieldRef):
            v = self.fields.get(node.path)
            self.facts[node.path] = v
            return v
        if isinstance(node, Unary):
            v = self.eval(node.operand)
            if v is None:
                return None
            return (not v) if node.op == "not" else -v
        if isinstance(node, Binary):
            return self.eval_binary(node)
        if isinstance(node, Call):
            v = self.eval_call(node)
            if node.name != "exists":
                self.facts[self.text(node)] = v
            return v
        raise EvalError(f"cannot evaluate {node!r}")

    def eval_binary(self, node: Binary) -> Any:
        op = node.op
        if op == "and":
            left = self.eval(node.left)
            if left is False:
                return False
            right = self.eval(node.right)
            if right is False:
                return False
            if left is None or right is None:
                return None
            return True
        if op == "or":
            left = self.eval(node.left)
            if left is True:
                return True
            right = self.eval(node.right)
            if right is True:
                return True
            if left is None or right is None:
                return None
            return False
        a = self.eval(node.left)
        b = self.eval(node.right)
        if a is None or b is None:
            return None
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if op == "*":
            return a * b
        if op == "/":
            return None if b == 0 else a / b
        if op == "==":
            return a == b
        if op == "!=":
            return a != b
        if op == "<":
            return a < b
        if op == "<=":
            return a <= b
        if op == ">":
            return a > b
        if op == ">=":
            return a >= b
        if op == "in":
            return a in b
        if op == "not in":
            return a not in b
        raise EvalError(op)

    def eval_call(self, node: Call) -> Any:
        name = node.name
        if name in VELOCITY_FUNCS:
            spec = velocity_spec_of(node)
            if spec.key() not in self.features:
                raise EvalError(f"feature {spec.key()} was not computed")
            return self.features[spec.key()]
        if name == "exists":
            ref = node.args[0]
            assert isinstance(ref, FieldRef)
            return self.fields.get(ref.path) is not None
        args = [self.eval(a) for a in node.args]
        if name == "coalesce":
            return args[0] if args[0] is not None else args[1]
        if any(a is None for a in args):
            return None
        if name == "lower":
            return args[0].lower()
        if name == "upper":
            return args[0].upper()
        if name == "abs":
            return abs(args[0])
        if name == "min":
            return min(args)
        if name == "max":
            return max(args)
        if name == "contains":
            return args[1] in args[0]
        if name == "starts_with":
            return args[0].startswith(args[1])
        if name == "ends_with":
            return args[0].endswith(args[1])
        raise EvalError(f"unknown function {name}")


def evaluate(
    source: str,
    node: Node,
    fields: Mapping[str, Any],
    features: Mapping[str, float | None],
) -> EvalResult:
    return Evaluator(source, fields, features).run(node)
