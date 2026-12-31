"""AST node definitions. Nodes are annotated with their static type by the checker."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .errors import Span

if TYPE_CHECKING:
    from .types import Type


@dataclass(eq=False)
class Node:
    span: Span
    type: Type | None = field(default=None, init=False, repr=False)


@dataclass(eq=False)
class Literal(Node):
    value: object


@dataclass(eq=False)
class Duration(Node):
    seconds: int


@dataclass(eq=False)
class FieldRef(Node):
    path: str


@dataclass(eq=False)
class ListLit(Node):
    items: list[Node]


@dataclass(eq=False)
class Unary(Node):
    op: str  # "not" | "-"
    operand: Node


@dataclass(eq=False)
class Binary(Node):
    op: str  # and or == != < <= > >= in "not in" + - * /
    left: Node
    right: Node


@dataclass(eq=False)
class Call(Node):
    name: str
    name_span: Span
    args: list[Node]


def walk(node: Node):  # type: ignore[no-untyped-def]
    """Pre-order traversal."""
    yield node
    if isinstance(node, ListLit):
        for it in node.items:
            yield from walk(it)
    elif isinstance(node, Unary):
        yield from walk(node.operand)
    elif isinstance(node, Binary):
        yield from walk(node.left)
        yield from walk(node.right)
    elif isinstance(node, Call):
        for a in node.args:
            yield from walk(a)
