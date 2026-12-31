"""Static types for the rule language."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Type:
    name: str
    elem: Type | None = None  # for lists

    def __str__(self) -> str:
        return f"list<{self.elem}>" if self.name == "list" and self.elem else self.name


NUMBER = Type("number")
STRING = Type("string")
BOOL = Type("bool")
DURATION = Type("duration")
EMPTY_LIST = Type("list", None)


def list_of(t: Type) -> Type:
    return Type("list", t)
