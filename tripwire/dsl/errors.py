"""Diagnostics shared by every DSL stage.

Every error carries a half-open character span into the source so editors
(and the dashboard) can underline the exact offending text.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Span:
    start: int
    end: int

    def merge(self, other: Span) -> Span:
        return Span(min(self.start, other.start), max(self.end, other.end))


@dataclass
class Diagnostic:
    message: str
    span: Span
    hint: str | None = None

    def render(self, source: str) -> str:
        """Human-readable caret rendering, compiler style."""
        line_start = source.rfind("\n", 0, self.span.start) + 1
        line_end = source.find("\n", self.span.start)
        if line_end == -1:
            line_end = len(source)
        line = source[line_start:line_end]
        col = self.span.start - line_start
        width = max(1, min(self.span.end, line_end) - self.span.start)
        out = f"{self.message}\n  {line}\n  {' ' * col}{'^' * width}"
        if self.hint:
            out += f"\n  hint: {self.hint}"
        return out

    def to_dict(self) -> dict[str, object]:
        return {
            "message": self.message,
            "start": self.span.start,
            "end": self.span.end,
            "hint": self.hint,
        }


class DSLError(Exception):
    """Raised by the lexer, parser or checker. Carries one or more diagnostics."""

    def __init__(self, diagnostics: list[Diagnostic]):
        self.diagnostics = diagnostics
        super().__init__("; ".join(d.message for d in diagnostics))
