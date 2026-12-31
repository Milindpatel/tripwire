"""Hand-written lexer for the tripwire rule language."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .errors import Diagnostic, DSLError, Span


class T(Enum):
    NUMBER = "number"
    DURATION = "duration"
    STRING = "string"
    IDENT = "identifier"
    AND = "and"
    OR = "or"
    NOT = "not"
    IN = "in"
    TRUE = "true"
    FALSE = "false"
    EQ = "=="
    NE = "!="
    LT = "<"
    LE = "<="
    GT = ">"
    GE = ">="
    PLUS = "+"
    MINUS = "-"
    STAR = "*"
    SLASH = "/"
    LPAREN = "("
    RPAREN = ")"
    LBRACKET = "["
    RBRACKET = "]"
    COMMA = ","
    EOF = "end of input"


KEYWORDS = {
    "and": T.AND,
    "or": T.OR,
    "not": T.NOT,
    "in": T.IN,
    "true": T.TRUE,
    "false": T.FALSE,
}

DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}

TWO_CHAR = {"==": T.EQ, "!=": T.NE, "<=": T.LE, ">=": T.GE}
ONE_CHAR = {
    "<": T.LT,
    ">": T.GT,
    "+": T.PLUS,
    "-": T.MINUS,
    "*": T.STAR,
    "/": T.SLASH,
    "(": T.LPAREN,
    ")": T.RPAREN,
    "[": T.LBRACKET,
    "]": T.RBRACKET,
    ",": T.COMMA,
}

ESCAPES = {"n": "\n", "t": "\t", "\\": "\\", '"': '"', "'": "'"}


@dataclass(frozen=True)
class Token:
    kind: T
    text: str
    span: Span
    value: object = None


def _is_ident_start(c: str) -> bool:
    return c.isalpha() or c == "_"


def _is_ident_char(c: str) -> bool:
    return c.isalnum() or c == "_"


def tokenize(src: str) -> list[Token]:
    tokens: list[Token] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
            continue
        if c == "#":  # comment to end of line
            while i < n and src[i] != "\n":
                i += 1
            continue
        start = i
        if c.isdigit():
            while i < n and src[i].isdigit():
                i += 1
            is_float = False
            if i + 1 < n and src[i] == "." and src[i + 1].isdigit():
                is_float = True
                i += 1
                while i < n and src[i].isdigit():
                    i += 1
            # duration literal: integer immediately followed by a unit letter
            if (
                not is_float
                and i < n
                and src[i] in DURATION_UNITS
                and not (i + 1 < n and _is_ident_char(src[i + 1]))
            ):
                unit = src[i]
                i += 1
                seconds = int(src[start : i - 1]) * DURATION_UNITS[unit]
                tokens.append(Token(T.DURATION, src[start:i], Span(start, i), seconds))
                continue
            if i < n and _is_ident_start(src[i]):
                while i < n and _is_ident_char(src[i]):
                    i += 1
                raise DSLError(
                    [
                        Diagnostic(
                            f"invalid number or duration literal '{src[start:i]}'",
                            Span(start, i),
                            "durations use a single unit: s, m, h or d (e.g. 15m, 24h)",
                        )
                    ]
                )
            text = src[start:i]
            tokens.append(Token(T.NUMBER, text, Span(start, i), float(text) if is_float else int(text)))
            continue
        if _is_ident_start(c):
            while i < n and (
                _is_ident_char(src[i]) or (src[i] == "." and i + 1 < n and _is_ident_start(src[i + 1]))
            ):
                i += 1
            text = src[start:i]
            kind = KEYWORDS.get(text, T.IDENT)
            tokens.append(Token(kind, text, Span(start, i), text))
            continue
        if c in "\"'":
            quote = c
            i += 1
            buf: list[str] = []
            while True:
                if i >= n or src[i] == "\n":
                    raise DSLError([Diagnostic("unterminated string literal", Span(start, i))])
                ch = src[i]
                if ch == "\\":
                    if i + 1 >= n or src[i + 1] not in ESCAPES:
                        raise DSLError([Diagnostic("invalid escape sequence", Span(i, min(i + 2, n)))])
                    buf.append(ESCAPES[src[i + 1]])
                    i += 2
                    continue
                if ch == quote:
                    i += 1
                    break
                buf.append(ch)
                i += 1
            tokens.append(Token(T.STRING, src[start:i], Span(start, i), "".join(buf)))
            continue
        two = src[i : i + 2]
        if two in TWO_CHAR:
            tokens.append(Token(TWO_CHAR[two], two, Span(i, i + 2)))
            i += 2
            continue
        if c in ONE_CHAR:
            tokens.append(Token(ONE_CHAR[c], c, Span(i, i + 1)))
            i += 1
            continue
        hint = "use '==' for equality" if c == "=" else None
        raise DSLError([Diagnostic(f"unexpected character '{c}'", Span(i, i + 1), hint)])
    tokens.append(Token(T.EOF, "", Span(n, n)))
    return tokens
