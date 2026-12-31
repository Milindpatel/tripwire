"""Pratt (top-down operator precedence) parser.

Precedence, lowest to highest:
    or < and < not < comparison/in (non-associative) < + - < * / < unary - < call/primary
"""

from __future__ import annotations

from .ast import Binary, Call, Duration, FieldRef, ListLit, Literal, Node, Unary
from .errors import Diagnostic, DSLError
from .lexer import T, Token, tokenize

BP_OR = 10
BP_AND = 20
BP_NOT = 30
BP_CMP = 40
BP_ADD = 50
BP_MUL = 60
BP_UNARY = 70

COMPARISON = {T.EQ: "==", T.NE: "!=", T.LT: "<", T.LE: "<=", T.GT: ">", T.GE: ">="}
INFIX: dict[T, tuple[int, str]] = {
    T.OR: (BP_OR, "or"),
    T.AND: (BP_AND, "and"),
    T.PLUS: (BP_ADD, "+"),
    T.MINUS: (BP_ADD, "-"),
    T.STAR: (BP_MUL, "*"),
    T.SLASH: (BP_MUL, "/"),
    **{k: (BP_CMP, v) for k, v in COMPARISON.items()},
    T.IN: (BP_CMP, "in"),
}


class Parser:
    def __init__(self, src: str):
        self.src = src
        self.tokens = tokenize(src)
        self.pos = 0

    # -- helpers -----------------------------------------------------------
    def peek(self, offset: int = 0) -> Token:
        return self.tokens[min(self.pos + offset, len(self.tokens) - 1)]

    def advance(self) -> Token:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def expect(self, kind: T, context: str) -> Token:
        tok = self.peek()
        if tok.kind is not kind:
            raise self.error(tok, f"expected '{kind.value}' {context}, found {self.describe(tok)}")
        return self.advance()

    @staticmethod
    def describe(tok: Token) -> str:
        return "end of input" if tok.kind is T.EOF else f"'{tok.text}'"

    @staticmethod
    def error(tok: Token, message: str, hint: str | None = None) -> DSLError:
        return DSLError([Diagnostic(message, tok.span, hint)])

    # -- entry -------------------------------------------------------------
    def parse(self) -> Node:
        if self.peek().kind is T.EOF:
            raise self.error(self.peek(), "empty expression")
        node = self.expr(0)
        tok = self.peek()
        if tok.kind is not T.EOF:
            raise self.error(
                tok,
                f"unexpected {self.describe(tok)} after complete expression",
                "combine conditions with 'and' / 'or'",
            )
        return node

    def infix_info(self) -> tuple[int, str, int] | None:
        """Returns (binding power, operator, tokens to consume) for the next infix op."""
        tok = self.peek()
        if tok.kind is T.NOT and self.peek(1).kind is T.IN:
            return BP_CMP, "not in", 2
        info = INFIX.get(tok.kind)
        if info is None:
            return None
        return info[0], info[1], 1

    def expr(self, min_bp: int) -> Node:
        left = self.prefix()
        while True:
            info = self.infix_info()
            if info is None:
                break
            bp, op, width = info
            if bp <= min_bp:
                break
            for _ in range(width):
                self.advance()
            right = self.expr(bp)
            if bp == BP_CMP:
                nxt = self.infix_info()
                if nxt is not None and nxt[0] == BP_CMP:
                    raise self.error(
                        self.peek(),
                        "comparisons cannot be chained",
                        "write 'a < b and b < c' instead of 'a < b < c'",
                    )
            left = Binary(left.span.merge(right.span), op, left, right)
        return left

    def prefix(self) -> Node:
        tok = self.advance()
        k = tok.kind
        if k is T.NUMBER:
            return Literal(tok.span, tok.value)
        if k is T.STRING:
            return Literal(tok.span, tok.value)
        if k is T.TRUE:
            return Literal(tok.span, True)
        if k is T.FALSE:
            return Literal(tok.span, False)
        if k is T.DURATION:
            assert isinstance(tok.value, int)
            return Duration(tok.span, tok.value)
        if k is T.NOT:
            operand = self.expr(BP_NOT)
            return Unary(tok.span.merge(operand.span), "not", operand)
        if k is T.MINUS:
            operand = self.expr(BP_UNARY)
            return Unary(tok.span.merge(operand.span), "-", operand)
        if k is T.LPAREN:
            inner = self.expr(0)
            close = self.expect(T.RPAREN, "to close '('")
            inner.span = tok.span.merge(close.span)
            return inner
        if k is T.LBRACKET:
            items: list[Node] = []
            if self.peek().kind is not T.RBRACKET:
                while True:
                    items.append(self.expr(0))
                    if self.peek().kind is T.COMMA:
                        self.advance()
                        continue
                    break
            close = self.expect(T.RBRACKET, "to close list")
            return ListLit(tok.span.merge(close.span), items)
        if k is T.IDENT:
            if self.peek().kind is T.LPAREN:
                self.advance()
                args: list[Node] = []
                if self.peek().kind is not T.RPAREN:
                    while True:
                        args.append(self.expr(0))
                        if self.peek().kind is T.COMMA:
                            self.advance()
                            continue
                        break
                close = self.expect(T.RPAREN, f"to close call to {tok.text}()")
                return Call(tok.span.merge(close.span), tok.text, tok.span, args)
            return FieldRef(tok.span, tok.text)
        if k is T.EOF:
            raise self.error(tok, "unexpected end of input, expected an expression")
        raise self.error(tok, f"unexpected {self.describe(tok)}, expected an expression")


def parse(src: str) -> Node:
    return Parser(src).parse()
