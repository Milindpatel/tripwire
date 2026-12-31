import pytest

from tripwire.dsl import DSLError, VelocitySpec, check, evaluate, parse
from tripwire.dsl.ast import Binary, Call, FieldRef, Literal, Unary
from tripwire.dsl.lexer import T, tokenize
from tripwire.schema import FIELD_SCHEMA


def compile_expr(src: str):
    node = parse(src)
    specs = check(node, FIELD_SCHEMA)
    return node, specs


def run(src: str, fields=None, features=None):
    node, _ = compile_expr(src)
    return evaluate(src, node, fields or {}, features or {})


# -- lexer -----------------------------------------------------------------------
def test_lexer_durations_numbers_strings_and_paths():
    toks = tokenize("count(card.id, 15m) >= 4.5 and x == 'a\\'b'  # trailing comment")
    kinds = [t.kind for t in toks]
    assert kinds == [
        T.IDENT,
        T.LPAREN,
        T.IDENT,
        T.COMMA,
        T.DURATION,
        T.RPAREN,
        T.GE,
        T.NUMBER,
        T.AND,
        T.IDENT,
        T.EQ,
        T.STRING,
        T.EOF,
    ]
    assert toks[2].text == "card.id"
    assert toks[4].value == 900
    assert toks[7].value == 4.5
    assert toks[11].value == "a'b"


@pytest.mark.parametrize(
    "src, message",
    [
        ("txn.amount = 5", "unexpected character '='"),
        ("'open", "unterminated string"),
        ("count(card.id, 10mins)", "invalid number or duration"),
        ("'bad \\q'", "invalid escape"),
    ],
)
def test_lexer_errors(src, message):
    with pytest.raises(DSLError) as e:
        tokenize(src)
    assert message in e.value.diagnostics[0].message


def test_equals_hint():
    with pytest.raises(DSLError) as e:
        tokenize("txn.amount = 5")
    assert e.value.diagnostics[0].hint == "use '==' for equality"


# -- parser ----------------------------------------------------------------------
def test_precedence_and_binds_tighter_than_or():
    node = parse("a or b and c")
    assert isinstance(node, Binary) and node.op == "or"
    assert isinstance(node.right, Binary) and node.right.op == "and"


def test_arithmetic_precedence_and_unary_minus():
    node = parse("-txn.amount + 2 * 3 > 1")
    assert isinstance(node, Binary) and node.op == ">"
    add = node.left
    assert isinstance(add, Binary) and add.op == "+"
    assert isinstance(add.left, Unary) and add.left.op == "-"
    assert isinstance(add.right, Binary) and add.right.op == "*"


def test_not_in_is_one_operator_and_not_is_prefix():
    node = parse("not ip.country not in ['US']")
    assert isinstance(node, Unary) and node.op == "not"
    assert isinstance(node.operand, Binary) and node.operand.op == "not in"


def test_calls_and_lists():
    node = parse("distinct(card.id, txn.merchant_id, 10m) in [1, 2]")
    assert isinstance(node, Binary)
    call = node.left
    assert isinstance(call, Call) and call.name == "distinct" and len(call.args) == 3
    assert isinstance(call.args[0], FieldRef)


@pytest.mark.parametrize(
    "src, message",
    [
        ("", "empty expression"),
        ("txn.amount >", "unexpected end of input"),
        ("(txn.amount > 1", "expected ')'"),
        ("txn.amount > 1 txn.amount", "after complete expression"),
        ("1 < txn.amount < 5", "comparisons cannot be chained"),
    ],
)
def test_parse_errors(src, message):
    with pytest.raises(DSLError) as e:
        parse(src)
    assert message in e.value.diagnostics[0].message


def test_spans_cover_source():
    src = "txn.amount   >   10"
    node = parse(src)
    assert src[node.span.start : node.span.end] == src
    assert isinstance(node, Binary) and isinstance(node.right, Literal)
    assert src[node.right.span.start : node.right.span.end] == "10"


# -- checker ---------------------------------------------------------------------
def test_unknown_field_suggests_closest():
    with pytest.raises(DSLError) as e:
        compile_expr("txn.ammount > 10")
    d = e.value.diagnostics[0]
    assert "unknown field 'txn.ammount'" in d.message
    assert d.hint == "did you mean 'txn.amount'?"


def test_reports_multiple_errors_at_once():
    with pytest.raises(DSLError) as e:
        compile_expr("txn.amout > 1 and card.contry == 'US'")
    assert len(e.value.diagnostics) == 2


@pytest.mark.parametrize(
    "src, message",
    [
        ("txn.amount", "must be bool"),
        ("txn.amount > 'big'", "'>' expects numbers"),
        ("txn.currency == 5", "cannot compare string with number"),
        ("txn.amount in ['a']", "membership"),
        ("txn.currency in 'USD'", "must be a list"),
        ("count(lower(card.id), 1h) > 1", "needs a field reference"),
        ("count(card.id, 60) > 1", "duration literal"),
        ("count(card.id, 31d) > 1", "30d retention"),
        ("sum(card.id) > 1", "takes 2 arguments"),
        ("lowr(txn.currency) == 'usd'", "unknown function 'lowr'"),
        ("txn.mcc in ['1', 2]", "mixes"),
        ("coalesce(account.email_domain, 3) == 'x'", "share a type"),
    ],
)
def test_type_errors(src, message):
    with pytest.raises(DSLError) as e:
        compile_expr(src)
    assert message in e.value.diagnostics[0].message


def test_velocity_specs_are_extracted():
    _, specs = compile_expr(
        "count(card.id, 1h) > 3 or distinct(device.id, account.id, 24h) >= 3 or sum(card.id, 1h) > 9"
    )
    assert specs == {
        VelocitySpec("count", "card.id", 3600),
        VelocitySpec("sum", "card.id", 3600),
        VelocitySpec("distinct", "device.id", 86400, "account.id"),
    }


def test_diagnostic_render_points_at_error():
    src = "txn.amount > 1 and card.contry == 'US'"
    with pytest.raises(DSLError) as e:
        compile_expr(src)
    rendered = e.value.diagnostics[0].render(src)
    assert "^" * len("card.contry") in rendered and "did you mean 'card.country'" in rendered


# -- evaluator -------------------------------------------------------------------
def test_basic_evaluation_and_facts():
    r = run("txn.amount >= 100 and txn.currency == 'USD'", {"txn.amount": 150.0, "txn.currency": "USD"})
    assert r.value is True
    assert r.facts == {"txn.amount": 150.0, "txn.currency": "USD"}


def test_short_circuit_only_records_what_was_read():
    r = run("txn.amount > 1000 and txn.currency == 'USD'", {"txn.amount": 5.0, "txn.currency": "USD"})
    assert r.value is False
    assert "txn.currency" not in r.facts


@pytest.mark.parametrize(
    "src, expected",
    [
        ("ip.country == 'US'", None),
        ("not (ip.country == 'US')", None),
        ("ip.country == 'US' and txn.amount > 1000", False),  # false and unknown -> false
        ("ip.country == 'US' or txn.amount > 1", True),  # unknown or true -> true
        ("ip.country == 'US' or txn.amount > 1000", None),
        ("not exists(ip.country)", True),
        ("coalesce(ip.country, 'ZZ') == 'ZZ'", True),
        ("ip.country not in ['US', 'CA']", None),
    ],
)
def test_kleene_logic_with_missing_data(src, expected):
    r = run(src, {"txn.amount": 50.0, "ip.country": None})
    assert r.value is expected


def test_division_by_zero_is_unknown_not_crash():
    r = run("txn.amount / account.age_days > 10", {"txn.amount": 50.0, "account.age_days": 0})
    assert r.value is None


def test_string_functions():
    fields = {"account.email_domain": "MailInator.com", "card.bin": "411111"}
    assert run("lower(account.email_domain) == 'mailinator.com'", fields).value is True
    assert run("starts_with(card.bin, '4111') and ends_with(card.bin, '11')", fields).value is True
    assert run("contains(upper(account.email_domain), 'INATOR')", fields).value is True


def test_velocity_values_come_from_features():
    src = "count(card.id, 1h) >= 5 and min(abs(-2), 3) == 2"
    r = run(src, {"card.id": "c1"}, {"count(card.id,3600s)": 7.0})
    assert r.value is True
    assert r.facts["count(card.id, 1h)"] == 7.0


def test_velocity_unknown_when_entity_missing():
    r = run("count(device.id, 1h) > 2", {"device.id": None}, {"count(device.id,3600s)": None})
    assert r.value is None
