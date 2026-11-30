"""Contract tests: envelope shape, exit codes, error taxonomy, SLO gates."""

from __future__ import annotations

import io
import json

import pytest

from netk.contract import (
    CONTRACT_KEYS,
    RC_BUDGET,
    RC_OK,
    Console,
    NetkError,
    emit,
    envelope,
    error_payload,
    ordered,
)
from netk.slo import apply, evaluate, lookup


def test_envelope_keeps_contract_keys_first():
    payload = envelope("dns", name="example.test")
    assert list(payload)[:5] == list(CONTRACT_KEYS)
    assert payload["ok"] is True
    assert payload["rc"] == RC_OK
    assert payload["error_type"] is None


def test_ordered_moves_late_keys_to_the_front():
    payload = {"answer": [], "rc": 0, "ok": True, "cmd": "dns", "error_type": None, "error": None}
    assert list(ordered(payload))[:5] == list(CONTRACT_KEYS)


def test_emit_json_is_one_line_and_compact():
    stream = io.StringIO()
    code = emit(envelope("ping", target="example.test"), True, stream)
    text = stream.getvalue()
    assert code == 0
    assert text.count("\n") == 1
    assert '": ' not in text
    assert json.loads(text)["cmd"] == "ping"


def test_emit_human_mode_prints_nothing():
    stream = io.StringIO()
    emit(envelope("ping"), False, stream)
    assert stream.getvalue() == ""


def test_error_payload_shape():
    payload = error_payload("tcp", "dns", "cannot resolve", 1)
    assert payload["ok"] is False
    assert payload["rc"] == 1
    assert payload["error_type"] == "dns"


def test_unknown_error_type_degrades_to_internal():
    error = NetkError("not-a-type", "boom")
    assert error.error_type == "internal"
    assert error.as_payload("ping")["error_type"] == "internal"


def test_console_color_toggle():
    stream = io.StringIO()
    plain = Console(stream, use_color=False)
    colored = Console(stream, use_color=True)
    assert plain.paint("x", "31") == "x"
    assert "\033[31m" in colored.paint("x", "31")


@pytest.mark.parametrize(
    "expression,path,expected,passed",
    [
        ("stats.avg_ms<50", {"stats": {"avg_ms": 12.5}}, 12.5, True),
        ("status<400", {"status": 404}, 404, False),
        ("days_left>=30", {"days_left": 59}, 59, True),
        ("stats.loss_pct<=1,stats.avg_ms<100", {"stats": {"loss_pct": 0, "avg_ms": 90}}, 0, True),
    ],
)
def test_slo_evaluate(expression, path, expected, passed):
    result = evaluate(expression, path)
    assert result["checks"][0]["actual"] == expected
    assert result["checks"][0]["pass"] is passed


def test_slo_missing_field_fails_without_crashing():
    result = evaluate("nope.missing<10", {"stats": {}})
    assert result["passed"] is False
    assert result["checks"][0]["actual"] is None


def test_slo_rejects_bad_syntax():
    with pytest.raises(NetkError) as raised:
        evaluate("avg_ms", {})
    assert raised.value.error_type == "usage"


def test_slo_apply_does_not_mask_a_timeout():
    payload = {"ok": False, "rc": 124}
    apply(payload, "stats.avg_ms<1")
    assert payload["rc"] == 124
    assert payload["slo"]["passed"] is False


def test_slo_apply_sets_budget_code():
    payload = envelope("ping", stats={"avg_ms": 120.0})
    apply(payload, "stats.avg_ms<50")
    assert payload["rc"] == RC_BUDGET


def test_lookup_dotted_path():
    assert lookup({"a": {"b": {"c": 1}}}, "a.b.c") == 1
    assert lookup({"a": 1}, "a.b") is None
