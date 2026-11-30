"""TLS probe tests: verification verdicts, certificate decoding, expiry gates."""

from __future__ import annotations

import json

import pytest

import netk


def test_self_signed_verdict_is_negative(tls_server):
    result = netk.probe_tls("localhost", tls_server.port, 3, insecure=False)
    assert result["verified"] is False
    assert result["verify_error"]
    assert result["verdict"]["valid"] is False
    assert result["verdict"]["expired"] is False
    assert result["certificate"]["subject"]["commonName"] == "localhost"
    assert result["certificate"]["issuer"]["commonName"] == "localhost"
    assert 28 <= result["certificate"]["days_left"] <= 30
    assert result["cipher"]
    assert result["cipher_bits"] in (128, 256)
    assert result["connect_ms"] >= 0
    assert result["handshake_ms"] > 0


def test_insecure_skips_verification_but_keeps_certificate(tls_server):
    result = netk.probe_tls("localhost", tls_server.port, 3, insecure=True)
    assert result["verify_skipped"] is True
    assert result["verdict"]["valid"] is None
    assert result["certificate"]["subject"]["commonName"] == "localhost"


def test_cli_tls_json_shape(tls_server, cli):
    code, out, _ = cli("tls", f"localhost:{tls_server.port}", "--json", "--timeout", "3")
    payload = json.loads(out)
    assert code == 1  # self-signed: the probe worked, the verdict is negative
    assert payload["ok"] is True
    assert payload["days_left"] == payload["certificate"]["days_left"]
    assert payload["verdict"]["valid"] is False


def test_days_threshold_fails(tls_server, cli):
    code, out, _ = cli(
        "tls", f"localhost:{tls_server.port}", "--json", "--days", "60", "--timeout", "3"
    )
    payload = json.loads(out)
    assert code == 1
    assert payload["days_threshold"] == 60
    assert "note" in payload


def test_days_threshold_passes_when_enough_time_left(tls_server, cli):
    code, out, _ = cli(
        "tls",
        f"localhost:{tls_server.port}",
        "--json",
        "--days",
        "1",
        "--insecure",
        "--timeout",
        "3",
    )
    payload = json.loads(out)
    assert code == 0
    assert payload["verify_skipped"] is True


def test_closed_port_is_classified():
    import socket

    from netk.contract import NetkError
    from netk.targets import tcp_connect

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with pytest.raises(NetkError):
        tcp_connect("127.0.0.1", port, 0.5)


def test_parse_host_port_variants():
    assert netk.parse_host_port("example.com", 443) == ("example.com", 443)
    assert netk.parse_host_port("example.com:8443", 443) == ("example.com", 8443)
    assert netk.parse_host_port("[::1]:8443", 443) == ("::1", 8443)
    assert netk.parse_host_port("https://example.com/x", 443) == ("example.com", 443)
    assert netk.parse_host_port("http://example.com:8080/x", 443) == ("example.com", 8080)
