"""Ping/TCP tests: statistics, ICMP-vs-TCP method disclosure, port states."""

from __future__ import annotations

import json
import socket

import pytest

import netk
from netk.contract import RC_NEGATIVE, RC_OK, NetkError
from netk.targets import tcp_connect


def test_stats_math():
    stats = netk.summarize([{"rtt_ms": 10}, {"rtt_ms": 20}, {"rtt_ms": None}])
    assert (stats["sent"], stats["received"]) == (3, 2)
    assert stats["loss_pct"] == 33.3
    assert stats["min_ms"] == 10
    assert stats["avg_ms"] == 15
    assert stats["max_ms"] == 20
    assert stats["jitter_ms"] == 10


def test_stats_all_lost():
    stats = netk.summarize([{"rtt_ms": None}])
    assert stats["loss_pct"] == 100.0
    assert stats["avg_ms"] is None


def test_tcp_open_and_closed(tcp_server):
    sock, family, sockaddr, elapsed, dns_s = tcp_connect("127.0.0.1", tcp_server.port, 2)
    sock.close()
    assert family == socket.AF_INET
    assert sockaddr[0] == "127.0.0.1"
    assert sockaddr[1] == tcp_server.port
    assert elapsed >= 0
    assert dns_s >= 0

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed = probe.getsockname()[1]
    with pytest.raises(NetkError) as raised:
        tcp_connect("127.0.0.1", closed, 1)
    assert raised.value.error_type in ("connection", "timeout")


def test_cli_tcp_open_json(tcp_server, cli):
    code, out, _ = cli("tcp", "127.0.0.1", str(tcp_server.port), "--json")
    payload = json.loads(out)
    assert code == 0
    assert payload["results"][0]["state"] == "open"
    assert payload["open_count"] == 1
    assert payload["addresses"] == ["127.0.0.1"]


def test_cli_tcp_closed_is_negative(cli):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed = probe.getsockname()[1]
    code, out, _ = cli("tcp", "127.0.0.1", str(closed), "--json")
    payload = json.loads(out)
    assert code == RC_NEGATIVE
    assert payload["results"][0]["state"] == "closed"
    assert payload["results"][0]["detail"]


def test_cli_tcp_multiple_ports_share_one_resolution(tcp_server, cli):
    code, out, _ = cli("tcp", "127.0.0.1", str(tcp_server.port), "1", "--json")
    payload = json.loads(out)
    assert code == RC_NEGATIVE  # port 1 is closed, one open is not enough
    assert payload["open_count"] == 1
    assert payload["dns_ms"] >= 0


def test_cli_tcp_banner(tcp_server, cli):
    code, out, _ = cli("tcp", "127.0.0.1", str(tcp_server.port), "--banner", "--json")
    payload = json.loads(out)
    assert payload["results"][0]["state"] == "open"
    assert payload["results"][0]["banner"] == ""


def test_ping_tcp_method_is_disclosed(tcp_server, cli):
    code, out, _ = cli(
        "ping",
        "127.0.0.1",
        "-c",
        "2",
        "-i",
        "0.1",
        "--method",
        "tcp",
        "-p",
        str(tcp_server.port),
        "--json",
        "--timeout",
        "1",
    )
    payload = json.loads(out)
    assert code == RC_OK
    assert payload["method"] == "tcp"
    assert payload["port"] == tcp_server.port
    assert all(sample["rtt_ms"] is not None for sample in payload["samples"])


def test_ping_has_consistent_stats(tcp_server, cli):
    code, out, _ = cli(
        "ping",
        "127.0.0.1",
        "-c",
        "2",
        "--method",
        "tcp",
        "-p",
        str(tcp_server.port),
        "--json",
        "--timeout",
        "1",
    )
    payload = json.loads(out)
    assert payload["stats"]["sent"] == 2
    assert payload["stats"]["received"] == 2
    assert payload["family"] == "IPv4"


def test_ping_unresolvable_host_is_dns_error(cli):
    code, out, _ = cli("ping", "no-such-host.invalid.", "--json", "--timeout", "1")
    payload = json.loads(out)
    assert payload["error_type"] == "dns"
    assert code == RC_NEGATIVE


def test_ping_rejects_bad_count(cli):
    code, out, _ = cli("ping", "127.0.0.1", "-c", "0", "--json")
    payload = json.loads(out)
    assert code == 2
    assert payload["error_type"] == "usage"
