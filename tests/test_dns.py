"""DNS codec and client tests: wire format, compression, EDNS0, TCP/DoH fallbacks."""

from __future__ import annotations

import json
import socket
import struct

import pytest

import netk
from netk.contract import RC_TIMEOUT, NetkError
from netk.dns.codec import Q_TYPES, build_query, decode_rdata, dedupe, encode_qname, parse_response
from netk.dns.resolver import resolver_config, split_endpoint


def _question_of(packet: bytes) -> bytes:
    _, offset = netk.read_name(packet, 12)
    return packet[12 : offset + 4]


def _header(qid: int, flags: int, qd: int, an: int, ns: int = 0, ar: int = 0) -> bytes:
    return struct.pack("!HHHHHH", qid, flags, qd, an, ns, ar)


def test_qname_encoding():
    assert encode_qname("a.b") == b"\x01a\x01b\x00"
    assert encode_qname("example.com.") == b"\x07example\x03com\x00"


def test_qname_rejects_bad_labels():
    with pytest.raises(NetkError) as raised:
        encode_qname("a..b")
    assert raised.value.error_type == "usage"
    with pytest.raises(NetkError):
        encode_qname("x" * 64 + ".test")


def test_query_carries_edns0_opt_with_root_owner():
    qid, packet = build_query("example.test", 1)
    assert struct.unpack("!H", packet[:2])[0] == qid
    assert struct.unpack("!H", packet[4:6])[0] == 1  # QDCOUNT
    assert struct.unpack("!H", packet[10:12])[0] == 1  # ARCOUNT
    # root name \0, type 41, class 1232, ttl 0, rdlen 0
    assert packet.endswith(b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0))


def test_parse_compressed_a_record():
    qid, packet = build_query("example.test", 1)
    reply = (
        _header(qid, 0x8180, 1, 1)
        + _question_of(packet)
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, 60, 4)
        + socket.inet_aton("10.1.2.3")
    )
    parsed = parse_response(reply)
    assert parsed["rcode"] == "NOERROR"
    assert parsed["answer"][0]["value"] == "10.1.2.3"
    assert parsed["answer"][0]["name"] == "example.test"
    assert parsed["flags"]["recursion_available"] is True


def test_parse_mx_txt_and_soa():
    qid, packet = build_query("example.test", 15)
    mx = struct.pack("!H", 10) + b"\xc0\x0c"
    txt = b"\x07v=spf1 " + b"\x04-all"
    soa = b"\xc0\x0c" + b"\xc0\x0c" + struct.pack("!IIIII", 2026010101, 7200, 3600, 1209600, 300)
    reply = (
        _header(qid, 0x8180, 1, 3)
        + _question_of(packet)
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 15, 1, 60, len(mx))
        + mx
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 16, 1, 60, len(txt))
        + txt
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 6, 1, 60, len(soa))
        + soa
    )
    parsed = parse_response(reply)
    assert next(r for r in parsed["answer"] if r["type"] == "MX")["value"] == "10 example.test"
    assert next(r for r in parsed["answer"] if r["type"] == "TXT")["value"] == "v=spf1 -all"
    soa_value = next(r for r in parsed["answer"] if r["type"] == "SOA")["value"]
    assert soa_value.split()[2] == "2026010101"


def test_null_mx_displays_root_as_dot():
    qid, packet = build_query("example.test", 15)
    mx = struct.pack("!H", 0) + b"\x00"
    reply = (
        _header(qid, 0x8180, 1, 1)
        + _question_of(packet)
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 15, 1, 60, len(mx))
        + mx
    )
    assert parse_response(reply)["answer"][0]["value"] == "0 ."


def test_ds_tlsa_naptr_caa_decoding():
    ds = struct.pack("!HBB", 12345, 8, 2) + bytes.fromhex("deadbeef")
    tlsa = bytes([3, 1, 1]) + bytes.fromhex("cafe")
    naptr = (
        struct.pack("!HH", 100, 10)
        + b"\x01s"
        + b"\x07SIP+D2U"
        + b"\x00"
        + b"\x07example\x04test\x00"
    )
    caa = bytes([0, 5]) + b"issue" + b"letsencrypt.org"
    assert decode_rdata(ds, 0, len(ds), 43) == "12345 8 2 DEADBEEF"
    assert decode_rdata(tlsa, 0, len(tlsa), 52) == "3 1 1 CAFE"
    assert decode_rdata(naptr, 0, len(naptr), 35) == '100 10 "s" "SIP+D2U" "" example.test'
    assert decode_rdata(caa, 0, len(caa), 257) == '0 issue "letsencrypt.org"'


def test_opt_record_is_skipped_in_additional():
    qid, packet = build_query("example.test", 1, edns=False)
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
    reply = (
        _header(qid, 0x8180, 1, 1, 0, 1)
        + _question_of(packet)
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, 60, 4)
        + socket.inet_aton("127.0.0.1")
        + opt
    )
    parsed = parse_response(reply)
    assert parsed["additional"] == []
    assert parsed["answer"][0]["type"] == "A"


def test_nxdomain_rcode():
    qid, packet = build_query("nope.test", 1)
    reply = _header(qid, 0x8183, 1, 0) + _question_of(packet)
    assert parse_response(reply)["rcode"] == "NXDOMAIN"


def test_truncated_message_raises_classified_error():
    with pytest.raises(NetkError) as raised:
        parse_response(b"\x00\x01")
    assert raised.value.error_type == "dns"


def test_dedupe_records():
    records = [
        {"name": "a", "type": "A", "ttl": 60, "value": "1.1.1.1"},
        {"name": "a", "type": "A", "ttl": 60, "value": "1.1.1.1"},
        {"name": "a", "type": "A", "ttl": 60, "value": "2.2.2.2"},
    ]
    assert len(dedupe(records)) == 2


def test_udp_roundtrip(dns_server):
    result = netk.dns_query("example.test", Q_TYPES["A"], "127.0.0.1", dns_server.port, False, 2.0)
    assert result["answer"][0]["value"] == "127.0.0.9"
    assert result["transport"] == "udp"
    assert result["query_time_ms"] > 0
    assert result["server"] == "127.0.0.1"


def test_truncated_udp_retries_over_tcp(truncated_dns_server):
    result = netk.dns_query(
        "example.test", Q_TYPES["A"], "127.0.0.1", truncated_dns_server.port, False, 2.0
    )
    assert result["transport"] == "tcp"
    assert result["answer"][0]["value"] == "127.0.0.9"
    assert truncated_dns_server.tcp_queries >= 1
    assert truncated_dns_server.udp_queries >= 1


def test_timeout_is_classified(dns_server):
    port = dns_server.port + 1  # nothing listens there
    with pytest.raises(NetkError) as raised:
        netk.dns_query("example.test", Q_TYPES["A"], "127.0.0.1", port, True, 1.0)
    assert raised.value.error_type in ("timeout", "connection")


def test_resolver_config_env_override(monkeypatch):
    monkeypatch.setenv("NETK_DNS", "10.0.0.1, 10.0.0.2")
    config = resolver_config()
    assert config["servers"] == ["10.0.0.1", "10.0.0.2"]
    assert config["source"] == "env"


def test_split_endpoint_forms():
    assert split_endpoint("1.2.3.4") == ("1.2.3.4", 53)
    assert split_endpoint("1.2.3.4:5353") == ("1.2.3.4", 5353)
    assert split_endpoint("[::1]:5353") == ("::1", 5353)
    assert split_endpoint("::1") == ("::1", 53)


def test_dns_command_merges_types_and_reports_per_query(dns_server, cli):
    code, out, _ = cli(
        "dns",
        "example.test",
        "A",
        "A",
        "--server",
        f"127.0.0.1:{dns_server.port}",
        "--json",
        "--timeout",
        "2",
    )
    payload = json.loads(out)
    assert code == 0
    assert payload["answer_count"] == 1
    assert len(payload["queries"]) == 2
    assert payload["rcode"] == "NOERROR"


def test_dns_partial_failure_keeps_successes(dns_server, cli, monkeypatch):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        dead = probe.getsockname()[1]
    monkeypatch.setenv("NETK_DNS", f"127.0.0.1:{dead}, 127.0.0.1:{dns_server.port}")
    code, out, _ = cli("dns", "example.test", "A", "--json", "--timeout", "0.4")
    payload = json.loads(out)
    assert payload["answer"], "the working resolver must still be reported"
    assert payload["errors"], "the broken resolver must be reported too"
    assert payload["errors"][0]["server"] == f"127.0.0.1:{dead}"
    assert code == 0  # an answer was obtained; the failed attempt is in `errors`


def test_unknown_type_is_usage_error(cli):
    code, out, _ = cli("dns", "example.test", "NOPE", "--json")
    payload = json.loads(out)
    assert code == 2
    assert payload["error_type"] == "usage"


def test_dot_transport(dot_server, monkeypatch):
    import ssl as ssl_module

    real = ssl_module.create_default_context

    def unverified(*args, **kwargs):
        context = real(*args, **kwargs)
        context.check_hostname = False
        context.verify_mode = ssl_module.CERT_NONE
        return context

    monkeypatch.setattr("netk.dns.client.ssl.create_default_context", unverified)
    result = netk.dns_query(
        "example.test", Q_TYPES["A"], "127.0.0.1", dot_server.port, False, 2.0, dot=True
    )
    assert result["transport"] == "dot"
    assert result["answer"][0]["value"] == "127.0.0.9"
    assert dot_server.queries == 1


def test_doh_post(doh_server):
    endpoint = f"http://127.0.0.1:{doh_server.port}/dns-query"
    result = netk.dns_query("example.test", Q_TYPES["A"], "127.0.0.1", 53, False, 2.0, endpoint)
    assert result["transport"] == "doh"
    assert result["server"] == "127.0.0.1"
    assert result["port"] == doh_server.port
    assert result["answer"][0]["value"] == "127.0.0.9"


def test_doh_get(doh_server):
    endpoint = f"http://127.0.0.1:{doh_server.port}/dns-query"
    result = netk.dns_query(
        "example.test", Q_TYPES["A"], "127.0.0.1", 53, False, 2.0, endpoint, doh_get=True
    )
    assert result["transport"] == "doh"
    assert result["answer"][0]["value"] == "127.0.0.9"


def test_dns_cli_doh_json(doh_server, cli):
    endpoint = f"http://127.0.0.1:{doh_server.port}/dns-query"
    code, out, _ = cli("dns", "example.test", "A", "--doh", endpoint, "--json")
    payload = json.loads(out)
    assert code == 0
    assert payload["transport"] == "doh"
    assert payload["answer"][0]["value"] == "127.0.0.9"


def test_timeout_rc_is_124(dns_server):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        dead = probe.getsockname()[1]
    with pytest.raises(NetkError) as raised:
        netk.dns_query("example.test", 1, "127.0.0.1", dead, False, 0.3)
    assert raised.value.rc == RC_TIMEOUT
