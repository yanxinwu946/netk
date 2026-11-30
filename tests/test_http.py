"""HTTP probe tests: phase timing, framing, gzip, truncation, redirects, headers."""

from __future__ import annotations

import gzip
import json

import pytest

import netk
from netk.contract import RC_NEGATIVE, RC_OK, NetkError

BODY = b"netk says hello\n" * 50
CHUNKED = b"chunk-one chunk-two chunk-three"


def _url(server, path=""):
    return f"http://127.0.0.1:{server.port}{path}"


def test_phases_and_size(http_server):
    payload = netk.probe_http(_url(http_server), "GET", [], b"", 0, 2, 8192, False, False, False)
    assert payload["status"] == 200
    assert payload["size"] == len(BODY)
    assert payload["content_type"].startswith("text/plain")
    assert payload["rc"] == RC_OK
    for key in ("dns_ms", "connect_ms", "tls_ms", "write_ms", "wait_ms", "transfer_ms", "total_ms"):
        assert key in payload["phases"]
    assert payload["phases"]["total_ms"] > 0


def test_redirect_chain(http_server):
    payload = netk.probe_http(
        _url(http_server, "/redir"), "GET", [], b"", 1, 2, 8192, False, False, False
    )
    assert payload["status"] == 200
    assert payload["final_url"].endswith("/")
    assert len(payload["redirects"]) == 1
    assert payload["redirects"][0]["status"] == 302


def test_no_follow_keeps_302(http_server):
    payload = netk.probe_http(
        _url(http_server, "/redir"), "GET", [], b"", 0, 2, 8192, False, False, False
    )
    assert payload["status"] == 302
    assert payload["redirects"] == []


def test_chunked_body_is_decoded(http_server):
    payload = netk.probe_http(
        _url(http_server, "/chunked"), "GET", [], b"", 0, 2, 8192, False, True, True
    )
    assert payload["size"] == len(CHUNKED)
    assert payload["wire_size"] == len(CHUNKED)
    assert payload["truncated"] is False
    assert payload["body_preview"] == CHUNKED.decode()


def test_gzip_body_is_decompressed(http_server):
    payload = netk.probe_http(
        _url(http_server, "/gzip"), "GET", [], b"", 0, 2, 65536, False, False, True
    )
    assert payload["size"] == len(BODY)
    assert payload["wire_size"] == len(gzip.compress(BODY))
    assert payload["content_encoding"] == "gzip"
    assert payload["decode_error"] is None
    assert payload["body_preview"].startswith("netk says hello")


def test_no_decode_keeps_wire_bytes(http_server):
    payload = netk.probe_http(
        _url(http_server, "/gzip"), "GET", [], b"", 0, 2, 65536, False, False, False, decode=False
    )
    assert payload["size"] == payload["wire_size"]
    assert payload["size"] == len(gzip.compress(BODY))


def test_max_body_truncates(http_server):
    payload = netk.probe_http(
        _url(http_server, "/big"), "GET", [], b"", 0, 2, 1000, False, False, False
    )
    assert payload["size"] == 1000
    assert payload["truncated"] is True
    assert payload["content_length"] == 100_000


def test_close_delimited_body(http_server):
    payload = netk.probe_http(
        _url(http_server, "/no-length"), "GET", [], b"", 0, 2, 8192, False, False, False
    )
    assert payload["size"] == len(BODY)
    assert payload["content_length"] is None
    assert payload["truncated"] is False


def test_head_has_no_body(http_server):
    payload = netk.probe_http(
        _url(http_server, "/head"), "HEAD", [], b"", 0, 2, 8192, False, False, False
    )
    assert payload["size"] == 0
    assert payload["content_length"] == len(BODY)


def test_duplicate_set_cookie_is_kept_as_list(http_server):
    payload = netk.probe_http(
        _url(http_server, "/cookies"), "GET", [], b"", 0, 2, 8192, False, True, False
    )
    assert payload["headers"]["content-length"] == "0"
    assert payload["set_cookie"] == ["a=1; Path=/", "b=2; Path=/"]


def test_404_sets_negative_rc(http_server):
    payload = netk.probe_http(
        _url(http_server, "/missing"), "GET", [], b"", 0, 2, 8192, False, False, False
    )
    assert payload["status"] == 404
    assert payload["rc"] == RC_NEGATIVE


def test_bad_scheme_is_usage():
    with pytest.raises(NetkError) as raised:
        netk.probe_http("ftp://example.test/", "GET")
    assert raised.value.error_type == "usage"


def test_cli_http_json_and_slo(http_server, cli):
    code, out, _ = cli("http", _url(http_server), "--json", "--slo", "status<400")
    payload = json.loads(out)
    assert code == 0
    assert payload["status"] == 200
    assert payload["slo"]["passed"] is True

    code, out, _ = cli("http", _url(http_server), "--json", "--slo", "status<200")
    payload = json.loads(out)
    assert code == 4
    assert payload["rc"] == 4


def test_https_self_signed_requires_insecure(tls_http_server):
    with pytest.raises(NetkError) as raised:
        netk.probe_http(f"https://localhost:{tls_http_server.port}/", "GET", [], b"", 0, 4, 8192)
    assert raised.value.error_type == "tls"


def test_https_insecure_records_alpn_and_cipher(tls_http_server):
    payload = netk.probe_http(
        f"https://localhost:{tls_http_server.port}/", "GET", [], b"", 0, 3, 8192, True, False, False
    )
    assert payload["tls"]["version"]
    assert payload["tls"]["cipher"]
    assert payload["phases"]["tls_ms"] > 0
    assert payload["status"] == 200
