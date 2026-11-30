#!/usr/bin/env python3
"""Offline smoke tests: every server here is started locally by the test itself.

Run:  python tests/test_smoke.py
"""

import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import netk  # noqa: E402


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class DnsServer:
    """Minimal authoritative-ish responder on 127.0.0.1:udp."""

    def __init__(self, answer_ip="127.0.0.1"):
        self.answer_ip = answer_ip
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self.stop:
            try:
                query, peer = self.sock.recvfrom(2048)
            except OSError:
                return
            try:
                _, offset = netk._read_name(query, 12)
                question = query[12 : offset + 4]
                qid = struct.unpack("!H", query[:2])[0]
                reply = (
                    struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
                    + question
                    + b"\xc0\x0c"
                    + struct.pack("!HHIH", 1, 1, 60, 4)
                    + socket.inet_aton(self.answer_ip)
                )
                self.sock.sendto(reply, peer)
            except Exception:
                continue

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop = True
        self.sock.close()


class TcpServer:
    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            conn.close()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop = True
        self.sock.close()


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers()
            return
        body = b"netk says hello\n" * 50
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class HttpServer:
    def __enter__(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class TlsServer:
    """Self-signed server; skipped when openssl is unavailable."""

    def __init__(self, cert, key):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                with self.context.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1024)
            except Exception:
                conn.close()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop = True
        self.sock.close()


def make_cert(directory):
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "30",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


class TestDnsCodec(unittest.TestCase):
    def test_qname(self):
        self.assertEqual(netk._qname("a.b"), b"\x01a\x01b\x00")
        self.assertEqual(netk._qname("example.com."), b"\x07example\x03com\x00")

    def test_parse_compressed_answer(self):
        qid, packet = netk.build_query("example.test", 1)
        question = packet[12 : packet.index(b"\x00", 12) + 5]
        reply = (
            struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
            + question
            + b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + socket.inet_aton("10.1.2.3")
        )
        parsed = netk.parse_response(reply)
        self.assertEqual(parsed["rcode"], "NOERROR")
        self.assertEqual(parsed["answer"][0]["value"], "10.1.2.3")
        self.assertEqual(parsed["answer"][0]["name"], "example.test")

    def test_mx_and_txt_rdata(self):
        qid, packet = netk.build_query("example.test", 15)
        question = packet[12 : packet.index(b"\x00", 12) + 5]
        mx = struct.pack("!H", 10) + b"\xc0\x0c"
        txt = b"\x07v=spf1 " + b"\x04-all"
        reply = (
            struct.pack("!HHHHHH", qid, 0x8180, 1, 2, 0, 0)
            + question
            + b"\xc0\x0c"
            + struct.pack("!HHIH", 15, 1, 60, len(mx))
            + mx
            + b"\xc0\x0c"
            + struct.pack("!HHIH", 16, 1, 60, len(txt))
            + txt
        )
        parsed = netk.parse_response(reply)
        mx_rec = next(r for r in parsed["answer"] if r["type"] == "MX")
        txt_rec = next(r for r in parsed["answer"] if r["type"] == "TXT")
        self.assertEqual(mx_rec["value"], "10 example.test")
        self.assertEqual(txt_rec["value"], "v=spf1 -all")

    def test_nxdomain_rcode(self):
        qid, packet = netk.build_query("nope.test", 1)
        question = packet[12 : packet.index(b"\x00", 12) + 5]
        reply = struct.pack("!HHHHHH", qid, 0x8183, 1, 0, 0, 0) + question
        self.assertEqual(netk.parse_response(reply)["rcode"], "NXDOMAIN")


class TestProbes(unittest.TestCase):
    def test_dns_query_roundtrip(self):
        with DnsServer("127.0.0.9") as server:
            result = netk.dns_query("example.test", 1, "127.0.0.1", server.port, False, 2.0)
        self.assertEqual(result["answer"][0]["value"], "127.0.0.9")
        self.assertEqual(result["transport"], "udp")
        self.assertGreater(result["query_time_ms"], 0)

    def test_tcp_open_and_closed(self):
        with TcpServer() as server:
            sock, family, sockaddr, elapsed, _ = netk.tcp_connect("127.0.0.1", server.port, 2)
            sock.close()
            self.assertGreaterEqual(elapsed, 0)
            self.assertEqual(sockaddr[0], "127.0.0.1")
        closed_port = free_port()  # bound then released, so nothing listens there
        with self.assertRaises(netk.NetkError) as raised:
            netk.tcp_connect("127.0.0.1", closed_port, 1)
        self.assertIn(raised.exception.error_type, ("connection", "timeout"))

    def test_http_phases_and_redirect(self):
        with HttpServer() as server:
            payload = netk.probe_http(
                f"http://127.0.0.1:{server.port}/", "GET", [], b"", 0, 2, 8192, False, False, False
            )
            self.assertEqual(payload["status"], 200)
            self.assertGreater(payload["size"], 0)
            for key in (
                "dns_ms",
                "connect_ms",
                "tls_ms",
                "write_ms",
                "wait_ms",
                "transfer_ms",
                "total_ms",
            ):
                self.assertIn(key, payload["phases"])
            followed = netk.probe_http(
                f"http://127.0.0.1:{server.port}/redir",
                "GET",
                [],
                b"",
                1,
                2,
                8192,
                False,
                False,
                False,
            )
            self.assertEqual(followed["status"], 200)
            self.assertEqual(len(followed["redirects"]), 1)

    def test_tls_self_signed(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl not available")
        with tempfile.TemporaryDirectory() as directory:
            cert, key = make_cert(directory)
            with TlsServer(cert, key) as server:
                strict = netk.probe_tls("localhost", server.port, 3, insecure=False)
                self.assertFalse(strict["verified"])
                self.assertIn(
                    "verify failed", strict["verify_error"].lower() or strict["verify_error"]
                )
                self.assertEqual(strict["verdict"]["valid"], False)
                relaxed = netk.probe_tls("localhost", server.port, 3, insecure=True)
                self.assertTrue(relaxed["verify_skipped"])
                self.assertEqual(relaxed["verdict"]["valid"], None)
                self.assertEqual(relaxed["certificate"]["subject"]["commonName"], "localhost")


class TestCliContract(unittest.TestCase):
    def run_netk(self, *args):
        result = subprocess.run(
            [sys.executable, os.path.join(ROOT, "netk.py"), *args],
            capture_output=True,
            text=True,
            timeout=20,
        )
        return result

    def test_json_object_and_exit_code(self):
        with TcpServer() as server:
            result = self.run_netk("--json", "tcp", "127.0.0.1", str(server.port))
        payload = json.loads(result.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["rc"], 0)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(payload["results"][0]["state"], "open")

    def test_negative_verdict_exit_code(self):
        result = self.run_netk("tcp", "127.0.0.1", "1", "--json")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["rc"], 1)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(payload["results"][0]["state"], "closed")

    def test_dns_cli(self):
        with DnsServer("10.9.8.7") as server:
            result = self.run_netk(
                "dns",
                "example.test",
                "A",
                "--server",
                f"127.0.0.1:{server.port}",
                "--json",
                "--timeout",
                "2",
            )
        payload = json.loads(result.stdout)
        self.assertEqual(payload["answer"][0]["value"], "10.9.8.7")
        self.assertEqual(payload["rc"], 0)

    def test_usage_error(self):
        result = self.run_netk("dns", "example.com", "NOPE", "--json")
        payload = json.loads(result.stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error_type"], "usage")
        self.assertEqual(result.returncode, 2)

    def test_unresolvable_host(self):
        result = self.run_netk("tcp", "no-such-host.invalid.", "80", "--json", "--timeout", "2")
        payload = json.loads(result.stdout)
        self.assertEqual(payload["error_type"], "dns")
        self.assertFalse(payload["ok"])


class TestSummarize(unittest.TestCase):
    def test_stats(self):
        stats = netk.summarize([{"rtt_ms": 10}, {"rtt_ms": 20}, {"rtt_ms": None}])
        self.assertEqual((stats["sent"], stats["received"]), (3, 2))
        self.assertEqual(stats["loss_pct"], 33.3)
        self.assertEqual(stats["min_ms"], 10)
        self.assertEqual(stats["avg_ms"], 15)
        self.assertEqual(stats["max_ms"], 20)
        self.assertEqual(stats["jitter_ms"], 10)

    def test_all_lost(self):
        stats = netk.summarize([{"rtt_ms": None}])
        self.assertEqual(stats["loss_pct"], 100.0)
        self.assertIsNone(stats["avg_ms"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
