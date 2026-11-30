"""Shared offline fixtures: every server is started locally by the test run.

No test here may reach the internet. If a test needs TLS it generates a
self-signed certificate with the ``openssl`` binary and skips when unavailable.
"""

from __future__ import annotations

import base64
import gzip
import io
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import netk  # noqa: E402
from netk.dns.codec import read_name  # noqa: E402

BODY = b"netk says hello\n" * 50


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def dns_reply(query: bytes, answer_ip: str = "127.0.0.9", truncate: bool = False) -> bytes:
    """A minimal A-record answer that echoes the question, for every test server."""
    _, offset = read_name(query, 12)
    question = query[12 : offset + 4]
    qid = struct.unpack("!H", query[:2])[0]
    if truncate:
        return struct.pack("!HHHHHH", qid, 0x8380, 1, 0, 0, 0) + question
    return (
        struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
        + question
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, 60, 4)
        + socket.inet_aton(answer_ip)
    )


class DnsServer:
    """Authoritative-ish responder on 127.0.0.1, UDP and TCP on the same port."""

    def __init__(self, answer_ip: str = "127.0.0.9", truncate_udp: bool = False) -> None:
        self.answer_ip = answer_ip
        self.truncate_udp = truncate_udp
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.port = self.udp.getsockname()[1]
        self.tcp = socket.socket()
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", self.port))
        self.tcp.listen(8)
        self.stop = False
        self.udp_queries = 0
        self.tcp_queries = 0
        self._threads = [
            threading.Thread(target=self._serve_udp, daemon=True),
            threading.Thread(target=self._serve_tcp, daemon=True),
        ]

    def _reply(self, query: bytes, transport: str) -> bytes:
        return dns_reply(query, self.answer_ip, truncate=self.truncate_udp and transport == "udp")

    def _serve_udp(self) -> None:
        while not self.stop:
            try:
                query, peer = self.udp.recvfrom(2048)
            except OSError:
                return
            self.udp_queries += 1
            try:
                self.udp.sendto(self._reply(query, "udp"), peer)
            except Exception:
                continue

    def _serve_tcp(self) -> None:
        while not self.stop:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                return
            self.tcp_queries += 1
            try:
                conn.settimeout(2)
                size = struct.unpack("!H", conn.recv(2))[0]
                query = b""
                while len(query) < size:
                    part = conn.recv(size - len(query))
                    if not part:
                        break
                    query += part
                reply = self._reply(query, "tcp")
                conn.sendall(struct.pack("!H", len(reply)) + reply)
            except Exception:
                pass
            finally:
                conn.close()

    def __enter__(self) -> DnsServer:
        for thread in self._threads:
            thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop = True
        self.udp.close()
        self.tcp.close()


class TcpServer:
    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            conn.close()

    def __enter__(self) -> TcpServer:
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop = True
        self.sock.close()


def _response(status: str, headers: list[tuple[str, str]], body: bytes = b"") -> bytes:
    lines = [f"HTTP/1.1 {status}"] + [f"{name}: {value}" for name, value in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1") + body


class HttpServer:
    """Raw-socket HTTP server so framing (chunked, gzip, close-delimited) is exact."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3)
            request = b""
            while b"\r\n\r\n" not in request:
                part = conn.recv(4096)
                if not part:
                    return
                request += part
            head = request.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1")
            lines = head.split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            length = 0
            for line in lines[1:]:
                if line.lower().startswith("content-length:"):
                    length = int(line.split(":", 1)[1])
            body = request.split(b"\r\n\r\n", 1)[1]
            while len(body) < length:
                body += conn.recv(length - len(body))
            conn.sendall(self._route(method, target, body))
        except Exception:
            pass
        finally:
            conn.close()

    def _route(self, method: str, target: str, body: bytes = b"") -> bytes:
        path = target.split("?", 1)[0]
        if path == "/redir":
            return _response("302 Found", [("Location", "/"), ("Content-Length", "0")])
        if path == "/chunked":
            chunks = [b"chunk-one ", b"chunk-two ", b"chunk-three"]
            parts = [f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n" for chunk in chunks]
            head = _response(
                "200 OK",
                [
                    ("Transfer-Encoding", "chunked"),
                    ("Content-Type", "text/plain"),
                ],
            )
            return head + b"".join(parts) + b"0\r\nX-Trailer: yes\r\n\r\n"
        if path == "/gzip":
            payload = gzip.compress(BODY)
            return _response(
                "200 OK",
                [
                    ("Content-Encoding", "gzip"),
                    ("Content-Type", "text/plain; charset=utf-8"),
                    ("Content-Length", str(len(payload))),
                ],
                payload,
            )
        if path == "/big":
            payload = b"x" * 100_000
            return _response("200 OK", [("Content-Length", str(len(payload)))], payload)
        if path == "/no-length":
            return _response("200 OK", [("Connection", "close")], BODY)
        if path == "/cookies":
            return _response(
                "200 OK",
                [
                    ("Set-Cookie", "a=1; Path=/"),
                    ("Set-Cookie", "b=2; Path=/"),
                    ("Content-Length", "0"),
                ],
            )
        if path == "/missing":
            return _response("404 Not Found", [("Content-Length", "0")])
        if path == "/head":
            return _response(
                "200 OK", [("Content-Length", str(len(BODY)))], b"" if method == "HEAD" else BODY
            )
        if path == "/dns-query":
            query = body
            if method == "GET":
                encoded = parse_qs(urlsplit(target).query).get("dns", [""])[0]
                query = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
            reply = dns_reply(query)
            return _response(
                "200 OK",
                [
                    ("Content-Type", "application/dns-message"),
                    ("Content-Length", str(len(reply))),
                ],
                reply,
            )
        return _response(
            "200 OK",
            [
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Content-Length", str(len(BODY))),
            ],
            b"" if method == "HEAD" else BODY,
        )

    def __enter__(self) -> HttpServer:
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop = True
        self.sock.close()


class TlsHttpServer(HttpServer):
    """Same routes as HttpServer, but each connection is wrapped in TLS."""

    def __init__(self, cert: str, key: str) -> None:
        super().__init__()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn = self.context.wrap_socket(conn, server_side=True)
        except Exception:
            conn.close()
            return
        super()._handle(conn)


class TlsServer:
    def __init__(self, cert: str, key: str) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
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

    def __enter__(self) -> TlsServer:
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop = True
        self.sock.close()


class DotServer:
    """DNS over TLS: length-prefixed DNS messages inside a TLS session."""

    def __init__(self, cert: str, key: str) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.queries = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            try:
                with self.context.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(3)
                    size = struct.unpack("!H", tls.recv(2))[0]
                    query = b""
                    while len(query) < size:
                        query += tls.recv(size - len(query))
                    self.queries += 1
                    reply = dns_reply(query)
                    tls.sendall(struct.pack("!H", len(reply)) + reply)
            except Exception:
                conn.close()

    def __enter__(self) -> DotServer:
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop = True
        self.sock.close()


@pytest.fixture
def dns_server():
    with DnsServer() as server:
        yield server


@pytest.fixture
def truncated_dns_server():
    with DnsServer(truncate_udp=True) as server:
        yield server


@pytest.fixture
def tcp_server():
    with TcpServer() as server:
        yield server


@pytest.fixture
def http_server():
    with HttpServer() as server:
        yield server


@pytest.fixture(scope="session")
def cert_files(tmp_path_factory) -> tuple[str, str]:
    if not shutil.which("openssl"):
        pytest.skip("openssl is not available")
    directory = tmp_path_factory.mktemp("certs")
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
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
    return str(cert), str(key)


@pytest.fixture
def tls_server(cert_files):
    with TlsServer(*cert_files) as server:
        yield server


@pytest.fixture
def tls_http_server(cert_files):
    with TlsHttpServer(*cert_files) as server:
        yield server


@pytest.fixture
def dot_server(cert_files):
    with DotServer(*cert_files) as server:
        yield server


@pytest.fixture
def doh_server():
    with HttpServer() as server:
        yield server


@pytest.fixture
def cli():
    """Run the CLI in-process; returns (exit_code, stdout, stderr)."""

    def run(*args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = netk.main(list(args))
        return code, out.getvalue(), err.getvalue()

    return run


__all__ = ["DnsServer", "TcpServer", "HttpServer", "TlsServer", "free_port", "BODY", "ROOT"]
