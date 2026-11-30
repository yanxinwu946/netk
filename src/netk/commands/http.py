"""One HTTP request, timed in six phases, with the body actually understood.

Why not ``curl -w``: parsing human output breaks on locale and version changes, and
``curl`` cannot tell you that the 300 ms you lost was certificate validation rather
than server think-time. Here the phases are measured separately, chunked framing is
decoded, and gzip/deflate bodies are decompressed before sizing and previewing.
"""

from __future__ import annotations

import gzip
import io
import socket
import ssl
import time
import zlib
from urllib.parse import urljoin, urlsplit

from ..contract import RC_NEGATIVE, RC_OK, RC_TIMEOUT, VERSION, NetkError, envelope
from ..targets import connect_addresses, resolve

DEFAULT_UA = f"netk/{VERSION} (+single-file diagnostics; zero deps)"
MAX_HEAD = 256 * 1024
REDIRECT_CODES = (301, 302, 303, 307, 308)


class _Feed:
    """Socket buffer that lets the chunk parser pull exactly what it needs."""

    def __init__(self, sock: socket.socket, initial: bytes) -> None:
        self.sock = sock
        self.buffer = initial
        self.eof = False

    def _fill(self) -> bool:
        if self.eof:
            return False
        try:
            chunk = self.sock.recv(4096)
        except socket.timeout:
            raise NetkError("timeout", "reading the response body timed out", RC_TIMEOUT) from None
        if not chunk:
            self.eof = True
            return False
        self.buffer += chunk
        return True

    def read_line(self) -> bytes | None:
        while b"\r\n" not in self.buffer:
            if not self._fill():
                if self.buffer:
                    line, self.buffer = self.buffer, b""
                    return line
                return None
        line, _, self.buffer = self.buffer.partition(b"\r\n")
        return line

    def read_exact(self, size: int) -> bytes:
        while len(self.buffer) < size:
            if not self._fill():
                break
        data, self.buffer = self.buffer[:size], self.buffer[size:]
        return data


def _connect(host: str, port: int, timeout: float) -> tuple[socket.socket, tuple, float]:
    addrs, _ = resolve(host, port)
    return connect_addresses(addrs, host, port, timeout)


def _read_head(sock: socket.socket, timeout: float) -> tuple[bytes, bytes, float]:
    buffer, ttfb, started = b"", None, time.perf_counter()
    sock.settimeout(timeout)
    while b"\r\n\r\n" not in buffer:
        if len(buffer) > MAX_HEAD:
            raise NetkError("http", "response head larger than 256 KiB")
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            raise NetkError("timeout", f"no response within {timeout}s", RC_TIMEOUT) from None
        if not chunk:
            if not buffer:
                raise NetkError("http", "no response before connection closed")
            raise NetkError("http", "connection closed inside the response head")
        if ttfb is None:
            ttfb = time.perf_counter() - started
        buffer += chunk
    head, _, rest = buffer.partition(b"\r\n\r\n")
    return head, rest, ttfb


def _parse_head(head: bytes) -> tuple[str, int, str, dict[str, str], list[str]]:
    lines = head.decode("iso-8859-1").split("\r\n")
    status_line = lines[0].strip()
    parts = status_line.split(" ", 2)
    if len(parts) < 2:
        raise NetkError("http", f"bad status line: {status_line!r}")
    version_token, status_text = parts[0], parts[1]
    try:
        status = int(status_text)
    except ValueError:
        raise NetkError("http", f"bad status code in {status_line!r}") from None
    reason = parts[2] if len(parts) > 2 else ""
    version = version_token.split("/", 1)[1] if "/" in version_token else version_token

    collected: dict[str, list[str]] = {}
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if not separator:
            continue
        key = name.strip().lower()
        if key:
            collected.setdefault(key, []).append(value.strip())
    headers = {key: ", ".join(values) for key, values in collected.items()}
    set_cookie = collected.get("set-cookie", [])
    return version, status, reason, headers, set_cookie


def _read_capped(feed: _Feed, limit: int) -> tuple[bytes, bool]:
    body = bytearray(feed.buffer[:limit])
    truncated = len(feed.buffer) > limit
    feed.buffer = b"" if truncated else feed.buffer[limit:]
    if truncated:
        return bytes(body), True
    while True:
        try:
            chunk = feed.sock.recv(4096)
        except socket.timeout:
            raise NetkError("timeout", "reading the response body timed out", RC_TIMEOUT) from None
        if not chunk:
            return bytes(body), False
        room = limit - len(body)
        if room <= 0:
            return bytes(body), True
        if len(chunk) > room:
            body += chunk[:room]
            return bytes(body), True
        body += chunk


def _read_chunked(feed: _Feed, max_body: int) -> tuple[bytes, int, bool]:
    body, wire, truncated = bytearray(), 0, False
    while True:
        line = feed.read_line()
        if line is None:
            raise NetkError("http", "chunked body ended without a final chunk")
        token = line.split(b";", 1)[0].strip()
        try:
            size = int(token, 16)
        except ValueError:
            raise NetkError("http", f"bad chunk size {token!r}") from None
        if size == 0:
            while True:
                trailer = feed.read_line()
                if trailer in (b"", None):
                    break
            break
        data = feed.read_exact(size)
        wire += len(data)
        room = max_body - len(body)
        if len(data) <= room:
            body += data
        else:
            body += data[: max(0, room)]
            truncated = True
        if len(data) < size:
            truncated = True
            break
        if feed.read_line() is None:
            break
    return bytes(body), wire, truncated


def _decode_body(body: bytes, encoding: str) -> tuple[bytes, str | None]:
    lowered = encoding.lower().strip()
    if not body or not lowered or lowered == "identity":
        return body, None
    try:
        if lowered in ("gzip", "x-gzip"):
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as handle:
                return handle.read(), None
        if lowered == "deflate":
            try:
                return zlib.decompress(body), None
            except zlib.error:
                return zlib.decompress(body, -zlib.MAX_WBITS), None
    except (OSError, EOFError, zlib.error) as exc:
        return body, f"{type(exc).__name__}: {exc}"
    return body, f"unsupported content-encoding {encoding!r}"


def probe_http(
    url: str,
    method: str = "GET",
    extra_headers: list[str] | None = None,
    body: bytes = b"",
    follow: int = 0,
    timeout: float = 5.0,
    max_body: int = 65536,
    insecure: bool = False,
    want_headers: bool = False,
    want_body: bool = False,
    started_at: float | None = None,
    redirects: list[dict] | None = None,
    decode: bool = True,
) -> dict:
    """Perform one request (plus redirects) and return the timed payload."""
    parts = urlsplit(url)
    scheme = (parts.scheme or "https").lower()
    if scheme not in ("http", "https"):
        raise NetkError("usage", f"unsupported scheme {scheme!r}", 2)
    host = parts.hostname
    if not host:
        raise NetkError("usage", f"bad URL {url!r}", 2)
    port = parts.port or (443 if scheme == "https" else 80)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")

    t0 = started_at if started_at is not None else time.perf_counter()
    addrs, dns_s = resolve(host, port)
    sock, sockaddr, connect_s = connect_addresses(addrs, host, port, timeout)

    tls_s, tls_info = 0.0, None
    try:
        if scheme == "https":
            context = ssl.create_default_context()
            context.check_hostname = not insecure
            context.verify_mode = ssl.CERT_NONE if insecure else ssl.CERT_REQUIRED
            started = time.perf_counter()
            try:
                sock = context.wrap_socket(sock, server_hostname=host)
            except ssl.SSLCertVerificationError as exc:
                raise NetkError("tls", f"certificate verification failed: {exc}") from exc
            except ssl.SSLError as exc:
                raise NetkError("tls", f"TLS handshake failed: {exc}") from exc
            tls_s = time.perf_counter() - started
            cipher = sock.cipher() or (None, None, None)
            tls_info = {
                "version": sock.version(),
                "cipher": cipher[0],
                "alpn": sock.selected_alpn_protocol(),
            }

        request = _build_request(
            method, path, host, port, scheme, extra_headers or [], body, decode
        )
        started = time.perf_counter()
        sock.sendall(request)
        write_s = time.perf_counter() - started

        head, rest, ttfb = _read_head(sock, timeout)
        version, status, reason, headers, set_cookie = _parse_head(head)

        if method == "HEAD":
            wire_body, wire_size, truncated = b"", 0, False
        elif "chunked" in headers.get("transfer-encoding", "").lower():
            wire_body, wire_size, truncated = _read_chunked(_Feed(sock, rest), max_body)
        elif headers.get("content-length", "").isdigit():
            length = int(headers["content-length"])
            truncated = length > max_body
            wire_body = _Feed(sock, rest).read_exact(min(length, max_body)) if max_body > 0 else b""
            wire_size = len(wire_body)
        else:
            wire_body, truncated = _read_capped(_Feed(sock, rest), max_body)
            wire_size = len(wire_body)

        read_s = time.perf_counter() - started - (ttfb or 0)
        total_s = time.perf_counter() - t0
    finally:
        sock.close()

    content_encoding = headers.get("content-encoding", "")
    decoded, decode_error = (
        _decode_body(wire_body, content_encoding) if decode else (wire_body, None)
    )
    if truncated and content_encoding and decode:
        decoded, decode_error = wire_body, "body truncated; not decoded"
    size = len(decoded)

    location = headers.get("location")
    if follow > 0 and status in REDIRECT_CODES and location:
        nxt = urljoin(url, location)
        chain = (redirects or []) + [{"url": url, "status": status, "location": nxt}]
        next_method = "GET" if status in (301, 302, 303) and method not in ("HEAD",) else method
        next_body = b"" if next_method != method else body
        return probe_http(
            nxt,
            next_method,
            extra_headers or [],
            next_body,
            follow - 1,
            timeout,
            max_body,
            insecure,
            want_headers,
            want_body,
            started_at=t0,
            redirects=chain,
            decode=decode,
        )

    payload = envelope(
        "http",
        rc=RC_OK if status < 400 else RC_NEGATIVE,
        url=url,
        final_url=url,
        status=status,
        reason=reason,
        http_version=version,
        remote_ip=sockaddr[0],
        remote_port=port,
        tls=tls_info,
        phases={
            "dns_ms": round(dns_s * 1000, 3),
            "connect_ms": round(connect_s * 1000, 3),
            "tls_ms": round(tls_s * 1000, 3),
            "write_ms": round(write_s * 1000, 3),
            "wait_ms": round(max(0.0, (ttfb or 0) - write_s) * 1000, 3),
            "transfer_ms": round(max(0.0, read_s) * 1000, 3),
            "total_ms": round(total_s * 1000, 3),
        },
        size=size,
        wire_size=wire_size,
        truncated=truncated,
        content_type=headers.get("content-type"),
        content_encoding=content_encoding or None,
        decode_error=decode_error,
        content_length=int(headers["content-length"])
        if headers.get("content-length", "").isdigit()
        else None,
        server=headers.get("server"),
        redirects=redirects or [],
    )
    if want_headers:
        payload["headers"] = headers
        if set_cookie:
            payload["set_cookie"] = set_cookie
    if want_body:
        payload["body_preview"] = decoded[:2000].decode("utf-8", "replace")
    return payload


def _build_request(
    method: str,
    path: str,
    host: str,
    port: int,
    scheme: str,
    extra_headers: list[str],
    body: bytes,
    decode: bool,
) -> bytes:
    default_port = 443 if scheme == "https" else 80
    host_header = host if port == default_port else f"{host}:{port}"
    supplied = {line.split(":", 1)[0].strip().lower() for line in extra_headers if ":" in line}
    lines = [f"{method} {path} HTTP/1.1"]
    if "host" not in supplied:
        lines.append(f"Host: {host_header}")
    lines += [
        f"User-Agent: {DEFAULT_UA}",
        "Accept: */*",
        f"Accept-Encoding: {'gzip, deflate' if decode else 'identity'}",
        "Connection: close",
    ]
    if body and "content-length" not in supplied:
        lines.append(f"Content-Length: {len(body)}")
    lines.extend(extra_headers)
    return ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1") + body


def run(args) -> dict:
    headers = []
    for header in args.header or []:
        if ":" not in header:
            raise NetkError("usage", f"bad header {header!r}, want 'Name: value'", 2)
        headers.append(header)
    body = args.data.encode() if args.data else b""
    payload = probe_http(
        args.url,
        args.method,
        headers,
        body,
        args.follow,
        args.timeout,
        args.max_body,
        args.insecure,
        args.headers,
        args.body,
        decode=not args.no_decode,
    )
    return payload
