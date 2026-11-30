"""One DNS question over UDP, TCP, DoT or DoH, with truncation and timeout fallbacks.

Policy, in order:
  UDP (EDNS0, 1232-byte buffer) -> TCP on timeout -> report a next step in the error.
  A truncated UDP answer is retried over TCP instead of being returned half-empty.
DoH goes through an opener with proxies disabled, because netk probes the network
as it actually is, not as ``http_proxy`` wishes it were.
"""

from __future__ import annotations

import base64
import contextlib
import socket
import ssl
import struct
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from ..contract import RC_TIMEOUT, NetkError
from .codec import build_query, parse_response


def dns_query(
    name: str,
    qtype: int,
    server: str,
    port: int = 53,
    use_tcp: bool = False,
    timeout: float = 5.0,
    doh: str | None = None,
    allow_tcp_retry: bool = True,
    *,
    dot: bool = False,
    doh_get: bool = False,
    retries: int = 1,
) -> dict:
    """Ask one question and return the parsed message plus transport metadata."""
    _, packet = build_query(name, qtype)
    attempt = 0
    while True:
        try:
            return _exchange(
                name,
                qtype,
                server,
                port,
                use_tcp,
                timeout,
                doh,
                allow_tcp_retry,
                dot,
                doh_get,
                packet,
            )
        except NetkError as exc:
            attempt += 1
            if attempt >= max(1, retries) or exc.rc != RC_TIMEOUT:
                raise
            time.sleep(min(0.2 * attempt, 1.0))


def _exchange(
    name, qtype, server, port, use_tcp, timeout, doh, allow_tcp_retry, dot, doh_get, packet
) -> dict:
    started = time.perf_counter()
    udp_timeout = False
    if doh:
        endpoint = urlsplit(doh)
        data, transport = _doh(packet, doh, timeout, doh_get), "doh"
        server, port = endpoint.hostname or doh, endpoint.port or 443
    elif dot:
        data, transport = _stream(packet, server, port or 853, timeout, tls=True), "dot"
    elif use_tcp:
        data, transport = _stream(packet, server, port, timeout, tls=False), "tcp"
    else:
        try:
            data = _udp(packet, server, port, timeout)
            transport = "udp"
        except socket.timeout:
            if not allow_tcp_retry:
                raise NetkError(
                    "timeout", f"DNS query to {server}:{port} timed out", RC_TIMEOUT
                ) from None
            try:
                data, transport = _stream(packet, server, port, timeout, tls=False), "tcp"
                udp_timeout = True
            except NetkError as exc:
                raise NetkError(
                    "timeout",
                    f"no UDP reply from {server}:{port} in {timeout}s; TCP retry failed "
                    f"({exc.message}); if this network filters DNS, add "
                    f"--doh https://dns.alidns.com/dns-query",
                    RC_TIMEOUT,
                ) from exc

    elapsed = time.perf_counter() - started
    parsed = parse_response(data)
    if parsed["flags"]["truncated"] and transport == "udp":
        try:
            parsed = parse_response(_stream(packet, server, port, timeout, tls=False))
            transport = "tcp"
        except NetkError as exc:
            # A truncated answer still beats no answer; say why it is incomplete.
            parsed["truncated_retry_error"] = exc.message

    if parsed["id"] != struct.unpack("!H", packet[:2])[0]:
        raise NetkError("dns", "response id mismatch")

    parsed.update(
        {
            "server": server,
            "port": port,
            "transport": transport,
            "query_time_ms": round(elapsed * 1000, 3),
        }
    )
    if udp_timeout:
        parsed["udp_timeout"] = True
    return parsed


def _udp(packet: bytes, server: str, port: int, timeout: float) -> bytes:
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    query_id = struct.unpack("!H", packet[:2])[0]
    try:
        sock.sendto(packet, (server, port))
        deadline = time.perf_counter() + timeout
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise socket.timeout()
            sock.settimeout(remaining)
            try:
                candidate, _ = sock.recvfrom(4096)
            except ConnectionResetError:
                # Windows surfaces ICMP port-unreachable as WSAECONNRESET. Treat
                # it as silence so the TCP retry (and its advice) still runs.
                raise socket.timeout() from None
            if len(candidate) >= 2 and struct.unpack("!H", candidate[:2])[0] == query_id:
                return candidate
    except ConnectionResetError:
        raise socket.timeout() from None
    finally:
        sock.close()


def _stream(packet: bytes, server: str, port: int, timeout: float, tls: bool) -> bytes:
    try:
        raw = socket.create_connection((server, port), timeout=timeout)
    except socket.timeout:
        raise NetkError(
            "timeout", f"TCP connect to {server}:{port} timed out", RC_TIMEOUT
        ) from None
    except OSError as exc:
        raise NetkError("connection", f"TCP connect to {server}:{port} failed: {exc}") from exc
    sock = raw
    try:
        if tls:
            context = ssl.create_default_context()
            try:
                sock = context.wrap_socket(raw, server_hostname=server)
            except ssl.SSLError as exc:
                raw.close()
                raise NetkError("tls", f"TLS handshake with {server}:{port} failed: {exc}") from exc
        # after wrap_socket the original socket object is detached: only touch `sock`
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        length = struct.unpack("!H", _recv_exact(sock, 2))[0]
        if length == 0:
            raise NetkError("dns", "empty response over TCP")
        return _recv_exact(sock, length)
    except socket.timeout:
        raise NetkError("timeout", f"read from {server}:{port} timed out", RC_TIMEOUT) from None
    except OSError as exc:
        raise NetkError("connection", f"TCP exchange with {server}:{port} failed: {exc}") from exc
    finally:
        with contextlib.suppress(OSError):
            sock.close()


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = b""
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            raise NetkError("dns", "connection closed mid-response")
        chunks += part
    return chunks


def _doh(packet: bytes, endpoint: str, timeout: float, get: bool) -> bytes:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    if get:
        encoded = base64.urlsafe_b64encode(packet).rstrip(b"=").decode("ascii")
        separator = "&" if urlsplit(endpoint).query else "?"
        url = f"{endpoint}{separator}dns={encoded}"
        request = urllib.request.Request(
            url, headers={"Accept": "application/dns-message"}, method="GET"
        )
    else:
        request = urllib.request.Request(
            endpoint,
            data=packet,
            method="POST",
            headers={
                "Content-Type": "application/dns-message",
                "Accept": "application/dns-message",
            },
        )
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        raise NetkError("dns", f"DoH endpoint returned HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, socket.timeout):
            raise NetkError("timeout", f"DoH query to {endpoint} timed out", RC_TIMEOUT) from exc
        raise NetkError("dns", f"DoH query to {endpoint} failed: {exc.reason}") from exc
    except socket.timeout:
        raise NetkError("timeout", f"DoH query to {endpoint} timed out", RC_TIMEOUT) from None
