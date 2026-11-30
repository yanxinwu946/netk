"""Latency and loss: ICMP where the OS allows it, TCP handshake where it does not.

The ``method`` field is part of the answer, because "3 ms average" means something
different when it is a TCP handshake rather than an ICMP echo. Permission is
handled by trying ``SOCK_DGRAM`` first (unprivileged ICMP on Linux/macOS), then
raw sockets, then falling back to TCP -- never by re-executing under sudo.
"""

from __future__ import annotations

import random
import socket
import struct
import time

from ..contract import RC_NEGATIVE, RC_TIMEOUT, NetkError, envelope
from ..targets import resolve

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REQUEST_V6 = 128
ICMP_ECHO_REPLY = 0
ICMP_ECHO_REPLY_V6 = 129


def _icmp_socket(family: int) -> tuple[socket.socket | None, str | None]:
    """Try unprivileged ICMP first, then raw. Returns (socket, method label)."""
    proto = socket.IPPROTO_ICMPV6 if family == socket.AF_INET6 else socket.IPPROTO_ICMP
    for socktype, kind in ((socket.SOCK_DGRAM, "icmp"), (socket.SOCK_RAW, "icmp_raw")):
        try:
            return socket.socket(family, socktype, proto), kind
        except OSError:
            continue
    return None, None


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def icmp_ping(
    address: str, family: int, count: int, interval: float, timeout: float, size: int
) -> dict | None:
    """Echo ``count`` times. Returns None when ICMP is unavailable at all."""
    sock, kind = _icmp_socket(family)
    if sock is None:
        return None
    is_v6 = family == socket.AF_INET6
    ident = random.randint(1, 0xFFFF)
    samples: list[dict] = []
    try:
        sock.settimeout(timeout)
        for seq in range(1, count + 1):
            if is_v6:
                header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST_V6, 0, 0, ident, seq)
            else:
                header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, 0, ident, seq)
            payload = struct.pack("!d", time.time()) + bytes(size)
            packet = header + payload
            if not is_v6 and kind == "icmp_raw":
                packet = packet[:2] + struct.pack("!H", checksum(packet)) + packet[4:]
            sent = time.perf_counter()
            try:
                sock.sendto(packet, (address, 0))
            except OSError as exc:
                return {"error": str(exc)}
            deadline = sent + timeout
            rtt, ttl = None, None
            while time.perf_counter() < deadline:
                try:
                    sock.settimeout(max(0.001, deadline - time.perf_counter()))
                    data, _ = sock.recvfrom(2048)
                except OSError:
                    break
                offset = 0
                if kind == "icmp_raw" and not is_v6 and len(data) > 20:
                    offset = (data[0] & 0x0F) * 4
                    ttl = data[8]
                reply = data[offset:]
                if len(reply) < 8:
                    continue
                rtype, _, _, _, rseq = struct.unpack("!BBHHH", reply[:8])
                if rtype not in (ICMP_ECHO_REPLY, ICMP_ECHO_REPLY_V6) or rseq != seq:
                    continue
                rtt = round((time.perf_counter() - sent) * 1000, 3)
                break
            samples.append({"seq": seq, "rtt_ms": rtt, "ttl": ttl})
            if seq < count:
                time.sleep(interval)
    finally:
        sock.close()
    return {"method": kind, "samples": samples}


def tcp_ping(host: str, port: int, count: int, interval: float, timeout: float) -> dict:
    samples = []
    for seq in range(1, count + 1):
        started = time.perf_counter()
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.close()
            samples.append({"seq": seq, "rtt_ms": round((time.perf_counter() - started) * 1000, 3)})
        except OSError:
            samples.append({"seq": seq, "rtt_ms": None})
        if seq < count:
            time.sleep(interval)
    return {"method": "tcp", "samples": samples}


def summarize(samples: list[dict]) -> dict:
    got = [s["rtt_ms"] for s in samples if s.get("rtt_ms") is not None]
    sent = len(samples)
    if not got:
        return {
            "sent": sent,
            "received": 0,
            "loss_pct": 100.0,
            "min_ms": None,
            "avg_ms": None,
            "max_ms": None,
            "mdev_ms": None,
            "jitter_ms": None,
        }
    avg = sum(got) / len(got)
    mdev = sum(abs(value - avg) for value in got) / len(got)
    deltas = [abs(got[i] - got[i - 1]) for i in range(1, len(got))]
    return {
        "sent": sent,
        "received": len(got),
        "loss_pct": round(100 * (sent - len(got)) / sent, 1),
        "min_ms": round(min(got), 3),
        "avg_ms": round(avg, 3),
        "max_ms": round(max(got), 3),
        "mdev_ms": round(mdev, 3),
        "jitter_ms": round(sum(deltas) / len(deltas), 3) if deltas else 0.0,
    }


def run(args) -> dict:
    host = args.host
    if args.count < 1:
        raise NetkError("usage", "--count must be >= 1", 2)
    if args.interval < 0:
        raise NetkError("usage", "--interval must be >= 0", 2)
    if not 0 <= args.size <= 65000:
        raise NetkError("usage", "--size must be within 0..65000", 2)

    port = args.port if args.method == "tcp" else 0
    family = {"ipv4": socket.AF_INET, "ipv6": socket.AF_INET6}.get(args.ip, socket.AF_UNSPEC)
    addrs, dns_s = resolve(host, port, family)
    address, family = addrs[0][1][0], addrs[0][0]

    payload = envelope(
        "ping",
        target=host,
        address=address,
        family="IPv6" if family == socket.AF_INET6 else "IPv4",
        dns_ms=round(dns_s * 1000, 3),
        count=args.count,
    )

    outcome = None
    if args.method in ("auto", "icmp"):
        outcome = icmp_ping(address, family, args.count, args.interval, args.timeout, args.size)
        if outcome is None and args.method == "icmp":
            raise NetkError(
                "connection",
                "ICMP unavailable (needs root/Administrator or a permissive ping_group_range)",
            )
    if outcome is not None and "error" in outcome:
        if args.method == "icmp":
            raise NetkError("connection", f"ICMP send failed: {outcome['error']}")
        payload["note"] = f"ICMP send failed ({outcome['error']}), falling back to TCP"
        outcome = None

    if outcome is None:
        result = tcp_ping(host, args.port, args.count, args.interval, args.timeout)
        payload["note"] = f"ICMP unavailable, measured TCP handshake to {host}:{args.port} instead"
    else:
        result = outcome

    payload.update(
        {
            "method": result["method"],
            "samples": result["samples"],
            "port": args.port if result["method"] == "tcp" else None,
        }
    )
    payload["stats"] = summarize(result["samples"])

    received = payload["stats"]["received"]
    if received == 0:
        payload["rc"] = RC_TIMEOUT
    elif payload["stats"]["loss_pct"] > 0:
        payload["rc"] = RC_NEGATIVE
    return payload


__all__ = ["icmp_ping", "tcp_ping", "summarize", "checksum", "run"]
