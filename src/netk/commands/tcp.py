"""``netk tcp``: port reachability, connect time, optional banner.

All ports share one resolution, so a five-port sweep does not count DNS five times.
"filtered" means the connect timed out (dropped packets), while "closed" means the
host answered with RST -- two different failure modes an agent should not conflate.
"""

from __future__ import annotations

import socket
import time

from ..contract import RC_NEGATIVE, NetkError, envelope
from ..targets import resolve, tcp_connect


def run(args) -> dict:
    host = args.host
    ports = args.ports or [80]
    for port in ports:
        if not 0 < port < 65536:
            raise NetkError("usage", f"port {port} out of range 1..65535", 2)

    addrs, dns_s = resolve(host, ports[0], socket.AF_UNSPEC)
    payload = envelope(
        "tcp",
        host=host,
        addresses=[sockaddr[0] for _, sockaddr in addrs],
        dns_ms=round(dns_s * 1000, 3),
    )

    results = []
    for port in ports:
        entry = {"port": port, "state": "closed", "connect_ms": None, "banner": None}
        started = time.perf_counter()
        try:
            sock, _, sockaddr, connect_s, _ = tcp_connect(host, port, args.timeout, addrs)
            entry.update(
                {
                    "state": "open",
                    "connect_ms": round(connect_s * 1000, 3),
                    "remote_ip": sockaddr[0],
                }
            )
            if args.banner:
                try:
                    sock.settimeout(min(args.timeout, 2.0))
                    entry["banner"] = (
                        sock.recv(args.banner_bytes).decode("utf-8", "replace").strip()
                    )
                except OSError:
                    pass
            sock.close()
        except NetkError as exc:
            if exc.error_type == "dns":
                raise
            entry["detail"] = exc.message
            if exc.error_type == "timeout":
                entry["state"] = "filtered"
            entry["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
        results.append(entry)

    payload["results"] = results
    payload["open_count"] = sum(1 for item in results if item["state"] == "open")
    if payload["open_count"] != len(results):
        payload["rc"] = RC_NEGATIVE
    return payload
