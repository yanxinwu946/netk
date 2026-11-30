"""``netk doctor``: the local facts that make a probe result reproducible.

An answer like "DNS took 300 ms" is only actionable once you know which resolver
answered and whether a proxy was supposed to be in the path. This command collects
resolver config, egress address, local families and proxy variables -- passively,
without sending probe traffic -- plus a short list of warnings.
"""

from __future__ import annotations

import os
import platform
import socket
import sys

from ..contract import NetkError, envelope
from ..dns.resolver import resolver_config
from ..targets import egress_ip, local_addresses

PROXY_VARS = (
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
)


def run(args) -> dict:
    config = resolver_config()
    proxies = {name: os.environ[name] for name in PROXY_VARS if os.environ.get(name)}
    warnings: list[str] = []
    checks: list[dict] = []

    if config["source"] == "fallback":
        warnings.append("no OS resolver found; DNS falls back to 1.1.1.1 / 8.8.8.8")
    checks.append(
        {
            "check": "resolver_detected",
            "ok": config["source"] != "fallback",
            "detail": f"{config['source']}: {', '.join(config['servers'])}",
        }
    )

    if config.get("stub"):
        warnings.append(
            "resolver is the systemd-resolved stub; per-link answers may differ from "
            "a direct query — compare with --server"
        )

    if proxies:
        warnings.append(
            "proxy variables are set, but netk always connects directly: diagnostics "
            "describe the real path, not the proxied one"
        )
    checks.append(
        {
            "check": "proxy_bypassed",
            "ok": True,
            "detail": "netk never honours http_proxy; probe results are direct",
        }
    )

    egress = egress_ip()
    if egress is None:
        warnings.append("no IPv4 egress address could be determined")
    checks.append({"check": "egress_ipv4", "ok": egress is not None, "detail": egress or "-"})

    addresses = local_addresses()
    checks.append(
        {
            "check": "local_ipv6",
            "ok": bool(addresses["ipv6"]),
            "detail": ", ".join(addresses["ipv6"]) or "none (IPv6 may still work off-link)",
        }
    )

    payload = envelope(
        "doctor",
        hostname=socket.gethostname(),
        platform=platform.platform(),
        python=sys.version.split()[0],
        resolvers=config,
        resolver_count=len(config["servers"]),
        proxy=proxies,
        egress_ip=egress,
        addresses=addresses,
        checks=checks,
        warnings=warnings,
    )
    if config["source"] == "fallback" and not config["servers"]:
        raise NetkError("dns", "no resolver configured at all")
    return payload
