"""Where the OS keeps its resolvers, and how netk finds them without a subprocess.

Order: ``NETK_DNS`` env -> ``/etc/resolv.conf`` -> Windows registry -> public fallback.
The ``source`` label is part of the contract (``env`` / ``system`` / ``fallback``)
because "which resolver answered" is usually the first question in a DNS incident.
"""

from __future__ import annotations

import os
import sys

from ..targets import split_servers, unique, windows_resolvers

RESOLV_CONF = "/etc/resolv.conf"
STUB_RESOLVERS = {"127.0.0.53", "127.0.0.54"}  # systemd-resolved stub
FALLBACK = ["1.1.1.1", "8.8.8.8"]


def resolver_config() -> dict:
    """Return ``{servers, source, file?, stub}`` describing this machine's resolver."""
    env = os.environ.get("NETK_DNS")
    if env:
        servers = [s.strip() for s in env.split(",") if s.strip()]
        return {"servers": servers, "source": "env", "stub": False}

    servers = _resolv_conf()
    if servers:
        return {
            "servers": servers,
            "source": "system",
            "file": RESOLV_CONF,
            "stub": all(s in STUB_RESOLVERS for s in servers),
        }

    if sys.platform.startswith("win"):
        try:
            servers = unique(windows_resolvers())
        except ImportError:
            servers = []
        if servers:
            return {"servers": servers, "source": "system", "file": "registry", "stub": False}

    return {"servers": list(FALLBACK), "source": "fallback", "stub": False}


def _resolv_conf() -> list[str]:
    try:
        with open(RESOLV_CONF, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return []
    servers = []
    for line in lines:
        fields = line.split()
        if len(fields) > 1 and fields[0] == "nameserver" and not fields[1].startswith("#"):
            servers.append(fields[1])
    return servers


def system_resolvers() -> tuple[list[str], str]:
    """Compatibility wrapper: ``(servers, source)``."""
    config = resolver_config()
    return config["servers"], config["source"]


def split_endpoint(value: str, default_port: int = 53) -> tuple[str, int]:
    """Split ``ip``, ``ip:port``, ``[v6]`` or ``[v6]:port``."""
    value = value.strip()
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port) if port.isdigit() else default_port
    if value.count(":") == 1:
        host, port = value.split(":")
        if port.isdigit():
            return host, int(port)
    return value, default_port


__all__ = ["resolver_config", "system_resolvers", "split_endpoint", "split_servers"]
