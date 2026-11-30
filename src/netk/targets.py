"""Target parsing, name resolution and TCP connect helpers shared by every probe.

Keeping these in one place is what makes ``netk tcp``, ``netk tls`` and ``netk http``
agree on the same ``host:port`` grammar and the same IPv4/IPv6 happy-eyeballs-lite
policy: first address that accepts the connection wins, DNS time counted separately.
"""

from __future__ import annotations

import contextlib
import socket
import time
from collections.abc import Iterable, Sequence
from typing import NamedTuple

from .contract import RC_TIMEOUT, NetkError

Addr = tuple[int, tuple]


class ConnectResult(NamedTuple):
    sock: socket.socket
    family: int
    sockaddr: tuple
    connect_s: float
    dns_s: float


def parse_host_port(target: str, default_port: int) -> tuple[str, int]:
    """Accept ``host``, ``host:port``, ``[v6]:port`` and full URLs."""
    if "://" in target:
        from urllib.parse import urlsplit

        parts = urlsplit(target)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if not parts.hostname:
            raise NetkError("usage", f"bad URL {target!r}", 2)
        return parts.hostname, port
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        text = rest.lstrip(":")
        return host, int(text) if text.isdigit() else default_port
    if target.count(":") == 1:
        host, port_text = target.split(":")
        if port_text.isdigit():
            return host, int(port_text)
    return target, default_port


def resolve(host: str, port: int, family: int = socket.AF_UNSPEC) -> tuple[list[Addr], float]:
    """Return unique ``(family, sockaddr)`` pairs plus how long the lookup took."""
    started = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, family, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise NetkError("dns", f"cannot resolve {host}: {exc}") from exc
    elapsed = time.perf_counter() - started
    seen, out = set(), []
    for fam, _, _, _, sockaddr in infos:
        key = (fam, sockaddr)
        if key in seen:
            continue
        seen.add(key)
        out.append((fam, sockaddr))
    if not out:
        raise NetkError("dns", f"no address for {host} in the requested family")
    return out, elapsed


def with_port(sockaddr: tuple, port: int) -> tuple:
    """Replace the port inside an IPv4/IPv6 sockaddr without losing scope ids."""
    return (sockaddr[0], port, *sockaddr[2:])


def connect_addresses(
    addrs: Sequence[Addr], host: str, port: int, timeout: float
) -> tuple[socket.socket, tuple, float]:
    """Try each resolved address in order; the first TCP handshake wins."""
    last_error: OSError | None = None
    for family, sockaddr in addrs:
        sockaddr = with_port(sockaddr, port)
        candidate = socket.socket(family, socket.SOCK_STREAM)
        candidate.settimeout(timeout)
        started = time.perf_counter()
        try:
            candidate.connect(sockaddr)
            return candidate, sockaddr, time.perf_counter() - started
        except socket.timeout:
            candidate.close()
            raise NetkError(
                "timeout", f"connect to {host}:{port} timed out after {timeout}s", RC_TIMEOUT
            ) from None
        except OSError as exc:
            candidate.close()
            last_error = exc
    raise NetkError("connection", f"connect to {host}:{port} failed: {last_error}")


def tcp_connect(
    host: str, port: int, timeout: float, addrs: Sequence[Addr] | None = None
) -> ConnectResult:
    """Resolve (unless already resolved) and connect, with phase timing."""
    if addrs is None:
        addrs, dns_s = resolve(host, port)
    else:
        dns_s = 0.0
    sock, sockaddr, connect_s = connect_addresses(addrs, host, port, timeout)
    return ConnectResult(sock, _family_of(addrs, sockaddr), sockaddr, connect_s, dns_s)


def _family_of(addrs: Sequence[Addr], sockaddr: tuple) -> int:
    for family, candidate in addrs:
        if candidate == sockaddr:
            return family
    return socket.AF_INET


# ------------------------------------------------------------------- system bits


def split_servers(value: str) -> list[str]:
    return [s for s in str(value).replace(",", " ").replace(";", " ").split() if s]


def windows_resolvers() -> list[str]:
    """Static + DHCP DNS servers, read per interface (global NameServer is often empty)."""
    import winreg

    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
    found: list[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as key:
            with contextlib.suppress(OSError):
                found += split_servers(winreg.QueryValueEx(key, "NameServer")[0])
            with winreg.OpenKey(key, "Interfaces") as interfaces:
                index = 0
                while True:
                    try:
                        guid = winreg.EnumKey(interfaces, index)
                    except OSError:
                        break
                    index += 1
                    try:
                        with winreg.OpenKey(interfaces, guid) as iface:
                            for name in ("DhcpNameServer", "NameServer"):
                                with contextlib.suppress(OSError):
                                    found += split_servers(winreg.QueryValueEx(iface, name)[0])
                    except OSError:
                        continue
    except OSError:
        pass
    return found


def local_addresses() -> dict[str, list[str]]:
    """Best-effort set of addresses bound to this host, split by family."""
    out: dict[str, list[str]] = {"ipv4": [], "ipv6": []}
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None)
    except socket.gaierror:
        infos = []
    for family, _, _, _, sockaddr in infos:
        value = sockaddr[0].split("%", 1)[0]
        bucket = "ipv6" if family == socket.AF_INET6 else "ipv4"
        if value not in out[bucket]:
            out[bucket].append(value)
    if not out["ipv4"]:
        egress = egress_ip()
        if egress:
            out["ipv4"].append(egress)
    return out


def egress_ip() -> str | None:
    """The address the kernel would pick for an outbound IPv4 connection.

    ``connect()`` on UDP sends no packet, so this stays a local, passive check.
    """
    for probe in ("1.1.1.1", "8.8.8.8"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((probe, 53))
            return sock.getsockname()[0]
        except OSError:
            continue
        finally:
            sock.close()
    return None


def unique(values: Iterable[str]) -> list[str]:
    out: list[str] = []
    for value in values:
        if value not in out:
            out.append(value)
    return out
