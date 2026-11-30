#!/usr/bin/env python3
"""
netk — one file, zero dependency, network diagnostics that an agent can read.

    netk ping  example.com
    netk dns   example.com A MX
    netk tcp   example.com 80 443
    netk tls   example.com:443
    netk http  https://example.com

Every subcommand speaks the same contract:
    {"ok": bool, "cmd": "...", "rc": int, "error_type": null|str, ...payload}

  ok         : the tool completed its work (not the same as "the check passed")
  rc         : 0 pass, 1 negative verdict, 2 usage, 124 timeout — mirrors shell
  error_type : usage | dns | connection | timeout | tls | http | internal

Design notes live in README.md. Nothing here shells out to ping/dig/curl,
so behaviour is identical on Windows, Linux and macOS.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import socket
import ssl
import struct
import sys
import time
import urllib.request

VERSION = "0.1.0"

RC_OK, RC_NEGATIVE, RC_USAGE, RC_TIMEOUT, RC_INTERNAL = 0, 1, 2, 124, 70

# ---------------------------------------------------------------- output / errors


class NetkError(Exception):
    def __init__(self, error_type, message, rc=RC_NEGATIVE):
        super().__init__(message)
        self.error_type = error_type
        self.message = message
        self.rc = rc


USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def human(text=""):
    sys.stdout.write(text + "\n")


def emit(payload, as_json):
    """Print the single JSON object, and return the matching exit code."""
    if as_json:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    return payload.get("rc", RC_OK)


def fail(error_type, message, as_json, rc=RC_NEGATIVE, cmd=None):
    payload = {
        "ok": False,
        "cmd": cmd,
        "rc": rc,
        "error_type": error_type,
        "error": message,
    }
    emit(payload, as_json)
    if not as_json:
        human(paint(f"netk: {error_type}: {message}", "31"))
    return rc


# ---------------------------------------------------------------- small helpers


def ms(seconds):
    return round(seconds * 1000, 3)


def fmt_ms(value):
    if value is None:
        return "-"
    if value >= 1000:
        return f"{value / 1000:.2f} s"
    return f"{value:.1f} ms"


def parse_host_port(target, default_port):
    """Accept host, host:port, [v6]:port, and full URLs."""
    if "://" in target:
        from urllib.parse import urlsplit

        parts = urlsplit(target)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return parts.hostname, port
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        port = int(rest.lstrip(":") or default_port)
        return host, port
    if target.count(":") == 1:
        host, port = target.split(":")
        if port.isdigit():
            return host, int(port)
    return target, default_port


def resolve(host, port):
    """Return [(family, sockaddr)] with the DNS time it took."""
    started = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise NetkError("dns", f"cannot resolve {host}: {exc}")
    elapsed = time.perf_counter() - started
    seen, out = set(), []
    for family, _, _, _, sockaddr in infos:
        key = (family, sockaddr)
        if key in seen:
            continue
        seen.add(key)
        out.append((family, sockaddr))
    if not out:
        raise NetkError("dns", f"no address for {host}")
    return out, elapsed


def tcp_connect(host, port, timeout):
    """Connect with phase timing; returns (socket, family, sockaddr, seconds)."""
    addrs, dns_s = resolve(host, port)
    last = None
    for family, sockaddr in addrs:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        started = time.perf_counter()
        try:
            sock.connect(sockaddr)
            return sock, family, sockaddr, time.perf_counter() - started, dns_s
        except ConnectionRefusedError as exc:
            sock.close()
            last = NetkError("connection", f"{host}:{port} refused the connection ({exc.strerror or exc})")
        except socket.timeout:
            sock.close()
            last = NetkError("timeout", f"connect to {host}:{port} timed out after {timeout}s", RC_TIMEOUT)
        except OSError as exc:
            sock.close()
            last = NetkError("connection", f"connect to {host}:{port} failed: {exc}")
    raise last


# ---------------------------------------------------------------- DNS wire format

Q_TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16,
    "AAAA": 28, "SRV": 33, "NAPTR": 35, "CAA": 257, "HTTPS": 65,
}
R_TYPES = {v: k for k, v in Q_TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
          4: "NOTIMP", 5: "REFUSED"}


def _qname(name):
    labels = name.rstrip(".").split(".")
    out = b""
    for label in labels:
        if not label:
            raise NetkError("usage", f"invalid name {name!r}", RC_USAGE)
        raw = label.encode("idna") if not label.isascii() else label.encode()
        if len(raw) > 63:
            raise NetkError("usage", f"label too long in {name!r}", RC_USAGE)
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name, qtype, qid=None, edns=True):
    qid = qid if qid is not None else random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1 if edns else 0)
    question = _qname(name) + struct.pack("!HH", qtype, 1)
    additional = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0) if edns else b""
    return qid, header + question + additional


def _read_name(msg, off, depth=0):
    labels, jumped, end = [], False, off
    while True:
        if off >= len(msg) or depth > 20:
            raise NetkError("internal", "malformed DNS name")
        length = msg[off]
        if length & 0xC0 == 0xC0:
            if not jumped:
                end = off + 2
            off = struct.unpack("!H", msg[off:off + 2])[0] & 0x3FFF
            jumped, depth = True, depth + 1
            continue
        if length == 0:
            off += 1
            return ".".join(labels), (end if jumped else off)
        labels.append(msg[off + 1:off + 1 + length].decode("utf-8", "replace"))
        off += 1 + length


def _rdata(msg, off, rdlen, rtype):
    end = off + rdlen
    if rtype == 1:
        return socket.inet_ntoa(msg[off:end])
    if rtype == 28:
        return socket.inet_ntop(socket.AF_INET6, msg[off:end])
    if rtype in (2, 5, 12):
        return _read_name(msg, off)[0]
    if rtype == 15:
        pref = struct.unpack("!H", msg[off:off + 2])[0]
        return f"{pref} {_read_name(msg, off + 2)[0]}"
    if rtype == 16:
        chunks, cursor = [], off
        while cursor < end:
            size = msg[cursor]
            chunks.append(msg[cursor + 1:cursor + 1 + size].decode("utf-8", "replace"))
            cursor += 1 + size
        return "".join(chunks)
    if rtype == 6:
        mname, cursor = _read_name(msg, off)
        rname, cursor = _read_name(msg, cursor)
        serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", msg[cursor:cursor + 20])
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    if rtype == 33:
        priority, weight, port = struct.unpack("!HHH", msg[off:off + 6])
        return f"{priority} {weight} {port} {_read_name(msg, off + 6)[0]}"
    if rtype == 257:
        flags, cursor = msg[off], off + 1
        taglen = msg[cursor]
        tag = msg[cursor + 1:cursor + 1 + taglen].decode()
        value = msg[cursor + 1 + taglen:end].decode("utf-8", "replace")
        return f'{flags} {tag} "{value}"'
    return msg[off:end].hex()


def parse_response(data):
    if len(data) < 12:
        raise NetkError("dns", "short DNS response")
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    off, questions = 12, []
    for _ in range(qd):
        name, off = _read_name(data, off)
        qtype, _ = struct.unpack("!HH", data[off:off + 4])
        off += 4
        questions.append({"name": name, "type": R_TYPES.get(qtype, str(qtype))})
    sections = {}
    for label, count in (("answer", an), ("authority", ns), ("additional", ar)):
        records = []
        for _ in range(count):
            name, off = _read_name(data, off)
            rtype, _, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            if rtype == 41:  # OPT pseudo-record: skip, keep rcode clean
                off += rdlen
                continue
            records.append({
                "name": name,
                "type": R_TYPES.get(rtype, f"TYPE{rtype}"),
                "ttl": ttl,
              "value": _rdata(data, off, rdlen, rtype),
            })
            off += rdlen
        sections[label] = records
    return {
        "id": qid,
        "rcode": RCODES.get(flags & 0xF, str(flags & 0xF)),
        "flags": {
            "authoritative": bool(flags & 0x0400),
            "truncated": bool(flags & 0x0200),
            "recursion_desired": bool(flags & 0x0100),
            "recursion_available": bool(flags & 0x0080),
            "authenticated": bool(flags & 0x0020),
        },
        "questions": questions,
        **sections,
    }


def _split_servers(value):
    return [s.strip() for s in str(value).replace(",", " ").replace(";", " ").split() if s.strip()]


def _windows_resolvers():
    """Static + DHCP DNS servers, read per interface (global NameServer is often empty)."""
    import winreg

    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
    found = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as key:
            try:
                found += _split_servers(winreg.QueryValueEx(key, "NameServer")[0])
            except OSError:
                pass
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
                                try:
                                    found += _split_servers(winreg.QueryValueEx(iface, name)[0])
                                except OSError:
                                    pass
                    except OSError:
                        continue
    except OSError:
        pass
    unique = []
    for server in found:
        if server not in unique and not server.startswith("0.0.0.0"):
            unique.append(server)
    return unique


def system_resolvers():
    """Best-effort list of OS resolvers: resolv.conf -> Windows registry -> public."""
    env = os.environ.get("NETK_DNS")
    if env:
        return [s.strip() for s in env.split(",") if s.strip()], "env"
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as handle:
            servers = [line.split()[1] for line in handle
                       if line.startswith("nameserver") and len(line.split()) > 1]
        if servers:
            return servers, "system"
    except OSError:
        pass
    try:
        servers = _windows_resolvers()
        if servers:
            return servers, "system"
    except ImportError:
        pass
    return ["1.1.1.1", "8.8.8.8"], "fallback"


def dns_query(name, qtype, server, port, use_tcp, timeout, doh=None, allow_tcp_retry=True):
    qid, packet = build_query(name, qtype)
    started = time.perf_counter()
    if doh:
        from urllib.parse import urlsplit

        endpoint = urlsplit(doh)
        request = urllib.request.Request(
            doh, data=packet, method="POST",
            headers={"Content-Type": "application/dns-message",
                     "Accept": "application/dns-message"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read()
        except socket.timeout:
            raise NetkError("timeout", f"DoH query to {doh} timed out", RC_TIMEOUT)
        except Exception as exc:  # urllib raises a wide family here
            raise NetkError("dns", f"DoH query to {doh} failed: {exc}")
        transport, server = "doh", endpoint.hostname or doh
        port = endpoint.port or 443
    elif use_tcp:
        try:
            sock = socket.create_connection((server, port), timeout=timeout)
        except socket.timeout:
            raise NetkError("timeout", f"TCP connect to {server}:{port} timed out", RC_TIMEOUT)
        except OSError as exc:
            raise NetkError("connection", f"TCP connect to {server}:{port} failed: {exc}")
        try:
            sock.settimeout(timeout)
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            length = struct.unpack("!H", _recv_exact(sock, 2))[0]
            data = _recv_exact(sock, length)
        except socket.timeout:
            raise NetkError("timeout", f"TCP read from {server}:{port} timed out", RC_TIMEOUT)
        finally:
            sock.close()
        transport = "tcp"
    else:
        sock = socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET,
                             socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(packet, (server, port))
            data = b""
            deadline = time.perf_counter() + timeout
            while time.perf_counter() < deadline:
                sock.settimeout(max(0.001, deadline - time.perf_counter()))
                candidate, _ = sock.recvfrom(4096)
                if len(candidate) >= 2 and struct.unpack("!H", candidate[:2])[0] == qid:
                    data = candidate
                    break
            if not data:
                raise socket.timeout()
        except socket.timeout:
            if allow_tcp_retry:
                try:
                    result = dns_query(name, qtype, server, port, True, timeout, None, False)
                    result["udp_timeout"] = True
                    return result
                except NetkError as exc:
                    raise NetkError(
                        "timeout",
                        f"no UDP reply from {server}:{port} in {timeout}s; TCP retry failed "
                        f"({exc.message}); if this network filters DNS, add "
                        f"--doh https://dns.alidns.com/dns-query", RC_TIMEOUT)
            raise NetkError("timeout", f"DNS query to {server}:{port} timed out", RC_TIMEOUT)
        finally:
            sock.close()
        transport = "udp"
    elapsed = time.perf_counter() - started
    parsed = parse_response(data)
    if parsed["flags"]["truncated"] and transport == "udp":
        try:
            return dns_query(name, qtype, server, port, True, timeout)
        except NetkError as exc:
            # keep what we have; a truncated answer beats no answer at all
            parsed["truncated_retry_error"] = exc.message
    parsed.update({"server": server, "port": port, "transport": transport,
                   "query_time_ms": ms(elapsed)})
    if parsed["id"] != qid:
        raise NetkError("dns", "response id mismatch")
    return parsed


def _recv_exact(sock, size):
    chunks = b""
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            raise NetkError("dns", "connection closed mid-response")
        chunks += part
    return chunks


# ---------------------------------------------------------------- ping (ICMP -> TCP)


def _icmp_socket(family):
    """Try unprivileged ICMP first, then raw. Returns (socket, kind)."""
    proto = socket.IPPROTO_ICMPV6 if family == socket.AF_INET6 else socket.IPPROTO_ICMP
    attempts = [(socket.SOCK_DGRAM, "icmp"), (socket.SOCK_RAW, "icmp_raw")]
    if family == socket.AF_INET6:
        attempts = [(socket.SOCK_RAW, "icmp_raw")]
    for socktype, kind in attempts:
        try:
            return socket.socket(family, socktype, proto), kind
        except OSError:
            continue
    return None, None


def _checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def icmp_ping(address, family, count, interval, timeout, size):
    sock, kind = _icmp_socket(family)
    if sock is None:
        return None
    sock.settimeout(timeout)
    is_v6 = family == socket.AF_INET6
    ident = random.randint(1, 0xFFFF)
    samples = []
    for seq in range(1, count + 1):
        if is_v6:
            header = struct.pack("!BBHHH", 128, 0, 0, ident, seq)
        else:
            header = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
        payload = struct.pack("!d", time.time()) + bytes(size)
        packet = header + payload
        if not is_v6 and kind == "icmp_raw":
            packet = packet[:2] + struct.pack("!H", _checksum(packet)) + packet[4:]
        sent = time.perf_counter()
        try:
            sock.sendto(packet, (address, 0))
        except OSError as exc:
            sock.close()
            return {"error": str(exc)}
        deadline = sent + timeout
        rtt, ttl = None, None
        while time.perf_counter() < deadline:
            try:
                sock.settimeout(max(0.001, deadline - time.perf_counter()))
                data, _ = sock.recvfrom(2048)
            except socket.timeout:
                break
            except OSError:
                break
            offset = 0
            if kind == "icmp_raw" and not is_v6 and len(data) > 20:
                offset = (data[0] & 0x0F) * 4
                ttl = data[8]
            reply = data[offset:]
            if len(reply) < 8:
                continue
            rtype, _, _, rid, rseq = struct.unpack("!BBHHH", reply[:8])
            if rtype not in (0, 129) or rseq != seq:
                continue
            rtt = ms(time.perf_counter() - sent)
            break
        samples.append({"seq": seq, "rtt_ms": rtt, "ttl": ttl})
        if seq < count:
            time.sleep(interval)
    sock.close()
    return {"method": kind, "samples": samples}


def tcp_ping(host, port, count, interval, timeout):
    samples = []
    for seq in range(1, count + 1):
        started = time.perf_counter()
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            sock.close()
            samples.append({"seq": seq, "rtt_ms": ms(time.perf_counter() - started)})
        except socket.timeout:
            samples.append({"seq": seq, "rtt_ms": None})
        except OSError:
            samples.append({"seq": seq, "rtt_ms": None})
        if seq < count:
            time.sleep(interval)
    return {"method": "tcp", "samples": samples}


def summarize(samples):
    got = [s["rtt_ms"] for s in samples if s.get("rtt_ms") is not None]
    sent = len(samples)
    if not got:
        return {"sent": sent, "received": 0, "loss_pct": 100.0,
                "min_ms": None, "avg_ms": None, "max_ms": None,
                "mdev_ms": None, "jitter_ms": None}
    avg = sum(got) / len(got)
    mdev = sum(abs(value - avg) for value in got) / len(got)
    deltas = [abs(got[i] - got[i - 1]) for i in range(1, len(got))]
    return {"sent": sent, "received": len(got),
            "loss_pct": round(100 * (sent - len(got)) / sent, 1),
            "min_ms": round(min(got), 3), "avg_ms": round(avg, 3),
            "max_ms": round(max(got), 3), "mdev_ms": round(mdev, 3),
            "jitter_ms": round(sum(deltas) / len(deltas), 3) if deltas else 0.0}


# ---------------------------------------------------------------- tls


def _cert_epoch(date_string):
    if not date_string:
        return None
    try:
        return ssl.cert_time_to_seconds(date_string)
    except (ValueError, AttributeError):
        from email.utils import parsedate_to_datetime

        try:
            return parsedate_to_datetime(date_string).timestamp()
        except (TypeError, ValueError):
            return None


def _cert_summary(cert):
    if not cert:
        return None
    not_after = cert.get("notAfter")
    expiry = _cert_epoch(not_after)
    sans = [value for key, value in cert.get("subjectAltName", ()) if key == "DNS"]
    return {
        "subject": dict(x[0] for x in cert.get("subject", ()) if x),
        "issuer": dict(x[0] for x in cert.get("issuer", ()) if x),
        "san": sans,
        "not_before": cert.get("notBefore"),
        "not_after": not_after,
        "days_left": None if expiry is None else int((expiry - time.time()) // 86400),
        "serial": cert.get("serialNumber"),
        "version": cert.get("version"),
    }


def probe_tls(host, port, timeout, insecure):
    sock, family, sockaddr, connect_s, _ = tcp_connect(host, port, timeout)
    sock.settimeout(timeout)
    result = {"host": host, "port": port, "remote_ip": sockaddr[0],
              "connect_ms": ms(connect_s)}
    verified, verify_error = True, None
    try:
        context = ssl.create_default_context()
        context.check_hostname = not insecure
        context.verify_mode = ssl.CERT_REQUIRED if not insecure else ssl.CERT_NONE
        context.set_alpn_protocols(["h2", "http/1.1"])
        started = time.perf_counter()
        sock = context.wrap_socket(sock, server_hostname=host)
        result["handshake_ms"] = ms(time.perf_counter() - started)
    except ssl.SSLCertVerificationError as exc:
        verified, verify_error = False, str(exc)
        sock.close()
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock, family, sockaddr, connect_s, _ = tcp_connect(host, port, timeout)
        sock.settimeout(timeout)
        sock = context.wrap_socket(sock, server_hostname=host)
    except ssl.SSLError as exc:
        sock.close()
        raise NetkError("tls", f"TLS handshake failed: {exc}")

    cert = sock.getpeercert() or {}
    if insecure or not verified:
        cert = _unverified_cert(sock) or cert
    if insecure:
        verified, verify_error = False, None
    result.update({
        "tls_version": sock.version(),
        "cipher": (sock.cipher() or [None, None, None])[0],
        "alpn": sock.selected_alpn_protocol(),
        "verified": verified,
        "verify_skipped": insecure,
        "verify_error": verify_error,
        "certificate": _cert_summary(cert),
    })
    try:
        chain = sock.get_verified_chain()  # Python 3.13+; optional
        result["chain_length"] = len(chain)
    except Exception:
        pass
    sock.close()
    cert_info = result.get("certificate") or {}
    days_left = cert_info.get("days_left")
    result["verdict"] = {
        "valid": None if insecure else (bool(verified) and (days_left is None or days_left >= 0)),
        "expiring_soon": days_left is not None and 0 <= days_left < 30,
        "expired": days_left is not None and days_left < 0,
    }
    return result


def _unverified_cert(sock):
    """getpeercert() is empty under CERT_NONE; decode the DER blob via a temp PEM.

    Stdlib has no public DER->dict API, so this mirrors what ``ssl`` does internally
    for a verified handshake. Any failure degrades to "certificate unknown".
    """
    import tempfile

    try:
        der = sock.getpeercert(binary_form=True)
        if not der:
            return None
        handle = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
        try:
            handle.write(ssl.DER_cert_to_PEM_cert(der))
            handle.close()
            return ssl._ssl._test_decode_cert(handle.name)
        finally:
            try:
                os.unlink(handle.name)
            except OSError:
                pass
    except Exception:
        return None


# ---------------------------------------------------------------- http


DEFAULT_UA = f"netk/{VERSION} (+single-file diagnostics; zero deps)"


def probe_http(url, method, extra_headers, body, follow, timeout, max_body, insecure,
               want_headers, want_body, started_at=None, redirects=None):
    from urllib.parse import urljoin, urlsplit

    parts = urlsplit(url)
    scheme = parts.scheme or "https"
    host = parts.hostname
    if not host:
        raise NetkError("usage", f"bad URL {url!r}", RC_USAGE)
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    t0 = started_at or time.perf_counter()
    addrs, dns_s = resolve(host, port)
    sock, chosen = None, None
    for family, sockaddr in addrs:
        candidate = socket.socket(family, socket.SOCK_STREAM)
        candidate.settimeout(timeout)
        started = time.perf_counter()
        try:
            candidate.connect(sockaddr)
            sock, connect_s = candidate, time.perf_counter() - started
            chosen = sockaddr
            break
        except socket.timeout:
            candidate.close()
            raise NetkError("timeout", f"connect to {host}:{port} timed out", RC_TIMEOUT)
        except OSError as exc:
            candidate.close()
            last_error = exc
    if sock is None:
        raise NetkError("connection", f"connect to {host}:{port} failed: {last_error}")

    tls_s, tls_info = 0.0, None
    if scheme == "https":
        context = ssl.create_default_context()
        context.check_hostname = not insecure
        context.verify_mode = ssl.CERT_REQUIRED if not insecure else ssl.CERT_NONE
        try:
            started = time.perf_counter()
            sock = context.wrap_socket(sock, server_hostname=host)
            tls_s = time.perf_counter() - started
            tls_info = {"version": sock.version(), "cipher": (sock.cipher() or [None])[0]}
        except ssl.SSLCertVerificationError as exc:
            sock.close()
            raise NetkError("tls", f"certificate verification failed: {exc}")

    header_lines = [f"{method} {path} HTTP/1.1", f"Host: {host}",
                    f"User-Agent: {DEFAULT_UA}", "Accept: */*",
                    "Accept-Encoding: identity", "Connection: close"]
    header_lines += [h for h in extra_headers]
    if body:
        header_lines.append(f"Content-Length: {len(body)}")
    request = ("\r\n".join(header_lines) + "\r\n\r\n").encode() + body

    started = time.perf_counter()
    sock.sendall(request)
    write_s = time.perf_counter() - started

    sock.settimeout(timeout)
    ttfb_s, buffer = None, b""
    while b"\r\n\r\n" not in buffer:
        chunk = sock.recv(4096)
        if not chunk:
            break
        if ttfb_s is None:
            ttfb_s = time.perf_counter() - started
        buffer += chunk
        if len(buffer) > 256 * 1024:
            break
    if ttfb_s is None:
        raise NetkError("http", "no response before connection closed")

    head, _, rest = buffer.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    status_line = lines[0]
    try:
        _, status, *reason = status_line.split(" ", 2)
        status = int(status)
    except ValueError:
        raise NetkError("http", f"bad status line: {status_line!r}")
    response_headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            response_headers.setdefault(name.strip().lower(), value.strip())

    payload_bytes, truncated = len(rest), False
    while True:
        if payload_bytes >= max_body:
            truncated = True
            break
        chunk = sock.recv(4096)
        if not chunk:
            break
        rest += chunk
        payload_bytes = len(rest)
    transfer_s = time.perf_counter() - started - (ttfb_s or 0)
    total_s = time.perf_counter() - t0
    sock.close()

    location = response_headers.get("location")
    if follow > 0 and status in (301, 302, 303, 307, 308) and location:
        nxt = urljoin(url, location)
        chain = (redirects or []) + [{"url": url, "status": status, "location": nxt}]
        return probe_http(nxt, "GET" if status in (301, 302, 303) else method,
                          extra_headers, b"" if status in (301, 302, 303) else body,
                          follow - 1, timeout, max_body, insecure, want_headers,
                          want_body, started_at=started_at, redirects=chain)

    payload = {
        "ok": True, "cmd": "http", "rc": RC_OK if status < 400 else RC_NEGATIVE,
        "error_type": None, "error": None,
        "url": url, "final_url": url, "status": status,
        "reason": (reason[0] if reason else ""),
        "http_version": status_line.split("/")[1].split(" ")[0] if "/" in status_line else None,
        "remote_ip": chosen[0], "remote_port": port,
        "tls": tls_info,
        "phases": {
            "dns_ms": ms(dns_s), "connect_ms": ms(connect_s), "tls_ms": ms(tls_s),
            "write_ms": ms(write_s), "wait_ms": ms(max(0, (ttfb_s or 0) - write_s)),
            "transfer_ms": ms(max(0, transfer_s)), "total_ms": ms(total_s),
        },
        "size": payload_bytes, "truncated": truncated,
        "content_type": response_headers.get("content-type"),
        "server": response_headers.get("server"),
        "redirects": redirects or [],
    }
    if want_headers:
        payload["headers"] = response_headers
    if want_body:
        payload["body_preview"] = rest[:2000].decode("utf-8", "replace")
    if redirects:
        payload["verdict_chain"] = True
    return payload


# ---------------------------------------------------------------- rendering


def bar(share, width=28):
    filled = max(0, min(width, int(round(share * width))))
    return "█" * filled + "·" * (width - filled)


def render_ping(payload):
    target = payload["target"]
    address = payload.get("address") or target
    human(paint(f"PING {target} ({address}) [{payload['method']}]"
                + (f" port {payload['port']}" if payload["method"] == "tcp" else ""), "1"))
    for sample in payload["samples"]:
        rtt = sample.get("rtt_ms")
        line = f"  seq={sample['seq']:<3} " + (
            paint(f"{rtt:.2f} ms", "32") if rtt is not None else paint("timeout", "31"))
        if sample.get("ttl"):
            line += f"  ttl={sample['ttl']}"
        human(line)
    stats = payload["stats"]
    human()
    human(paint(f"--- {target} statistics ---", "1"))
    human(f"  {stats['sent']} sent, {stats['received']} received, "
          f"{stats['loss_pct']}% loss")
    if stats["received"]:
        human(f"  rtt min/avg/max/mdev/jitter = {stats['min_ms']:.2f}/"
              f"{stats['avg_ms']:.2f}/{stats['max_ms']:.2f}/"
              f"{stats['mdev_ms']:.2f}/{stats['jitter_ms']:.2f} ms")
    if payload.get("note"):
        human(paint(f"  note: {payload['note']}", "33"))


def render_dns(payload):
    answers = payload["answer"]
    human(paint(f";; {payload['name']} @ {payload['server']}#{payload['port']} "
                f"({payload['transport']})  {payload['rcode']}", "1"))
    human(f";; query_time {payload['query_time_ms']} ms"
          + (f"  flags {' '.join(k for k, v in payload['flags'].items() if v)}" if any(payload["flags"].values()) else ""))
    if answers:
        widths = [max(len(str(r[k])) for r in answers) for k in ("name", "type", "ttl")]
        for record in answers:
            human(f"  {str(record['name']):<{widths[0]}}  {record['type']:<{widths[1]}}"
                  f"  {str(record['ttl']):>{widths[2]}}  {record['value']}")
    else:
        human(paint("  (no answer)", "33"))


def render_tcp(payload):
    human(paint(f"TCP {payload['host']}", "1"))
    for result in payload["results"]:
        if result["state"] == "open":
            state = paint("open", "32")
        elif result["state"] == "closed":
            state = paint("closed", "31")
        else:
            state = paint(result["state"], "33")
        line = f"  {result['port']:<6} {state:<20} {fmt_ms(result['connect_ms'])}"
        if result.get("banner"):
            line += f"  {result['banner'][:80]!r}"
        human(line)


def render_tls(payload):
    cert = payload.get("certificate") or {}
    verdict = payload["verdict"]
    human(paint(f"TLS {payload['host']}:{payload['port']}  -> {payload['remote_ip']}", "1"))
    human(f"  version   {payload['tls_version']}   cipher {payload['cipher']}   "
          f"alpn {payload['alpn'] or '-'}")
    verified_text = ("skipped (-k)" if payload.get("verify_skipped")
                     else "yes" if payload["verified"] else paint("NO", "31"))
    human(f"  verified  {verified_text}"
          + (f"  ({payload['verify_error']})" if payload.get("verify_error") else ""))
    human(f"  subject   {cert.get('subject', {}).get('commonName', '-')}")
    human(f"  issuer    {cert.get('issuer', {}).get('commonName', '-')}")
    human(f"  valid     {cert.get('not_before')}  ->  {cert.get('not_after')}"
          + (f"   ({cert['days_left']} days left)" if cert.get("days_left") is not None else ""))
    if cert.get("san"):
        human(f"  san       {', '.join(cert['san'][:8])}")
    human(f"  timing    connect {fmt_ms(payload['connect_ms'])}"
          f"  handshake {fmt_ms(payload.get('handshake_ms'))}")
    if verdict["expired"]:
        human(paint("  ! certificate expired", "31"))
    elif verdict["expiring_soon"]:
        human(paint("  ! certificate expires within 30 days", "33"))


def render_http(payload):
    phases = payload["phases"]
    human(paint(f"{payload['status']} {payload['reason']}  {payload['url']}", "1"))
    human(f"  HTTP/{payload['http_version']}  {payload['remote_ip']}:{payload['remote_port']}"
          f"  {payload['size']} B" + ("  (truncated)" if payload["truncated"] else ""))
    if payload.get("tls"):
        human(f"  tls {payload['tls']['version']}  {payload['tls']['cipher']}")
    total = max(phases["total_ms"], 0.001)
    for label, key, color in (("DNS", "dns_ms", "36"), ("TCP", "connect_ms", "36"),
                              ("TLS", "tls_ms", "35"), ("Send", "write_ms", "34"),
                              ("Wait", "wait_ms", "33"), ("Read", "transfer_ms", "32")):
        value = phases[key]
        if key == "tls_ms" and not value:
            continue
        human(f"  {label:<6} {fmt_ms(value):>9}  {paint(bar(value / total), color)}")
    human(f"  {'Total':<6} {fmt_ms(phases['total_ms']):>9}")
    for hop in payload["redirects"]:
        human(f"  -> {hop['status']} {hop['location']}")


# ---------------------------------------------------------------- commands


def cmd_ping(args):
    host = args.host
    try:
        addrs, dns_s = resolve(host, args.port if args.method == "tcp" else 0)
    except NetkError as exc:
        return fail(exc.error_type, exc.message, args.json, exc.rc, "ping")
    address = addrs[0][1][0]
    family = addrs[0][0]
    payload = {"ok": True, "cmd": "ping", "rc": RC_OK, "error_type": None, "error": None,
               "target": host, "address": address, "family": "IPv6" if family == socket.AF_INET6 else "IPv4",
               "dns_ms": ms(dns_s), "count": args.count}
    result = None
    if args.method in ("auto", "icmp"):
        outcome = icmp_ping(address, family, args.count, args.interval, args.timeout, args.size)
        if outcome and "samples" in outcome:
            result = outcome
        elif args.method == "icmp":
            return fail("connection", "ICMP unavailable (needs root/Administrator or ping_group_range)", args.json, RC_NEGATIVE, "ping")
    if result is None:
        if args.method == "icmp":
            return fail("connection", "ICMP unavailable", args.json, RC_NEGATIVE, "ping")
        result = tcp_ping(host, args.port, args.count, args.interval, args.timeout)
        payload["note"] = (f"ICMP unavailable, measured TCP handshake to {host}:{args.port} instead")
        if args.method == "auto":
            payload["method"] = "tcp"
    payload.update({"method": result["method"], "samples": result["samples"],
                    "port": args.port if result["method"] == "tcp" else None})
    payload["stats"] = summarize(result["samples"])
    if payload["stats"]["received"] == 0:
        payload["rc"] = RC_TIMEOUT if all(s["rtt_ms"] is None for s in result["samples"]) else RC_NEGATIVE
    elif payload["stats"]["loss_pct"] > 0:
        payload["rc"] = RC_NEGATIVE
    if not args.json:
        render_ping(payload)
    return emit(payload, args.json)


def cmd_dns(args):
    name = args.name
    types = [t.upper() for t in (args.types or ["A"])]
    servers, source = ([args.server], "cli") if args.server else system_resolvers()
    payload = {"ok": True, "cmd": "dns", "rc": RC_OK, "error_type": None, "error": None,
               "name": name, "resolver_source": source}
    merged = {"answer": [], "authority": [], "additional": []}
    timings, codes, errors, served_by = [], [], [], None
    payload["flags"] = {}
    for qtype in types:
        type_code = Q_TYPES.get(qtype)
        if type_code is None:
            return fail("usage", f"unsupported type {qtype}; try {', '.join(sorted(Q_TYPES))}",
                        args.json, RC_USAGE, "dns")
        last = None
        for server in servers:
            host, port = parse_host_port(server, 53)
            try:
                response = dns_query(name, type_code, host, port, args.tcp,
                                     args.timeout, args.doh)
                for section in merged:
                    merged[section].extend(response[section])
                timings.append(response["query_time_ms"])
                codes.append(response["rcode"])
                served_by = response["server"]
                payload["port"] = response["port"]
                payload["transport"] = response["transport"]
                payload["flags"] = response["flags"]
                if response.get("truncated_retry_error"):
                    payload["truncated"] = True
                    payload["note"] = "UDP answer was truncated and TCP retry failed"
                last = None
                break
            except NetkError as exc:
                last = exc
        if last is not None:
            errors.append({"type": qtype, "error_type": last.error_type,
                           "error": last.message, "rc": last.rc})
    if errors and not timings:
        first = errors[0]
        return fail(first["error_type"], first["error"], args.json, first["rc"], "dns")
    payload.update(merged)
    payload.update({"types": types, "server": served_by,
                    "query_time_ms": round(sum(timings) / len(timings), 3) if timings else None,
                    "rcode": codes[0] if codes else None})
    if errors:
        payload["errors"] = errors
    if any(code not in ("NOERROR",) for code in codes) or errors:
        payload["rc"] = RC_NEGATIVE
    if not merged["answer"] and payload["rcode"] == "NOERROR":
        payload["note"] = "NOERROR with empty answer — record may not exist for this type"
    if not args.json:
        render_dns(payload)
    return emit(payload, args.json)


def cmd_tcp(args):
    host = args.host
    ports = args.ports or [80]
    results = []
    for port in ports:
        started = time.perf_counter()
        entry = {"port": port, "state": "closed", "connect_ms": None, "banner": None}
        try:
            sock, family, sockaddr, connect_s, _ = tcp_connect(host, port, args.timeout)
            entry.update({"state": "open", "connect_ms": ms(connect_s),
                          "remote_ip": sockaddr[0]})
            if args.banner:
                try:
                    sock.settimeout(min(args.timeout, 2))
                    data = sock.recv(args.banner_bytes)
                    entry["banner"] = data.decode("utf-8", "replace").strip()
                except (socket.timeout, OSError):
                    pass
            sock.close()
        except NetkError as exc:
            if exc.error_type == "dns":  # host-level failure: no port result to report
                return fail("dns", exc.message, args.json, exc.rc, "tcp")
            entry["detail"] = exc.message
            if exc.error_type == "timeout":
                entry["state"] = "filtered"
        except OSError as exc:
            entry["detail"] = str(exc)
        results.append(entry)
    payload = {"ok": True, "cmd": "tcp", "rc": RC_OK, "error_type": None, "error": None,
               "host": host, "results": results}
    if any(r["state"] != "open" for r in results):
        payload["rc"] = RC_NEGATIVE
    if not args.json:
        render_tcp(payload)
    return emit(payload, args.json)


def cmd_tls(args):
    host, port = parse_host_port(args.target, args.port)
    try:
        result = probe_tls(host, port, args.timeout, args.insecure)
    except NetkError as exc:
        return fail(exc.error_type, exc.message, args.json, exc.rc, "tls")
    payload = {"ok": True, "cmd": "tls", "rc": RC_OK, "error_type": None, "error": None}
    payload.update(result)
    if result["verdict"]["valid"] is False:
        payload["rc"] = RC_NEGATIVE
    payload["days_left"] = (result.get("certificate") or {}).get("days_left")
    if not args.json:
        render_tls(payload)
    return emit(payload, args.json)


def cmd_http(args):
    headers = []
    for header in args.header or []:
        if ":" not in header:
            return fail("usage", f"bad header {header!r}, want 'Name: value'", args.json,
                        RC_USAGE, "http")
        headers.append(header)
    body = args.data.encode() if args.data else b""
    try:
        result = probe_http(args.url, args.method, headers, body, args.follow,
                            args.timeout, args.max_body, args.insecure,
                            args.headers, args.body)
    except NetkError as exc:
        return fail(exc.error_type, exc.message, args.json, exc.rc, "http")
    result.setdefault("headers_flag", args.headers)
    if not args.json:
        render_http(result)
    result.pop("headers_flag", None)
    return emit(result, args.json)


# ---------------------------------------------------------------- cli

EXAMPLES = """examples:
  netk ping 1.1.1.1                  latency + loss, ICMP first, TCP fallback
  netk dns  github.com A AAAA MX     typed records, no dig required
  netk tcp  github.com 22 443        reachability + connect time
  netk tls  github.com:443           cert chain, expiry, SAN, ALPN
  netk http https://github.com -L    per-phase waterfall like httpstat
  netk ... --json                    one object, exit code is the verdict
"""


def build_parser():
    parser = argparse.ArgumentParser(
        prog="netk", description="Single-file network diagnostics for humans and agents.",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"netk {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    def timed(p):
        p.add_argument("--timeout", type=float, default=5.0, help="per-step timeout seconds (default 5)")

    p_ping = sub.add_parser("ping", help="latency and loss (ICMP, TCP fallback)")
    p_ping.add_argument("host")
    p_ping.add_argument("-c", "--count", type=int, default=4)
    p_ping.add_argument("-i", "--interval", type=float, default=0.5)
    p_ping.add_argument("-s", "--size", type=int, default=56, help="payload bytes")
    p_ping.add_argument("-p", "--port", type=int, default=443, help="TCP fallback port")
    p_ping.add_argument("--method", choices=["auto", "icmp", "tcp"], default="auto")
    timed(p_ping)

    p_dns = sub.add_parser("dns", help="typed DNS queries over UDP/TCP/DoH")
    p_dns.add_argument("name")
    p_dns.add_argument("types", nargs="*", help="A AAAA MX TXT NS CNAME SOA SRV CAA PTR HTTPS")
    p_dns.add_argument("--server", help="resolver IP[:port], default: OS resolver")
    p_dns.add_argument("--tcp", action="store_true", help="force TCP transport")
    p_dns.add_argument("--doh", help="DoH endpoint, e.g. https://dns.google/dns-query")
    timed(p_dns)

    p_tcp = sub.add_parser("tcp", help="port reachability with connect timing")
    p_tcp.add_argument("host")
    p_tcp.add_argument("ports", nargs="*", type=int)
    p_tcp.add_argument("--banner", action="store_true", help="try to read a service banner")
    p_tcp.add_argument("--banner-bytes", type=int, default=256)
    timed(p_tcp)

    p_tls = sub.add_parser("tls", help="handshake, certificate and expiry")
    p_tls.add_argument("target", help="host, host:port or URL")
    p_tls.add_argument("--port", type=int, default=443)
    p_tls.add_argument("-k", "--insecure", action="store_true", help="skip verification")
    timed(p_tls)

    p_http = sub.add_parser("http", help="request with phase waterfall")
    p_http.add_argument("url")
    p_http.add_argument("-X", "--method", default="GET")
    p_http.add_argument("-H", "--header", action="append", help="repeatable")
    p_http.add_argument("-d", "--data")
    p_http.add_argument("-L", "--follow", type=int, default=0, help="follow N redirects")
    p_http.add_argument("--max-body", type=int, default=65536)
    p_http.add_argument("-k", "--insecure", action="store_true")
    p_http.add_argument("--headers", action="store_true", help="include response headers")
    p_http.add_argument("--body", action="store_true", help="include a body preview")
    timed(p_http)
    return parser


COMMANDS = {"ping": cmd_ping, "dns": cmd_dns, "tcp": cmd_tcp,
            "tls": cmd_tls, "http": cmd_http}


def main(argv=None):
    global USE_COLOR
    argv = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in argv
    if "--no-color" in argv:
        USE_COLOR = False
    argv = [a for a in argv if a not in ("--json", "--no-color")]
    parser = build_parser()
    args = parser.parse_args(argv)
    args.json = as_json
    try:
        return COMMANDS[args.command](args)
    except NetkError as exc:
        return fail(exc.error_type, exc.message, args.json, exc.rc, args.command)
    except KeyboardInterrupt:
        return 130
    except socket.timeout:
        return fail("timeout", "operation timed out", args.json, RC_TIMEOUT, args.command)
    except Exception as exc:  # keep the contract even when something unexpected blows up
        return fail("internal", f"{type(exc).__name__}: {exc}", args.json, RC_INTERNAL,
                    args.command)


if __name__ == "__main__":
    sys.exit(main())
