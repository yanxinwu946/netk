"""TLS handshake and certificate facts: who signed it, when it expires, what ALPN won.

Verification is never silently skipped: when the chain fails we reconnect without
verification *only* to decode the certificate, and keep ``verified=false`` plus the
original error in the payload. ``-k`` is explicit and shows up as ``verify_skipped``.
"""

from __future__ import annotations

import contextlib
import os
import ssl
import tempfile
import time

from ..contract import RC_NEGATIVE, NetkError, envelope
from ..targets import parse_host_port, tcp_connect

DEFAULT_ALPN = ["h2", "http/1.1"]


def _cert_epoch(date_string: str | None) -> float | None:
    if not date_string:
        return None
    try:
        return ssl.cert_time_to_seconds(date_string)
    except (ValueError, AttributeError):
        from email.utils import parsedate_to_datetime

        try:
            return parsedate_to_datetime(date_string).timestamp()
        except (TypeError, ValueError, IndexError):
            return None


def _name_dict(name_sequence: tuple) -> dict[str, str]:
    """Flatten an X.509 name tuple into {key: value}, handling multi-valued RDNs."""
    result = {}
    for rdn in name_sequence or ():
        for pair in rdn:
            if len(pair) == 2 and pair[0]:
                result[pair[0]] = pair[1]
    return result


def _cert_summary(cert: dict | None) -> dict | None:
    if not cert:
        return None
    expiry = _cert_epoch(cert.get("notAfter"))
    sans = [value for key, value in cert.get("subjectAltName", ()) if key == "DNS"]
    ip_sans = [value for key, value in cert.get("subjectAltName", ()) if key == "IP Address"]
    return {
        "subject": _name_dict(cert.get("subject", ())),
        "issuer": _name_dict(cert.get("issuer", ())),
        "san": sans,
        "ip_san": ip_sans,
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "days_left": None if expiry is None else int((expiry - time.time()) // 86400),
        "serial": cert.get("serialNumber"),
        "version": cert.get("version"),
    }


def _unverified_cert(sock: ssl.SSLSocket) -> dict | None:
    """Decode the DER blob via a temp PEM: stdlib has no public DER->dict API."""
    path = None
    try:
        der = sock.getpeercert(binary_form=True)
        if not der:
            return None
        descriptor, path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(descriptor, "w", encoding="ascii") as output:
            output.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(path)
    except Exception:
        return None
    finally:
        if path:
            with contextlib.suppress(OSError):
                os.unlink(path)


def _chain_subjects(sock: ssl.SSLSocket) -> list[str]:
    """Verified chain, when the interpreter exposes it (Python 3.13+)."""
    try:
        chain = sock.get_verified_chain()
    except (AttributeError, ssl.SSLError):
        return []
    subjects = []
    for cert in chain:
        if not isinstance(cert, dict):
            continue
        common = _name_dict(cert.get("subject", ())).get("commonName")
        subjects.append(common or "")
    return [s for s in subjects if s]


def _handshake(
    host: str, port: int, timeout: float, insecure: bool, server_name: str | None
) -> dict:
    sock, _, sockaddr, connect_s, _ = tcp_connect(host, port, timeout)
    sock.settimeout(timeout)
    context = ssl.create_default_context()
    context.check_hostname = not insecure
    context.verify_mode = ssl.CERT_NONE if insecure else ssl.CERT_REQUIRED
    context.set_alpn_protocols(DEFAULT_ALPN)
    verified, verify_error = True, None
    started = time.perf_counter()
    try:
        tls_sock = context.wrap_socket(sock, server_hostname=server_name or host)
    except ssl.SSLCertVerificationError as exc:
        verified, verify_error = False, str(exc)
        sock.close()
        # Reconnect unverified: the certificate is still worth reporting.
        sock, _, sockaddr, connect_s, _ = tcp_connect(host, port, timeout)
        sock.settimeout(timeout)
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(DEFAULT_ALPN)
        started = time.perf_counter()
        try:
            tls_sock = context.wrap_socket(sock, server_hostname=server_name or host)
        except ssl.SSLError as inner:
            sock.close()
            raise NetkError("tls", f"TLS handshake failed: {inner}") from inner
    except ssl.SSLError as exc:
        sock.close()
        raise NetkError("tls", f"TLS handshake failed: {exc}") from exc

    handshake_s = time.perf_counter() - started
    try:
        cert = tls_sock.getpeercert() or {}
        if insecure or not verified:
            cert = _unverified_cert(tls_sock) or cert
        cipher = tls_sock.cipher() or (None, None, None)
        result = {
            "host": host,
            "port": port,
            "remote_ip": sockaddr[0],
            "connect_ms": round(connect_s * 1000, 3),
            "handshake_ms": round(handshake_s * 1000, 3),
            "tls_version": tls_sock.version(),
            "cipher": cipher[0],
            "cipher_bits": cipher[2],
            "alpn": tls_sock.selected_alpn_protocol(),
            "verified": verified,
            "verify_skipped": insecure,
            "verify_error": verify_error,
            "certificate": _cert_summary(cert),
        }
        chain = _chain_subjects(tls_sock)
        if chain:
            result["chain"] = chain
            result["chain_length"] = len(chain)
    finally:
        tls_sock.close()

    cert_info = result.get("certificate") or {}
    days_left = cert_info.get("days_left")
    result["verdict"] = {
        "valid": None if insecure else (bool(verified) and (days_left is None or days_left >= 0)),
        "expiring_soon": days_left is not None and 0 <= days_left < 30,
        "expired": days_left is not None and days_left < 0,
    }
    return result


def probe_tls(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
    insecure: bool = False,
    server_name: str | None = None,
) -> dict:
    return _handshake(host, port, timeout, insecure, server_name)


def run(args) -> dict:
    host, port = parse_host_port(args.target, args.port)
    result = probe_tls(host, port, args.timeout, args.insecure, args.servername)
    payload = envelope("tls", **result)
    payload["days_left"] = (result.get("certificate") or {}).get("days_left")

    threshold = args.days
    if threshold is not None:
        payload["days_threshold"] = threshold
        days_left = payload["days_left"]
        if days_left is None:
            raise NetkError("tls", "certificate expiry could not be decoded", RC_NEGATIVE)
        if days_left < threshold:
            payload["rc"] = RC_NEGATIVE
            payload["note"] = f"certificate expires in {days_left} days (< {threshold})"
    elif result["verdict"]["valid"] is False:
        payload["rc"] = RC_NEGATIVE
    return payload


__all__ = ["probe_tls", "run", "DEFAULT_ALPN"]
