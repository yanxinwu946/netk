"""Human renderers. One function per command, all taking the same payload as ``--json``.

Nothing here computes: if a number is missing from the payload the human view shows
"-". That rule is what keeps the two output modes from disagreeing.
"""

from __future__ import annotations

from typing import Callable

from .contract import Console

BAR_WIDTH = 28


def fmt_ms(value: float | None) -> str:
    if value is None:
        return "-"
    if value >= 1000:
        return f"{value / 1000:.2f} s"
    return f"{value:.1f} ms"


def bar(share: float, width: int = BAR_WIDTH) -> str:
    filled = max(0, min(width, int(round(share * width))))
    return "█" * filled + "·" * (width - filled)


def render_ping(payload: dict, console: Console) -> None:
    target = payload["target"]
    suffix = f" port {payload['port']}" if payload.get("method") == "tcp" else ""
    console.line(
        console.paint(f"PING {target} ({payload['address']}) [{payload['method']}]{suffix}", "1")
    )
    for sample in payload["samples"]:
        rtt = sample.get("rtt_ms")
        text = f"{rtt:.2f} ms" if rtt is not None else "timeout"
        line = f"  seq={sample['seq']:<3} " + (
            console.paint(text, "32") if rtt is not None else console.paint(text, "31")
        )
        if sample.get("ttl"):
            line += f"  ttl={sample['ttl']}"
        console.line(line)
    stats = payload["stats"]
    console.blank()
    console.line(console.paint(f"--- {target} statistics ---", "1"))
    console.line(f"  {stats['sent']} sent, {stats['received']} received, {stats['loss_pct']}% loss")
    if stats["received"]:
        console.line(
            f"  rtt min/avg/max/mdev/jitter = {stats['min_ms']:.2f}/"
            f"{stats['avg_ms']:.2f}/{stats['max_ms']:.2f}/"
            f"{stats['mdev_ms']:.2f}/{stats['jitter_ms']:.2f} ms"
        )
    if payload.get("note"):
        console.line(console.paint(f"  note: {payload['note']}", "33"))


def render_dns(payload: dict, console: Console) -> None:
    console.line(
        console.paint(
            f";; {payload['name']} @ {payload['server']}#{payload['port']} "
            f"({payload.get('transport')})  {payload['rcode']}   [{payload['resolver_source']}]",
            "1",
        )
    )
    flags = payload.get("flags") or {}
    console.line(
        f";; query_time {payload['query_time_ms']} ms"
        + (f"  flags {' '.join(k for k, v in flags.items() if v)}" if any(flags.values()) else "")
    )
    for query in payload.get("queries") or []:
        if query["type"] != (payload["types"][0] if payload["types"] else None):
            console.line(
                f";; {query['type']:<6} {query['rcode']}  "
                f"{query['answer_count']} answer(s)  {query['query_time_ms']} ms"
            )
    answers = payload["answer"]
    if answers:
        widths = [
            max(len(str(record[key])) for record in answers) for key in ("name", "type", "ttl")
        ]
        for record in answers:
            console.line(
                f"  {str(record['name']):<{widths[0]}}  {record['type']:<{widths[1]}}"
                f"  {str(record['ttl']):>{widths[2]}}  {record['value']}"
            )
    else:
        console.line(console.paint("  (no answer)", "33"))
    for error in payload.get("errors") or []:
        console.line(console.paint(f"  {error['type']}: {error['error']}", "31"))
    if payload.get("note"):
        console.line(console.paint(f"  note: {payload['note']}", "33"))


def render_tcp(payload: dict, console: Console) -> None:
    console.line(console.paint(f"TCP {payload['host']}", "1"))
    for result in payload["results"]:
        state = result["state"]
        color = "32" if state == "open" else "31" if state == "closed" else "33"
        label = state.ljust(20)
        line = f"  {result['port']:<6} {console.paint(label, color)} {fmt_ms(result['connect_ms'])}"
        if result.get("banner"):
            line += f"  {result['banner'][:80]!r}"
        elif result.get("detail") and state == "filtered":
            line += f"  {result['detail']}"
        console.line(line)


def render_tls(payload: dict, console: Console) -> None:
    cert = payload.get("certificate") or {}
    verdict = payload["verdict"]
    console.line(
        console.paint(f"TLS {payload['host']}:{payload['port']}  -> {payload['remote_ip']}", "1")
    )
    console.line(
        f"  version   {payload['tls_version']}   cipher {payload['cipher']}"
        f" ({payload.get('cipher_bits')} bits)   alpn {payload['alpn'] or '-'}"
    )
    if payload.get("verify_skipped"):
        verified_text = "skipped (-k)"
    else:
        verified_text = "yes" if payload["verified"] else console.paint("NO", "31")
    console.line(
        f"  verified  {verified_text}"
        + (f"  ({payload['verify_error']})" if payload.get("verify_error") else "")
    )
    console.line(f"  subject   {cert.get('subject', {}).get('commonName', '-')}")
    console.line(f"  issuer    {cert.get('issuer', {}).get('commonName', '-')}")
    validity = f"  valid     {cert.get('not_before')}  ->  {cert.get('not_after')}"
    if cert.get("days_left") is not None:
        validity += f"   ({cert['days_left']} days left)"
    console.line(validity)
    if cert.get("san"):
        console.line(f"  san       {', '.join(cert['san'][:8])}")
    if payload.get("chain"):
        console.line(f"  chain     {' <- '.join(payload['chain'])}")
    console.line(
        f"  timing    connect {fmt_ms(payload['connect_ms'])}"
        f"  handshake {fmt_ms(payload.get('handshake_ms'))}"
    )
    if verdict["expired"]:
        console.line(console.paint("  ! certificate expired", "31"))
    elif verdict["expiring_soon"]:
        console.line(console.paint("  ! certificate expires within 30 days", "33"))
    if payload.get("note"):
        console.line(console.paint(f"  note: {payload['note']}", "33"))


def render_http(payload: dict, console: Console) -> None:
    phases = payload["phases"]
    console.line(console.paint(f"{payload['status']} {payload['reason']}  {payload['url']}", "1"))
    size_text = f"{payload['size']} B"
    if payload.get("wire_size") and payload["wire_size"] != payload["size"]:
        size_text += f" ({payload['wire_size']} B on the wire, {payload.get('content_encoding')})"
    console.line(
        f"  HTTP/{payload['http_version']}  {payload['remote_ip']}:{payload['remote_port']}"
        f"  {size_text}" + ("  (truncated)" if payload["truncated"] else "")
    )
    if payload.get("tls"):
        console.line(f"  tls {payload['tls']['version']}  {payload['tls']['cipher']}")
    total = max(phases["total_ms"], 0.001)
    for label, key, color in (
        ("DNS", "dns_ms", "36"),
        ("TCP", "connect_ms", "36"),
        ("TLS", "tls_ms", "35"),
        ("Send", "write_ms", "34"),
        ("Wait", "wait_ms", "33"),
        ("Read", "transfer_ms", "32"),
    ):
        value = phases[key]
        if key == "tls_ms" and not value:
            continue
        console.line(f"  {label:<6} {fmt_ms(value):>9}  {console.paint(bar(value / total), color)}")
    console.line(f"  {'Total':<6} {fmt_ms(phases['total_ms']):>9}")
    for hop in payload["redirects"]:
        console.line(f"  -> {hop['status']} {hop['location']}")
    if payload.get("decode_error"):
        console.line(console.paint(f"  note: body not decoded ({payload['decode_error']})", "33"))


def render_doctor(payload: dict, console: Console) -> None:
    console.line(console.paint(f"host      {payload['hostname']}  ({payload['platform']})", "1"))
    resolvers = payload["resolvers"]
    console.line(
        f"resolvers {', '.join(resolvers['servers'])}  [{resolvers['source']}]"
        + ("  (stub)" if resolvers.get("stub") else "")
    )
    console.line(f"egress    {payload['egress_ip'] or '-'}")
    addresses = payload["addresses"]
    console.line(f"ipv4      {', '.join(addresses['ipv4']) or '-'}")
    console.line(f"ipv6      {', '.join(addresses['ipv6']) or '-'}")
    if payload["proxy"]:
        console.line(f"proxy     {', '.join(f'{k}={v}' for k, v in payload['proxy'].items())}")
    console.line("checks")
    for check in payload["checks"]:
        mark = console.paint("ok", "32") if check["ok"] else console.paint("..", "33")
        console.line(f"  [{mark}] {check['check']:<20} {check['detail']}")
    for warning in payload["warnings"]:
        console.line(console.paint(f"  ! {warning}", "33"))


def render_slo(payload: dict, console: Console) -> None:
    slo = payload.get("slo")
    if not slo:
        return
    verdict = console.paint("PASS", "32") if slo["passed"] else console.paint("FAIL", "31")
    console.blank()
    console.line(f"  slo  {slo['expression']}  {verdict}")
    for check in slo["checks"]:
        actual = "-" if check["actual"] is None else check["actual"]
        console.line(f"       {check['expr']:<28} actual {actual}")


RENDERERS: dict[str, Callable[[dict, Console], None]] = {
    "ping": render_ping,
    "dns": render_dns,
    "tcp": render_tcp,
    "tls": render_tls,
    "http": render_http,
    "doctor": render_doctor,
}
