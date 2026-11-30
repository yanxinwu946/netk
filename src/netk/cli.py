"""Command line surface: one parser, one dispatch table, one place that writes stdout.

Global flags work on either side of the subcommand (``netk --json ping`` and
``netk ping --json`` are the same), which is why they are defined on a shared
parent parser with ``SUPPRESS`` defaults.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import traceback

from . import render
from .commands import dns, doctor, http, ping, schema, tcp, tls
from .contract import (
    RC_INTERNAL,
    RC_INTERRUPT,
    RC_USAGE,
    VERSION,
    Console,
    NetkError,
    emit,
    error_payload,
)
from .slo import apply as apply_slo

EXAMPLES = """examples:
  netk ping 1.1.1.1                  latency + loss, ICMP first, TCP fallback
  netk dns  github.com A AAAA MX     typed records, no dig required
  netk dns  github.com --dot         DNS over TLS
  netk tcp  github.com 22 443        reachability + connect time
  netk tls  github.com:443 --days 30 certificate chain, expiry, ALPN
  netk http https://github.com -L    per-phase waterfall like httpstat
  netk doctor                        resolver, egress IP, proxy, local families
  netk schema --json                 the contract as JSON Schema
  netk ping 1.1.1.1 --slo "stats.avg_ms<50"   CI gate, exit 4 on violation
"""

COMMANDS = {
    "ping": ping.run,
    "dns": dns.run,
    "tcp": tcp.run,
    "tls": tls.run,
    "http": http.run,
    "doctor": doctor.run,
}


class _Parser(argparse.ArgumentParser):
    """Turn argparse's exit(2) into the same JSON usage error as everything else."""

    def error(self, message: str) -> None:  # noqa: D401 - argparse hook
        self.print_usage(sys.stderr)
        raise NetkError("usage", message, RC_USAGE)


def _common() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="emit one JSON object; the exit code is the verdict",
    )
    common.add_argument(
        "--no-color", action="store_true", default=argparse.SUPPRESS, help="disable ANSI colors"
    )
    common.add_argument(
        "--slo",
        metavar="EXPR",
        default=argparse.SUPPRESS,
        help='budget check, e.g. "stats.avg_ms<50"; exit 4 on violation',
    )
    return common


def _timed(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--timeout", type=float, default=5.0, help="per-step timeout in seconds (default 5)"
    )


def build_parser() -> argparse.ArgumentParser:
    common = _common()
    parser = _Parser(
        prog="netk",
        description="Single-file network diagnostics for humans and agents.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        parents=[common],
    )
    parser.add_argument("--version", action="version", version=f"netk {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)

    p_ping = sub.add_parser("ping", help="latency and loss (ICMP, TCP fallback)", parents=[common])
    p_ping.add_argument("host")
    p_ping.add_argument("-c", "--count", type=int, default=4)
    p_ping.add_argument("-i", "--interval", type=float, default=0.5)
    p_ping.add_argument("-s", "--size", type=int, default=56, help="payload bytes")
    p_ping.add_argument("-p", "--port", type=int, default=443, help="TCP fallback port")
    p_ping.add_argument("--method", choices=["auto", "icmp", "tcp"], default="auto")
    p_ping.add_argument("--ip", choices=["ipv4", "ipv6"], help="force an address family")
    _timed(p_ping)

    p_dns = sub.add_parser("dns", help="typed DNS queries over UDP/TCP/DoT/DoH", parents=[common])
    p_dns.add_argument("name")
    p_dns.add_argument(
        "types", nargs="*", help="A AAAA CNAME MX TXT NS SOA SRV NAPTR CAA PTR HTTPS DS TLSA"
    )
    p_dns.add_argument("--server", help="resolver IP[:port]; default: OS resolver")
    p_dns.add_argument("--tcp", action="store_true", help="force TCP transport")
    p_dns.add_argument("--dot", action="store_true", help="DNS over TLS (port 853)")
    p_dns.add_argument("--doh", help="DoH endpoint, e.g. https://dns.google/dns-query")
    p_dns.add_argument("--doh-get", action="store_true", help="use RFC 8484 GET instead of POST")
    p_dns.add_argument("--retries", type=int, default=1, help="attempts on timeout (default 1)")
    _timed(p_dns)

    p_tcp = sub.add_parser("tcp", help="port reachability with connect timing", parents=[common])
    p_tcp.add_argument("host")
    p_tcp.add_argument("ports", nargs="*", type=int)
    p_tcp.add_argument("--banner", action="store_true", help="try to read a service banner")
    p_tcp.add_argument("--banner-bytes", type=int, default=256)
    _timed(p_tcp)

    p_tls = sub.add_parser("tls", help="handshake, certificate and expiry", parents=[common])
    p_tls.add_argument("target", help="host, host:port or URL")
    p_tls.add_argument("--port", type=int, default=443)
    p_tls.add_argument("--servername", help="SNI override")
    p_tls.add_argument("--days", type=int, help="fail when fewer days remain than this")
    p_tls.add_argument("-k", "--insecure", action="store_true", help="skip verification")
    _timed(p_tls)

    p_http = sub.add_parser("http", help="request with phase waterfall", parents=[common])
    p_http.add_argument("url")
    p_http.add_argument("-X", "--method", default="GET")
    p_http.add_argument("-H", "--header", action="append", help="repeatable")
    p_http.add_argument("-d", "--data")
    p_http.add_argument("-L", "--follow", type=int, default=0, help="follow N redirects")
    p_http.add_argument("--max-body", type=int, default=65536)
    p_http.add_argument("-k", "--insecure", action="store_true")
    p_http.add_argument("--headers", action="store_true", help="include response headers")
    p_http.add_argument("--body", action="store_true", help="include a body preview")
    p_http.add_argument(
        "--no-decode", action="store_true", help="do not decompress gzip/deflate bodies"
    )
    _timed(p_http)

    sub.add_parser(
        "doctor", help="local resolver, egress IP, proxy and address facts", parents=[common]
    )
    sub.add_parser("schema", help="print the JSON Schema of the contract", parents=[common])
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    json_requested = "--json" in argv
    parser = build_parser()

    try:
        args = parser.parse_args(argv)
    except NetkError as exc:
        return _report(exc, None, json_requested)
    except SystemExit as exc:  # --help / --version
        return int(exc.code or 0)

    as_json = bool(getattr(args, "json", json_requested))
    no_color = bool(getattr(args, "no_color", False))
    console = Console(use_color=False if no_color else None)
    command = args.command

    if command == "schema":
        document = schema.build_schema()
        json.dump(
            document,
            sys.stdout,
            indent=None if as_json else 2,
            ensure_ascii=False,
            separators=(",", ":") if as_json else None,
        )
        sys.stdout.write("\n")
        return 0

    try:
        payload = COMMANDS[command](args)
        slo = getattr(args, "slo", None)
        if slo:
            payload = apply_slo(payload, slo)
        if as_json:
            return emit(payload, True)
        if payload.get("ok"):
            render.RENDERERS.get(command, lambda *_: None)(payload, console)
            render.render_slo(payload, console)
        else:
            console.line(console.paint(f"netk: {payload['error_type']}: {payload['error']}", "31"))
        return int(payload.get("rc", 0))
    except NetkError as exc:
        return _report(exc, command, as_json, console)
    except KeyboardInterrupt:
        return RC_INTERRUPT
    except BrokenPipeError:
        return 141
    except Exception as exc:  # keep the contract even for bugs
        if os.environ.get("NETK_DEBUG"):
            traceback.print_exc()
        return _report(
            NetkError("internal", f"{type(exc).__name__}: {exc}", RC_INTERNAL),
            command,
            as_json,
            console,
        )


def _report(
    error: NetkError, command: str | None, as_json: bool, console: Console | None = None
) -> int:
    """Emit one failure payload and mirror it on the human path."""
    payload = error_payload(command, error.error_type, error.message, error.rc)
    emit(payload, as_json)
    if not as_json:
        console = console if console is not None else Console()
        console.line(console.paint(f"netk: {error.error_type}: {error.message}", "31"))
    return error.rc


__all__ = ["main", "build_parser", "COMMANDS"]
