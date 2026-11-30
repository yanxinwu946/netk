"""netk — zero-dependency network diagnostics with a machine-readable contract.

Library use::

    from netk import dns_query, probe_tls, probe_http
    from netk.dns.codec import Q_TYPES

CLI use: ``netk <command> ...`` (or ``python -m netk``).
"""

from __future__ import annotations

from .cli import main
from .commands.http import probe_http
from .commands.ping import icmp_ping, summarize, tcp_ping
from .commands.tls import probe_tls
from .contract import (
    RC_BUDGET,
    RC_INTERNAL,
    RC_INTERRUPT,
    RC_NEGATIVE,
    RC_OK,
    RC_TIMEOUT,
    RC_USAGE,
    VERSION,
    Console,
    NetkError,
    emit,
    envelope,
)
from .dns.client import dns_query
from .dns.codec import Q_TYPES, build_query, decode_rdata, encode_qname, parse_response, read_name
from .dns.resolver import resolver_config, system_resolvers
from .targets import parse_host_port, resolve, tcp_connect

# Legacy aliases kept for 0.1.0 callers and for the test suite's historical names.
_qname = encode_qname
_read_name = read_name

__version__ = VERSION

__all__ = [
    "VERSION",
    "__version__",
    "Console",
    "NetkError",
    "RC_OK",
    "RC_NEGATIVE",
    "RC_USAGE",
    "RC_BUDGET",
    "RC_TIMEOUT",
    "RC_INTERNAL",
    "RC_INTERRUPT",
    "emit",
    "envelope",
    "build_query",
    "parse_response",
    "encode_qname",
    "decode_rdata",
    "read_name",
    "Q_TYPES",
    "dns_query",
    "system_resolvers",
    "resolver_config",
    "parse_host_port",
    "resolve",
    "tcp_connect",
    "probe_http",
    "probe_tls",
    "icmp_ping",
    "tcp_ping",
    "summarize",
    "main",
    "_qname",
    "_read_name",
]
