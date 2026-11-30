"""``netk schema``: the contract as JSON Schema, for agents that validate before trusting.

This is the one subcommand whose stdout is *not* an envelope: it is a schema
document, because that is the thing a caller wants to feed to a validator.
"""

from __future__ import annotations

from ..contract import (
    CONTRACT_KEYS,
    ERROR_TYPES,
    RC_BUDGET,
    RC_INTERNAL,
    RC_INTERRUPT,
    RC_NEGATIVE,
    RC_OK,
    RC_TIMEOUT,
    RC_USAGE,
    VERSION,
)

RC_CODES = [RC_OK, RC_NEGATIVE, RC_USAGE, RC_BUDGET, RC_INTERNAL, RC_TIMEOUT, RC_INTERRUPT]

PAYLOAD_KEYS = {
    "ping": ["target", "address", "family", "dns_ms", "count", "method", "samples", "stats"],
    "dns": [
        "name",
        "types",
        "resolver_source",
        "answer",
        "authority",
        "additional",
        "queries",
        "rcode",
        "query_time_ms",
    ],
    "tcp": ["host", "addresses", "results"],
    "tls": [
        "host",
        "port",
        "remote_ip",
        "connect_ms",
        "handshake_ms",
        "tls_version",
        "cipher",
        "verified",
        "certificate",
        "verdict",
        "days_left",
    ],
    "http": [
        "url",
        "final_url",
        "status",
        "reason",
        "http_version",
        "remote_ip",
        "phases",
        "size",
        "wire_size",
        "truncated",
        "redirects",
    ],
    "doctor": [
        "hostname",
        "platform",
        "python",
        "resolvers",
        "resolver_count",
        "egress_ip",
        "addresses",
        "checks",
        "warnings",
    ],
}


def build_schema() -> dict:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"urn:netk:schema:{VERSION}",
        "title": "netk payload",
        "description": (
            "One JSON object per invocation. `ok` reports whether the tool finished, "
            "`rc` reports the verdict; they are deliberately independent."
        ),
        "type": "object",
        "required": list(CONTRACT_KEYS),
        "properties": {
            "ok": {
                "type": "boolean",
                "description": "the tool completed its work (not 'the check passed')",
            },
            "cmd": {"type": ["string", "null"], "enum": sorted(PAYLOAD_KEYS) + [None]},
            "rc": {
                "type": "integer",
                "enum": RC_CODES,
                "description": "0 pass, 1 negative, 2 usage, 4 SLO budget, "
                "70 internal, 124 timeout, 130 interrupted",
            },
            "error_type": {"type": ["string", "null"], "enum": list(ERROR_TYPES) + [None]},
            "error": {"type": ["string", "null"]},
            "note": {"type": "string"},
            "slo": {"$ref": "#/$defs/slo"},
        },
        "additionalProperties": True,
        "allOf": [
            {
                "if": {"properties": {"ok": {"const": False}}, "required": ["ok"]},
                "then": {
                    "required": ["error_type", "error"],
                    "properties": {"error_type": {"type": "string"}},
                },
            }
        ],
        "$defs": {
            "slo": {
                "type": "object",
                "required": ["expression", "passed", "checks"],
                "properties": {
                    "expression": {"type": "string"},
                    "passed": {"type": "boolean"},
                    "checks": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["expr", "actual", "pass"],
                            "properties": {
                                "expr": {"type": "string"},
                                "actual": {"type": ["number", "null"]},
                                "pass": {"type": "boolean"},
                            },
                        },
                    },
                },
            },
            "stats": {
                "type": "object",
                "required": ["sent", "received", "loss_pct"],
                "properties": {
                    "sent": {"type": "integer"},
                    "received": {"type": "integer"},
                    "loss_pct": {"type": "number"},
                    "min_ms": {"type": ["number", "null"]},
                    "avg_ms": {"type": ["number", "null"]},
                    "max_ms": {"type": ["number", "null"]},
                    "mdev_ms": {"type": ["number", "null"]},
                    "jitter_ms": {"type": ["number", "null"]},
                },
            },
            "record": {
                "type": "object",
                "required": ["name", "type", "ttl", "value"],
                "properties": {
                    "name": {"type": "string"},
                    "type": {"type": "string"},
                    "ttl": {"type": "integer"},
                    "value": {"type": "string"},
                },
            },
            "phases": {
                "type": "object",
                "required": [
                    "dns_ms",
                    "connect_ms",
                    "tls_ms",
                    "write_ms",
                    "wait_ms",
                    "transfer_ms",
                    "total_ms",
                ],
                "properties": {
                    key: {"type": "number"}
                    for key in (
                        "dns_ms",
                        "connect_ms",
                        "tls_ms",
                        "write_ms",
                        "wait_ms",
                        "transfer_ms",
                        "total_ms",
                    )
                },
            },
        },
        "x-netk-payload": {cmd: {"required": keys} for cmd, keys in PAYLOAD_KEYS.items()},
    }
