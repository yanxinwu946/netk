"""``netk dns``: one or more typed questions, merged into one payload.

A multi-type query is N questions but one answer object. Record sections are
deduped (A + AAAA often repeat CNAMEs), while ``queries`` keeps the per-type rcode
so an agent can see which question failed without parsing error prose.
"""

from __future__ import annotations

from ..contract import RC_NEGATIVE, RC_OK, NetkError, envelope
from ..dns.client import dns_query
from ..dns.codec import Q_TYPES, dedupe
from ..dns.resolver import resolver_config, split_endpoint


def run(args) -> dict:
    name = args.name
    types = [item.upper() for item in (args.types or ["A"])]
    for qtype in types:
        if qtype not in Q_TYPES:
            raise NetkError(
                "usage",
                f"unsupported type {qtype}; try {', '.join(sorted(Q_TYPES))}",
                2,
            )

    config = resolver_config()
    if args.server:
        servers, source = [args.server], "cli"
    else:
        servers, source = config["servers"], config["source"]

    default_port = 853 if args.dot else 53
    payload = envelope("dns", name=name, types=types, resolver_source=source)
    merged: dict[str, list[dict]] = {"answer": [], "authority": [], "additional": []}
    queries: list[dict] = []
    timings: list[float] = []
    codes: list[str] = []
    errors: list[dict] = []
    failed_types = 0
    served_by: str | None = None

    for qtype in types:
        last: NetkError | None = None
        for server in servers:
            host, port = split_endpoint(server, default_port)
            try:
                response = dns_query(
                    name,
                    Q_TYPES[qtype],
                    host,
                    port,
                    args.tcp,
                    args.timeout,
                    args.doh,
                    dot=args.dot,
                    doh_get=args.doh_get,
                    retries=args.retries,
                )
            except NetkError as exc:
                last = exc
                errors.append(
                    {
                        "type": qtype,
                        "server": server,
                        "error_type": exc.error_type,
                        "error": exc.message,
                        "rc": exc.rc,
                    }
                )
                continue

            for section in merged:
                merged[section].extend(response[section])
            timings.append(response["query_time_ms"])
            codes.append(response["rcode"])
            served_by = response["server"]
            payload.update(
                {
                    "port": response["port"],
                    "transport": response["transport"],
                    "flags": response["flags"],
                }
            )
            if response.get("truncated_retry_error"):
                payload["truncated"] = True
                payload["note"] = "UDP answer was truncated and the TCP retry failed"
            queries.append(
                {
                    "type": qtype,
                    "server": response["server"],
                    "rcode": response["rcode"],
                    "answer_count": len(response["answer"]),
                    "query_time_ms": response["query_time_ms"],
                }
            )
            last = None
            break
        if last is not None:
            failed_types += 1

    if errors and not timings:
        raise NetkError(errors[0]["error_type"], errors[0]["error"], errors[0]["rc"])

    for section, records in merged.items():
        merged[section] = dedupe(records)
    payload.update(merged)
    payload["queries"] = queries
    payload["answer_count"] = len(merged["answer"])
    payload["server"] = served_by
    payload["query_time_ms"] = round(sum(timings) / len(timings), 3) if timings else None
    bad = [code for code in codes if code != "NOERROR"]
    payload["rcode"] = bad[0] if bad else (codes[0] if codes else None)
    if errors:
        payload["errors"] = errors
    if bad or failed_types:
        payload["rc"] = RC_NEGATIVE
    elif not merged["answer"]:
        payload["note"] = "NOERROR with an empty answer — the record may not exist for this type"
    payload["rc"] = payload.get("rc", RC_OK)
    return payload
