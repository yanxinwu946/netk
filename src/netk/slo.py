"""``--slo``: turn an observation into a pass/fail gate for CI.

Syntax is deliberately boring: comma-separated comparisons against numeric fields
of the payload, using dotted paths.

    --slo "stats.avg_ms<50,stats.loss_pct<=1"     netk ping
    --slo "phases.total_ms<500,status<400"         netk http
    --slo "days_left>=30"                          netk tls

A violated budget exits 4 and never overwrites a more specific negative verdict
(1) or timeout (124); ``payload["slo"]`` always records what was checked.
"""

from __future__ import annotations

import operator
import re

from .contract import RC_BUDGET, NetkError

_OPS = {
    "<": operator.lt,
    "<=": operator.le,
    ">": operator.gt,
    ">=": operator.ge,
    "==": operator.eq,
    "=": operator.eq,
    "!=": operator.ne,
}
_TERM = re.compile(
    r"^(?P<path>[A-Za-z_][A-Za-z0-9_.]*)\s*(?P<op><=|>=|==|!=|<|>|=)\s*"
    r"(?P<value>-?\d+(?:\.\d+)?)$"
)


def evaluate(expression: str, payload: dict) -> dict:
    checks = []
    for term in expression.split(","):
        term = term.strip()
        if not term:
            continue
        match = _TERM.match(term)
        if not match:
            raise NetkError(
                "usage", f"bad --slo term {term!r}; want field<number, e.g. stats.avg_ms<50", 2
            )
        actual = lookup(payload, match["path"])
        passed = (
            isinstance(actual, (int, float))
            and not isinstance(actual, bool)
            and _OPS[match["op"]](actual, float(match["value"]))
        )
        checks.append({"expr": term, "actual": actual, "pass": passed})
    if not checks:
        raise NetkError("usage", "--slo needs at least one comparison", 2)
    return {"expression": expression, "passed": all(c["pass"] for c in checks), "checks": checks}


def lookup(payload: dict, path: str):
    value = payload
    for part in path.split("."):
        if isinstance(value, dict) and part in value:
            value = value[part]
        else:
            return None
    return value


def apply(payload: dict, expression: str) -> dict:
    result = evaluate(expression, payload)
    payload["slo"] = result
    if not result["passed"] and payload.get("rc", 0) == 0:
        payload["rc"] = RC_BUDGET
    return payload
