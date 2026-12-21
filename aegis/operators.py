"""Attribute paths and condition operators for control evaluation.

A path such as ``rule.*.statement.0.name`` walks a Terraform plan value:
dict keys by name, list indexes by number, and ``*`` over every list element.
Resolving a path returns every leaf it reaches. A missing key produces no leaf.
"""

from __future__ import annotations

import ipaddress
from typing import Any

OPEN_CIDRS = ("0.0.0.0/0", "::/0")
ALL_PROTOCOLS = {"-1", -1}

OPERATORS = (
    "equals",
    "in",
    "present",
    "not_present",
    "cidr_not_open",
    "contains",
    "not_contains",
    "gte",
    "lte",
)


def _walk(node: Any, parts: list[str]) -> list[Any]:
    if not parts:
        return [node]
    head, rest = parts[0], parts[1:]
    if head == "*":
        if not isinstance(node, list):
            return []
        found: list[Any] = []
        for item in node:
            found.extend(_walk(item, rest))
        return found
    if isinstance(node, list) and head.isdigit():
        index = int(head)
        return _walk(node[index], rest) if index < len(node) else []
    if isinstance(node, dict) and head in node:
        return _walk(node[head], rest)
    return []


def resolve(obj: Any, path: str) -> list[Any]:
    """Return every value found at ``path`` inside ``obj``. Empty list means absent."""
    if not path:
        return [obj]
    return _walk(obj, path.split("."))


def is_empty(value: Any) -> bool:
    return value is None or value == "" or value == [] or value == {}


def normalise(value: Any) -> str:
    """Compare booleans, numbers and strings the same way Terraform writes them."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _contains(value: Any, expected: Any) -> bool:
    if isinstance(value, str):
        return normalise(expected) in value
    if isinstance(value, list):
        return any(normalise(item) == normalise(expected) for item in value)
    return False


def _rule_protocol(rule: dict[str, Any]) -> str:
    return str(rule.get("protocol", rule.get("ip_protocol", "")))


def _rule_is_open(rule: dict[str, Any]) -> bool:
    cidrs: list[str] = []
    for key in ("cidr_blocks", "ipv6_cidr_blocks"):
        value = rule.get(key) or []
        cidrs.extend(value if isinstance(value, list) else [value])
    for key in ("cidr_block", "ipv6_cidr_block", "cidr_ipv4", "cidr_ipv6"):
        if rule.get(key):
            cidrs.append(rule[key])
    return any(_is_open_cidr(c) for c in cidrs)


def _is_open_cidr(cidr: Any) -> bool:
    if not isinstance(cidr, str):
        return False
    if cidr in OPEN_CIDRS:
        return True
    try:
        return ipaddress.ip_network(cidr, strict=False).prefixlen == 0
    except ValueError:
        return False


def _rule_covers_ports(rule: dict[str, Any], ports: list[int]) -> bool:
    if not ports:
        return True
    if _rule_protocol(rule) in {str(p) for p in ALL_PROTOCOLS}:
        return True
    low = int(rule.get("from_port") or 0)
    high = int(rule.get("to_port") or 0)
    return any(low <= port <= high for port in ports)


def cidr_not_open(values: list[Any], ports: list[int] | None = None) -> tuple[bool, list[str]]:
    """Fail if any rule that covers ``ports`` (or any port when empty) is open to the world.

    Returns (passed, offending rule summaries).
    """
    rules: list[dict[str, Any]] = []
    for value in values:
        if isinstance(value, list):
            rules.extend(item for item in value if isinstance(item, dict))
        elif isinstance(value, dict):
            rules.append(value)
    offending = []
    for rule in rules:
        if _rule_is_open(rule) and _rule_covers_ports(rule, ports or []):
            offending.append(
                f"{_rule_protocol(rule) or 'any'} {rule.get('from_port', '*')}-{rule.get('to_port', '*')}"
            )
    return (not offending), offending


def evaluate(
    condition: str, matches: list[Any], expected: Any = None, ports: list[int] | None = None
) -> bool:
    """Apply one condition to the values a path resolved to. Returns True on pass."""
    if condition not in OPERATORS:
        raise ValueError(f"unknown condition: {condition}")
    if condition == "equals":
        return bool(matches) and all(normalise(m) == normalise(expected) for m in matches)
    if condition == "in":
        allowed = {normalise(e) for e in (expected or [])}
        return bool(matches) and all(normalise(m) in allowed for m in matches)
    if condition == "present":
        return bool(matches) and all(not is_empty(m) for m in matches)
    if condition == "not_present":
        return all(is_empty(m) for m in matches)
    if condition == "cidr_not_open":
        passed, _ = cidr_not_open(matches, ports)
        return passed
    if condition == "contains":
        return any(_contains(m, expected) for m in matches)
    if condition == "not_contains":
        return not any(_contains(m, expected) for m in matches)
    number = float(expected)
    numbers = [_as_number(m) for m in matches]
    if not matches or any(n is None for n in numbers):
        return False
    if condition == "gte":
        return all(n >= number for n in numbers if n is not None)
    return all(n <= number for n in numbers if n is not None)  # lte


def summarise(matches: list[Any], limit: int = 200) -> Any:
    """A JSON-safe, length-limited view of the matched values for reports."""
    if len(matches) == 1:
        value = matches[0]
    else:
        value = matches
    text = repr(value) if not isinstance(value, (str, int, float, bool, type(None))) else value
    if isinstance(text, str) and len(text) > limit:
        return text[:limit] + "..."
    return text
