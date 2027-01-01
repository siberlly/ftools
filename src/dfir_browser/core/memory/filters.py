"""Typed memory query filters, address scopes and filter presets helpers."""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any

from .errors import MemoryValidationError

SCOPE_UNSPECIFIED = "unspecified"
SCOPE_LOOPBACK = "loopback"
SCOPE_LINK_LOCAL = "link_local"
SCOPE_PRIVATE = "private"
SCOPE_SHARED = "shared_address_space"
SCOPE_PUBLIC = "public"
SCOPE_MULTICAST = "multicast"
SCOPE_DOCUMENTATION = "documentation"
SCOPE_RESERVED = "reserved"
SCOPE_UNKNOWN = "unknown"

ADDRESS_SCOPES = (
    SCOPE_PUBLIC,
    SCOPE_PRIVATE,
    SCOPE_LOOPBACK,
    SCOPE_LINK_LOCAL,
    SCOPE_SHARED,
    SCOPE_MULTICAST,
    SCOPE_UNSPECIFIED,
    SCOPE_DOCUMENTATION,
    SCOPE_RESERVED,
    SCOPE_UNKNOWN,
)

_V4_NETWORKS = (
    (ipaddress.ip_network("10.0.0.0/8"), SCOPE_PRIVATE),
    (ipaddress.ip_network("172.16.0.0/12"), SCOPE_PRIVATE),
    (ipaddress.ip_network("192.168.0.0/16"), SCOPE_PRIVATE),
    (ipaddress.ip_network("127.0.0.0/8"), SCOPE_LOOPBACK),
    (ipaddress.ip_network("169.254.0.0/16"), SCOPE_LINK_LOCAL),
    (ipaddress.ip_network("100.64.0.0/10"), SCOPE_SHARED),
    (ipaddress.ip_network("224.0.0.0/4"), SCOPE_MULTICAST),
    (ipaddress.ip_network("0.0.0.0/8"), SCOPE_UNSPECIFIED),
    (ipaddress.ip_network("192.0.2.0/24"), SCOPE_DOCUMENTATION),
    (ipaddress.ip_network("198.51.100.0/24"), SCOPE_DOCUMENTATION),
    (ipaddress.ip_network("203.0.113.0/24"), SCOPE_DOCUMENTATION),
    (ipaddress.ip_network("198.18.0.0/15"), SCOPE_RESERVED),
    (ipaddress.ip_network("240.0.0.0/4"), SCOPE_RESERVED),
    (ipaddress.ip_network("255.255.255.255/32"), SCOPE_RESERVED),
)
_V6_NETWORKS = (
    (ipaddress.ip_network("fc00::/7"), SCOPE_PRIVATE),
    (ipaddress.ip_network("::1/128"), SCOPE_LOOPBACK),
    (ipaddress.ip_network("fe80::/10"), SCOPE_LINK_LOCAL),
    (ipaddress.ip_network("ff00::/8"), SCOPE_MULTICAST),
    (ipaddress.ip_network("::/128"), SCOPE_UNSPECIFIED),
    (ipaddress.ip_network("2001:db8::/32"), SCOPE_DOCUMENTATION),
)

_MAX_PIDS = 256
_PORT_MIN = 0
_PORT_MAX = 65535


def classify_address_scope(value: Any) -> str:
    """Classify an IP address literal into a precise scope bucket.

    Hostnames, wildcards and malformed values return ``unknown``; an empty or
    wildcard bind address returns ``unspecified``.
    """
    if value is None:
        return SCOPE_UNKNOWN
    text = str(value).strip()
    if not text:
        return SCOPE_UNKNOWN
    if text in {"*", "any", "0.0.0.0", "::"}:
        return SCOPE_UNSPECIFIED
    # Strip an IPv6 bracket or a trailing :port when present.
    candidate = text
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1 : candidate.index("]")]
    elif candidate.count(":") == 1:
        head, _, tail = candidate.partition(":")
        if tail.isdigit():
            candidate = head
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return SCOPE_UNKNOWN
    if address.version == 4:
        if address.is_loopback:
            return SCOPE_LOOPBACK
        if address.is_link_local:
            return SCOPE_LINK_LOCAL
        if address.is_multicast:
            return SCOPE_MULTICAST
        if address.is_unspecified:
            return SCOPE_UNSPECIFIED
        for network, scope in _V4_NETWORKS:
            if address in network:
                return scope
        return SCOPE_PUBLIC
    if address.is_loopback:
        return SCOPE_LOOPBACK
    if address.is_link_local:
        return SCOPE_LINK_LOCAL
    if address.is_multicast:
        return SCOPE_MULTICAST
    if address.is_unspecified:
        return SCOPE_UNSPECIFIED
    for network, scope in _V6_NETWORKS:
        if address in network:
            return scope
    return SCOPE_PUBLIC


def is_public_address(value: Any) -> bool:
    return classify_address_scope(value) == SCOPE_PUBLIC


def parse_filter_time(value: Any, *, field: str) -> str | None:
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise MemoryValidationError(
            f"{field} must be an ISO-8601 timestamp",
            code="memory_invalid_filter",
            details={"field": field, "value": text},
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def normalize_timestamp(value: Any) -> str | None:
    """Best-effort UTC normalization for stored timestamp fields."""
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.fromisoformat(text + "T00:00:00+00:00")
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _as_list(value: Any) -> list[Any] | None:
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        return list(value)
    text = str(value).strip()
    if not text:
        return None
    return [item.strip() for item in text.split(",") if item.strip()]


def _strings(value: Any, field: str, *, limit: int = 64) -> list[str] | None:
    items = _as_list(value)
    if items is None:
        return None
    result: list[str] = []
    for item in items:
        text = str(item).strip()
        if not text:
            continue
        if len(text) > 256:
            raise MemoryValidationError(
                f"{field} values must be <= 256 characters",
                code="memory_invalid_filter",
                details={"field": field},
            )
        if text.casefold() not in {r.casefold() for r in result}:
            result.append(text)
    if len(result) > limit:
        raise MemoryValidationError(
            f"{field} exceeds {limit} values",
            code="memory_invalid_filter",
            details={"field": field, "max_items": limit},
        )
    return result or None


def _pids(value: Any, field: str) -> list[int] | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise MemoryValidationError(
            f"{field} must be integer PID(s)", code="memory_invalid_filter"
        )
    if isinstance(value, int):
        raw: list[Any] = [value]
    elif isinstance(value, str):
        raw = [item.strip() for item in value.split(",") if item.strip()]
    elif isinstance(value, (list, tuple, set)):
        raw = list(value)
    else:
        raise MemoryValidationError(
            f"{field} must be integer PID(s)", code="memory_invalid_filter"
        )
    if len(raw) > _MAX_PIDS:
        raise MemoryValidationError(
            f"{field} exceeds {_MAX_PIDS} PIDs",
            code="memory_invalid_filter",
            details={"field": field, "max_items": _MAX_PIDS},
        )
    result: list[int] = []
    for item in raw:
        if isinstance(item, bool):
            raise MemoryValidationError(
                f"{field} contains a boolean", code="memory_invalid_filter"
            )
        try:
            pid = int(item)
        except (TypeError, ValueError) as exc:
            raise MemoryValidationError(
                f"{field} contains a non-integer PID", code="memory_invalid_filter"
            ) from exc
        if pid < 0:
            raise MemoryValidationError(
                f"{field} contains a negative PID", code="memory_invalid_filter"
            )
        result.append(pid)
    if not result:
        return None
    return sorted(set(result))


def _port(value: Any, field: str) -> int | None:
    if value is None or str(value).strip() == "":
        return None
    if isinstance(value, bool):
        raise MemoryValidationError(
            f"{field} must be a port number", code="memory_invalid_filter"
        )
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise MemoryValidationError(
            f"{field} must be a port number", code="memory_invalid_filter"
        ) from exc
    if number < _PORT_MIN or number > _PORT_MAX:
        raise MemoryValidationError(
            f"{field} must be between {_PORT_MIN} and {_PORT_MAX}",
            code="memory_invalid_filter",
        )
    return number


def _scope(value: Any, field: str) -> str | None:
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip().lower()
    aliases = {
        "link-local": SCOPE_LINK_LOCAL,
        "linklocal": SCOPE_LINK_LOCAL,
        "shared": SCOPE_SHARED,
        "cgnat": SCOPE_SHARED,
        "doc": SCOPE_DOCUMENTATION,
    }
    text = aliases.get(text, text)
    if text not in ADDRESS_SCOPES:
        raise MemoryValidationError(
            f"{field} must be one of {list(ADDRESS_SCOPES)}",
            code="memory_invalid_filter",
            details={"field": field, "allowed": list(ADDRESS_SCOPES)},
        )
    return text


def _unknown_keys(raw: dict[str, Any], allowed: set[str]) -> list[str]:
    return sorted(
        key for key, value in raw.items() if key not in allowed and value not in (None, "", [], {})
    )


_PROCESS_KEYS = {
    "pid",
    "pids",
    "process_name",
    "process",
    "process_names",
    "processes",
    "query",
    "q",
    "created_from",
    "created_to",
    "time_from",
    "time_to",
    "exited",
    "sort",
    "sort_dir",
    "plugin_id",
}

_NETWORK_KEYS = {
    "pid",
    "pids",
    "process_name",
    "process",
    "process_names",
    "processes",
    "owner",
    "owners",
    "proto",
    "protocol",
    "protocols",
    "state",
    "states",
    "exclude_state",
    "excluded_states",
    "local_addr",
    "foreign_addr",
    "remote_addr",
    "local_port",
    "foreign_port",
    "remote_port",
    "time_from",
    "time_to",
    "created_from",
    "created_to",
    "address_scope",
    "remote_address_scope",
    "local_address_scope",
    "query",
    "q",
    "sort",
    "sort_dir",
}


def normalize_process_filters(raw: Any) -> dict[str, Any]:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise MemoryValidationError(
            "process filters must be an object", code="memory_invalid_filter"
        )
    unknown = _unknown_keys(raw, _PROCESS_KEYS)
    if unknown:
        raise MemoryValidationError(
            "unsupported process filter keys: " + ", ".join(unknown),
            code="memory_invalid_filter",
            details={"unknown": unknown},
        )
    pids_raw = raw.get("pids")
    if raw.get("pid") is not None and pids_raw is None:
        pids_raw = [raw["pid"]]
    pids = _pids(pids_raw, "pids")
    names = raw.get("process_names") or raw.get("processes") or raw.get("process_name") or raw.get("process")
    query = raw.get("query") if raw.get("query") is not None else raw.get("q")
    query_text = str(query).strip() if query is not None else ""
    if len(query_text) > 256:
        raise MemoryValidationError(
            "query exceeds 256 characters", code="memory_query_too_long"
        )
    time_from = normalize_filter_time_or_none(raw.get("created_from") or raw.get("time_from"))
    time_to = normalize_filter_time_or_none(raw.get("created_to") or raw.get("time_to"))
    exited = raw.get("exited")
    if exited is not None and not isinstance(exited, bool):
        raise MemoryValidationError(
            "exited must be a boolean", code="memory_invalid_filter"
        )
    return {
        "pids": pids,
        "process_names": _strings(names, "process_names"),
        "query": query_text or None,
        "time_from": time_from,
        "time_to": time_to,
        "exited": exited,
        "sort": str(raw.get("sort")) if raw.get("sort") else None,
        "sort_dir": str(raw.get("sort_dir")) if raw.get("sort_dir") else None,
        "plugin_id": raw.get("plugin_id"),
    }


def normalize_filter_time_or_none(value: Any) -> str | None:
    try:
        return parse_filter_time(value, field="time")
    except MemoryValidationError:
        return None


def normalize_network_filters(raw: Any) -> dict[str, Any]:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise MemoryValidationError(
            "network filters must be an object", code="memory_invalid_filter"
        )
    unknown = _unknown_keys(raw, _NETWORK_KEYS)
    if unknown:
        raise MemoryValidationError(
            "unsupported network filter keys: " + ", ".join(unknown),
            code="memory_invalid_filter",
            details={"unknown": unknown},
        )
    pids_raw = raw.get("pids")
    if raw.get("pid") is not None and pids_raw is None:
        pids_raw = [raw["pid"]]
    pids = _pids(pids_raw, "pids")
    owner_values = raw.get("owners") or raw.get("owner") or raw.get("process_names") or raw.get("processes") or raw.get("process_name") or raw.get("process")
    prots = raw.get("protocols") or raw.get("proto") or raw.get("protocol")
    states = raw.get("states") or raw.get("state")
    excluded = raw.get("excluded_states") or raw.get("exclude_state")
    local_port = _port(raw.get("local_port"), "local_port")
    foreign_port = _port(raw.get("foreign_port") if raw.get("foreign_port") is not None else raw.get("remote_port"), "foreign_port")
    time_from = parse_filter_time(raw.get("time_from") or raw.get("created_from"), field="time_from")
    time_to = parse_filter_time(raw.get("time_to") or raw.get("created_to"), field="time_to")
    if time_from and time_to and time_from > time_to:
        raise MemoryValidationError(
            "time_from must be before time_to", code="memory_invalid_filter"
        )
    remote_scope = _scope(
        raw.get("remote_address_scope")
        if raw.get("remote_address_scope") is not None
        else raw.get("address_scope"),
        "address_scope",
    )
    local_scope = _scope(raw.get("local_address_scope"), "local_address_scope")
    local_addr = raw.get("local_addr")
    foreign_addr = raw.get("foreign_addr") if raw.get("foreign_addr") is not None else raw.get("remote_addr")
    query = raw.get("query") if raw.get("query") is not None else raw.get("q")
    query_text = str(query).strip() if query is not None else ""
    if len(query_text) > 256:
        raise MemoryValidationError(
            "query exceeds 256 characters", code="memory_query_too_long"
        )
    return {
        "pids": pids,
        "owners": _strings(owner_values, "owners"),
        "protocols": _strings(prots, "protocols"),
        "states": _strings(states, "states"),
        "excluded_states": _strings(excluded, "excluded_states"),
        "local_addr": str(local_addr).strip() if local_addr not in (None, "") else None,
        "foreign_addr": str(foreign_addr).strip() if foreign_addr not in (None, "") else None,
        "local_port": local_port,
        "foreign_port": foreign_port,
        "time_from": time_from,
        "time_to": time_to,
        "address_scope": remote_scope,
        "local_address_scope": local_scope,
        "query": query_text or None,
        "sort": str(raw.get("sort")) if raw.get("sort") else None,
        "sort_dir": str(raw.get("sort_dir")) if raw.get("sort_dir") else None,
    }


def filter_is_empty(normalized: dict[str, Any]) -> bool:
    for key, value in normalized.items():
        if key in {"sort", "sort_dir", "plugin_id"}:
            continue
        if value not in (None, [], ""):
            return False
    return True
