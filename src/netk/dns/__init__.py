"""DNS wire codec, resolver discovery and transport clients."""

from __future__ import annotations

from .client import dns_query
from .codec import Q_TYPES, build_query, dedupe, parse_response
from .resolver import resolver_config, split_endpoint, system_resolvers

__all__ = [
    "dns_query",
    "build_query",
    "parse_response",
    "dedupe",
    "Q_TYPES",
    "resolver_config",
    "system_resolvers",
    "split_endpoint",
]
