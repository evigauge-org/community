"""AI-and-adjacent scope filter.

An advisory is in scope if ANY affected package is an allowlisted name in its ecosystem, OR ANY
scope keyword appears (case-insensitive) in its summary or details. This is deliberately a little
generous on keywords (recall over precision) because a maintainer reviews every proposal before it
is published — the filter decides what reaches the review queue, not what gets posted.
"""
from __future__ import annotations

from .config import ScopeConfig
from .model import Advisory


def in_scope(advisory: Advisory, cfg: ScopeConfig) -> bool:
    for ecosystem, name, _range in advisory.packages:
        allow = {n.lower() for n in cfg.packages(ecosystem)}
        if name and name.lower() in allow:
            return True
    haystack = f"{advisory.summary}\n{advisory.details}".lower()
    return any(kw.lower() in haystack for kw in cfg.keywords)
