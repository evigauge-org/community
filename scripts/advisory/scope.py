"""AI-and-adjacent scope filter.

An advisory is in scope if ANY affected package is an allowlisted name in its ecosystem, OR ANY
scope keyword appears (case-insensitive) in its summary or details. This is deliberately a little
generous on keywords (recall over precision) because a maintainer reviews every proposal before it
is published — the filter decides what reaches the review queue, not what gets posted.
"""
from __future__ import annotations

import re
from functools import lru_cache

from .config import ScopeConfig
from .model import Advisory


@lru_cache(maxsize=512)
def _kw_pattern(keyword: str):
    # Whole-word, case-insensitive. Word boundaries stop 'RAG' matching inside 'storage' and
    # 'LLM'/'MCP' matching inside unrelated tokens — the live KEV feed flooded without this.
    return re.compile(r"\b" + re.escape(keyword.lower()) + r"\b")


def in_scope(advisory: Advisory, cfg: ScopeConfig) -> bool:
    all_names = {n.lower() for names in cfg.ecosystems.values() for n in names}
    for ecosystem, name, _range in advisory.packages:
        if not name:
            continue
        if ecosystem:
            if name.lower() in {n.lower() for n in cfg.packages(ecosystem)}:
                return True
        # KEV (and other) entries arrive with no ecosystem; match the product name against the
        # full allowlist so a known-exploited AI package is caught even without a keyword.
        elif name.lower() in all_names:
            return True
    haystack = f"{advisory.summary}\n{advisory.details}".lower()
    return any(_kw_pattern(kw).search(haystack) for kw in cfg.keywords)
