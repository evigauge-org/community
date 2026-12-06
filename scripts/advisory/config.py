"""Loads config/ai-scope.yml into a ScopeConfig. This is the single source of truth for scope
and thresholds; scripts read it rather than hardcoding package lists or caps."""
from __future__ import annotations

from dataclasses import dataclass, field

import yaml


@dataclass
class ScopeConfig:
    ecosystems: dict = field(default_factory=dict)   # {"pip": [names], "npm": [...], ...}
    keywords: list = field(default_factory=list)
    per_run_cap: int = 15
    expiry_days: int = 14
    advisory_category: str = "Security Advisories"   # resolved to a node id at publish time
    advisory_category_id: str = ""                   # optional explicit DIC_ id override
    sources: dict = field(default_factory=dict)      # {"ghsa": bool, "kev": bool}

    def packages(self, ecosystem: str) -> list:
        return list(self.ecosystems.get(ecosystem, []))


def load_config(path: str) -> ScopeConfig:
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    return ScopeConfig(
        ecosystems={k: list(v or []) for k, v in (raw.get("ecosystems") or {}).items()},
        keywords=list(raw.get("keywords") or []),
        per_run_cap=int(raw.get("per_run_cap", 15)),
        expiry_days=int(raw.get("expiry_days", 14)),
        advisory_category=str(raw.get("advisory_category", "Security Advisories")),
        advisory_category_id=str(raw.get("advisory_category_id", "")),
        sources=dict(raw.get("sources") or {}),
    )
