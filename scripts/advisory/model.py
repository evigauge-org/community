"""Normalized advisory model shared by every source and consumer.

`Advisory.id` is the canonical identifier (the CVE id when present, else the GHSA id); dedupe
and state keys on it. `sort_key()` orders advisories for the review queue: KEV-first, then CVSS
descending, with a missing CVSS treated as lowest severity.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Advisory:
    id: str = ""
    source: str = ""                                   # "ghsa" | "kev" | "manual"
    identifiers: dict = field(default_factory=dict)    # {"cve": "...", "ghsa": "..."}
    packages: list = field(default_factory=list)       # [(ecosystem, name, vuln_range), ...]
    cvss: float | None = None
    severity: str = ""
    kev: bool = False
    summary: str = ""
    details: str = ""
    references: list = field(default_factory=list)
    published_at: str = ""

    def sort_key(self) -> tuple:
        # Smaller tuple = higher priority. KEV (0) beats non-KEV (1); within a group, higher CVSS
        # sorts first via negative score; a missing CVSS scores -1 so it lands last.
        score = self.cvss if self.cvss is not None else -1.0
        return (0 if self.kev else 1, -score, self.id)
