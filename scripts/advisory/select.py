"""Selection pipeline: dedupe across sources, filter to scope, drop already-seen, order, cap.

Dedupe keys on `Advisory.id` (CVE-preferred canonical id), so the same CVE arriving from both GHSA
and KEV collapses into one advisory that carries the KEV flag and the richer GHSA data — the feed
never shows a duplicate and never loses the known-exploited signal.
"""
from __future__ import annotations

from .config import ScopeConfig
from .model import Advisory
from .scope import in_scope


def _merge(a: Advisory, b: Advisory) -> Advisory:
    # Prefer the GHSA record as the base (richer packages/summary/cvss); fall back to `a`.
    base, other = (a, b) if a.source == "ghsa" or b.source != "ghsa" else (b, a)
    refs = list(base.references)
    for r in other.references:
        if r not in refs:
            refs.append(r)
    idents = dict(other.identifiers)
    idents.update(base.identifiers)
    return Advisory(
        id=base.id,
        source=base.source,
        identifiers=idents,
        packages=base.packages or other.packages,
        cvss=base.cvss if base.cvss is not None else other.cvss,
        severity=base.severity or other.severity,
        kev=base.kev or other.kev,
        summary=base.summary or other.summary,
        details=base.details or other.details,
        references=refs,
        published_at=base.published_at or other.published_at,
    )


def dedupe(advisories: list[Advisory]) -> list[Advisory]:
    by_id: dict[str, Advisory] = {}
    for a in advisories:
        if not a.id:
            continue
        by_id[a.id] = _merge(by_id[a.id], a) if a.id in by_id else a
    return list(by_id.values())


def order_and_cap(advisories: list[Advisory], cap: int) -> list[Advisory]:
    return sorted(advisories, key=lambda a: a.sort_key())[: max(0, cap)]


def select_new(advisories: list[Advisory], seen: set[str], cfg: ScopeConfig) -> list[Advisory]:
    """Full pipeline → the advisories to propose this run."""
    scoped = [a for a in dedupe(advisories) if in_scope(a, cfg) and a.id not in seen]
    return order_and_cap(scoped, cfg.per_run_cap)
