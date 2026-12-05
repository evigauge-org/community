"""Persistent 'seen' state: the set of advisory ids already proposed, so a scan never re-proposes.

Stored as a sorted JSON array at state/seen.json and committed by the scan workflow so state
survives across runs. Keep it an id set — the proposal-expiry lifecycle lives in GitHub issues,
not here."""
from __future__ import annotations

import json
import os


def load_seen(path: str) -> set[str]:
    if not os.path.exists(path):
        return set()
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh) or []
    return set(data)


def save_seen(path: str, ids: set[str]) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sorted(ids), fh, indent=2)
        fh.write("\n")
