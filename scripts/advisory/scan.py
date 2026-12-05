"""Scan entrypoint: fetch advisories, select the new in-scope ones, open proposal issues for
maintainer review, and expire stale proposals. Publishing to the feed happens only after a
maintainer approves (see publish.py) — this script never posts to the Security Advisories feed.

The testable core is `run()` and `expire_stale()` (pure, publisher/api injected). `main()` wires the
real sources, GitHub client, and state file, and honours --dry-run.
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import sys

from .config import load_config
from .format import render_body, render_title
from .model import Advisory
from .select import select_new
from .state import load_seen, save_seen


def _labels_for(a: Advisory) -> list[str]:
    labels = ["advisory-proposal", "needs-triage", f"source:{a.source or 'manual'}"]
    return labels


def _proposal_body(a: Advisory) -> str:
    # Append a machine-readable marker so publish can recover the canonical id even if a maintainer
    # edits the (human-readable) title. The id is only used to RE-FETCH authoritative data.
    return f"{render_body(a)}\n\n<!-- advisory: {a.id} source: {a.source or 'manual'} -->"


def gather_advisories(cfg, token: str, http, *, fetch_ghsa, fetch_kev) -> list[Advisory]:
    """Collect advisories from the enabled sources, failing OPEN: a source that errors is logged
    and skipped so one outage never suppresses the others (hard constraint)."""
    out: list[Advisory] = []
    if cfg.sources.get("ghsa") and token:
        try:
            out += fetch_ghsa(token=token, http=http)
        except Exception as e:  # noqa: BLE001 - fail open per spec
            print(f"[warn] GHSA fetch failed, skipping: {e}", file=sys.stderr)
    if cfg.sources.get("kev"):
        try:
            out += fetch_kev(http=http)
        except Exception as e:  # noqa: BLE001 - fail open per spec
            print(f"[warn] KEV fetch failed, skipping: {e}", file=sys.stderr)
    return out


def run(advisories: list[Advisory], seen: set[str], cfg, publisher) -> dict:
    """Select new in-scope advisories and open a proposal for each via `publisher`.

    Mutates `seen` in place (adds each opened id) so the caller can persist it.
    """
    selected = select_new(advisories, seen, cfg)
    opened_ids: list[str] = []
    for a in selected:
        publisher.open_proposal(render_title(a), _proposal_body(a), _labels_for(a))
        seen.add(a.id)
        opened_ids.append(a.id)
    return {"selected_ids": [a.id for a in selected], "opened_ids": opened_ids}


def _parse_ts(ts: str) -> dt.datetime:
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))


def expire_stale(open_issues: list, api, cfg, now: dt.datetime | None = None) -> list:
    """Close advisory-proposal issues older than cfg.expiry_days that were never actioned.

    'Actioned' = carries an approved/published/rejected label. Returns the closed issue numbers.
    """
    now = now or dt.datetime.now(dt.timezone.utc)
    terminal = {"approved", "published", "rejected", "expired"}
    closed = []
    for issue in open_issues:
        names = {l.get("name") for l in (issue.get("labels") or [])}
        if "advisory-proposal" not in names or names & terminal:
            continue
        age_days = (now - _parse_ts(issue["created_at"])).days
        if age_days >= cfg.expiry_days:
            api.add_labels(issue["number"], ["expired"])
            api.close_issue(issue["number"], reason="not_planned")
            closed.append(issue["number"])
    return closed


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Scan AI-security sources and open advisory proposals.")
    ap.add_argument("--repo", default=os.environ.get("ADVISORY_REPO", "evigauge-org/community"))
    ap.add_argument("--config", default="config/ai-scope.yml")
    ap.add_argument("--state", default="state/seen.json")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    seen = load_seen(args.state)
    token = os.environ.get("ADVISORY_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""

    from .sources import default_http, fetch_ghsa, fetch_kev
    advisories = gather_advisories(cfg, token, default_http,
                                   fetch_ghsa=fetch_ghsa, fetch_kev=fetch_kev)

    if args.dry_run or not token:
        from .publishers import RecordingPublisher
        publisher = RecordingPublisher()
        result = run(advisories, seen, cfg, publisher)
        print(f"[dry-run] would open {len(result['opened_ids'])} proposals: {result['opened_ids']}")
        for p in publisher.proposals:
            print("  -", p["title"])
        return 0

    from .github_api import GitHubAPI
    from .publishers import GitHubPublisher
    api = GitHubAPI(args.repo, token=token)
    publisher = GitHubPublisher(api, category_id=cfg.advisory_category_id)
    result = run(advisories, seen, cfg, publisher)
    expire_stale(api.list_open_issues(["advisory-proposal"]), api, cfg)
    save_seen(args.state, seen)
    print(f"opened {len(result['opened_ids'])} proposals: {result['opened_ids']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
