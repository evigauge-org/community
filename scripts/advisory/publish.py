"""Publish-on-approval: the human-in-the-loop gate.

A maintainer approves a proposal by adding the `approved` label. This script then:
  1. Confirms the approver is a maintainer (team membership) — a non-maintainer label is ignored.
  2. Re-fetches the advisory from its authoritative source by id — the issue body is NEVER trusted,
     so a tampered proposal cannot inject content into the published post.
  3. Publishes the re-rendered advisory to the Security Advisories feed, then marks the issue
     `published` and closes it.

Items that cannot be re-fetched (e.g. a non-CVE frontier-AI discovery) are not auto-published; a
maintainer posts those by hand with the advisory discussion template.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

from .format import render_body, render_title

_TITLE_RE = re.compile(r"\[Advisory\]\s+(\S+)\s+[—-]")
_BODY_RE = re.compile(r"<!--\s*advisory:\s*(\S+)")


def extract_advisory_id(issue: dict) -> str | None:
    # Prefer the machine-readable marker in the body — it is written by the scanner and far less
    # likely to be edited than the human-readable title.
    m = _BODY_RE.search(issue.get("body", "") or "")
    if m:
        return m.group(1)
    m = _TITLE_RE.search(issue.get("title", ""))
    return m.group(1) if m else None


def is_maintainer(http, token: str, repo: str, user: str) -> bool:
    """True iff `user` has write-level access to `repo` (admin / maintain / write collaborator).

    `evigauge-org` is a GitHub User account (no teams), so a maintainer is a repo collaborator, not
    an org-team member. A 404 means 'no such collaborator' → False. Any OTHER error (5xx, network)
    is re-raised so the Action fails loudly and the approval can be re-run, rather than silently
    eating a real maintainer's approval.
    """
    url = f"https://api.github.com/repos/{repo}/collaborators/{user}/permission"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    try:
        data = http("GET", url, headers=headers)
    except Exception as e:  # noqa: BLE001
        if getattr(e, "code", None) == 404:
            return False
        raise
    perm = (data or {}).get("permission")
    role = (data or {}).get("role_name")
    return perm in {"admin", "write", "maintain"} or role in {"admin", "maintain", "write"}


def publish_approved(issue: dict, cfg, publisher, fetch_by_id, token: str, http,
                     *, actor_is_maintainer: bool) -> dict:
    """Core HITL publish step. Returns {published: bool, ...}. Posts nothing unless both the
    maintainer check and the source re-fetch succeed."""
    if not actor_is_maintainer:
        return {"published": False, "reason": "not-maintainer"}

    # Idempotency: never post twice for the same proposal (re-applying `approved`, or a replayed
    # event, must not create a duplicate Discussion in a public feed).
    label_names = {l.get("name") for l in (issue.get("labels") or [])}
    if "published" in label_names or issue.get("state") == "closed":
        return {"published": False, "reason": "already-published"}

    advisory_id = extract_advisory_id(issue)
    if not advisory_id:
        return {"published": False, "reason": "no-id"}

    advisory = fetch_by_id(advisory_id, token, http)
    if advisory is None:
        # Not resolvable from an authoritative source — never fabricate from the (untrusted) issue.
        return {"published": False, "reason": "unverifiable"}

    result = publisher.publish(render_title(advisory), render_body(advisory))
    return {"published": True, "url": result.get("url"), "number": result.get("number"),
            "id": advisory.id}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Publish an approved advisory proposal to the feed.")
    ap.add_argument("--repo", default=os.environ.get("ADVISORY_REPO", "evigauge-org/community"))
    ap.add_argument("--config", default="config/ai-scope.yml")
    args = ap.parse_args(argv)

    from .config import load_config
    from .github_api import GitHubAPI
    from .publishers import GitHubPublisher
    from .sources import default_http, fetch_by_id

    cfg = load_config(args.config)
    token = os.environ.get("ADVISORY_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""

    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
        event = json.load(fh)
    issue = event["issue"]
    actor = event.get("sender", {}).get("login") or os.environ.get("GITHUB_ACTOR", "")
    label = (event.get("label") or {}).get("name")
    if label != "approved":
        print(f"label '{label}' is not 'approved'; nothing to do")
        return 0

    maintainer = is_maintainer(default_http, token, args.repo, actor)
    api = GitHubAPI(args.repo, token=token)
    category_id = cfg.advisory_category_id or api.find_discussion_category_id(cfg.advisory_category)
    if not category_id:
        print(f"could not resolve advisory category '{cfg.advisory_category}'; create it first")
        return 1
    publisher = GitHubPublisher(api, category_id=category_id)
    res = publish_approved(issue, cfg, publisher, fetch_by_id, token, default_http,
                           actor_is_maintainer=maintainer)
    if res["published"]:
        api.add_labels(issue["number"], ["published"])
        api.remove_label(issue["number"], "approved")   # so re-adding can't re-trigger
        api.close_issue(issue["number"], reason="completed")
        print(f"published {res['id']} -> {res['url']}")
    else:
        print(f"not published: {res['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
