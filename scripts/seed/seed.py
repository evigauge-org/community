"""Seed the forum with starter discussions so it launches alive, not as a ghost town.

Run once at go-live after the Discussion categories exist. The category node IDs are captured then
and passed in; `--dry-run` prints what would be posted without touching the repo.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys


def load_manifest(path: str) -> list:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def run_seed(manifest: list, seed_dir: str, category_ids: dict, poster) -> list:
    """Post each manifest item via `poster(category_id, title, body) -> dict`.

    Raises KeyError if an item names a category not present in `category_ids` — better to fail loud
    at go-live than to silently drop a seed post.
    """
    base = pathlib.Path(seed_dir)
    posted = []
    for item in manifest:
        category_id = category_ids[item["category"]]
        body = (base / item["file"]).read_text(encoding="utf-8")
        res = poster(category_id, item["title"], body)
        posted.append({"title": item["title"], "category": item["category"],
                       "pin": item.get("pin", False), "result": res})
    return posted


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Seed starter discussions.")
    ap.add_argument("--repo", default=os.environ.get("ADVISORY_REPO", "evigauge-org/community"))
    ap.add_argument("--seed-dir", default="seed")
    ap.add_argument("--category-ids", help="JSON map of category name -> node id (optional; "
                                           "resolved from the repo by name when omitted)")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    manifest = load_manifest(str(pathlib.Path(args.seed_dir) / "manifest.json"))

    if args.dry_run:
        def poster(category_id, title, body):
            print(f"[dry-run] {category_id}  {title}  ({len(body)} chars)")
            return {"url": "dry-run"}
        run_seed(manifest, args.seed_dir, {i["category"]: "DRY" for i in manifest}, poster)
        return 0

    token = os.environ.get("ADVISORY_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    from scripts.advisory.github_api import GitHubAPI
    api = GitHubAPI(args.repo, token=token)

    # Resolve each manifest category to its node id by name (unless explicitly supplied).
    if args.category_ids:
        category_ids = json.loads(args.category_ids)
    else:
        category_ids = {}
        for name in {item["category"] for item in manifest}:
            cid = api.find_discussion_category_id(name)
            if not cid:
                sys.exit(f"category '{name}' not found — create it in the Discussions UI first")
            category_ids[name] = cid

    def poster(category_id, title, body):
        return api.create_discussion(category_id, title, body)

    posted = run_seed(manifest, args.seed_dir, category_ids, poster)
    for p in posted:
        print(f"posted: {p['title']} -> {p['result'].get('url')}")
    print("Note: pin the posts marked pin=true in the Discussions UI (no pin API).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
