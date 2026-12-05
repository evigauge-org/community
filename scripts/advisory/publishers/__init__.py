"""Publisher seam: where advisories become GitHub issues/discussions.

`GitHubPublisher` hits the real API; `RecordingPublisher` records calls and touches no network, so
scans and the publish workflow can run `--dry-run` and tests can assert on intent. The scan/publish
scripts pick the publisher by a `--dry-run` flag — the live repo is never written to by accident.
"""
from __future__ import annotations


class RecordingPublisher:
    def __init__(self):
        self.proposals: list[dict] = []
        self.published: list[dict] = []

    def open_proposal(self, title: str, body: str, labels: list[str]) -> dict:
        self.proposals.append({"title": title, "body": body, "labels": labels})
        return {"number": len(self.proposals), "dry_run": True}

    def publish(self, title: str, body: str) -> dict:
        self.published.append({"title": title, "body": body})
        return {"url": "dry-run", "number": len(self.published), "dry_run": True}


class GitHubPublisher:
    def __init__(self, api, category_id: str):
        self.api = api
        self.category_id = category_id

    def open_proposal(self, title: str, body: str, labels: list[str]) -> dict:
        return self.api.create_issue(title, body, labels)

    def publish(self, title: str, body: str) -> dict:
        return self.api.create_discussion(self.category_id, title, body)
