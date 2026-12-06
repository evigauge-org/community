"""Thin GitHub client for the advisory bot: REST for issues, GraphQL for discussions.

Takes an injected `http` callable (same seam as sources.py) so every call is mockable:

    http(method, url, headers=None, body=None) -> dict
"""
from __future__ import annotations

import re

from .sources import default_http

REST = "https://api.github.com"
GRAPHQL = "https://api.github.com/graphql"


class GitHubAPI:
    def __init__(self, repo: str, token: str, http=default_http):
        self.repo = repo                      # "owner/name"
        self.owner, _, self.name = repo.partition("/")
        self.token = token
        self.http = http
        self._repo_id: str | None = None

    def _rest_headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json"}

    def _gql_headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}", "Accept": "application/json"}

    # ---- REST: issues (proposals) ----
    def create_issue(self, title: str, body: str, labels: list[str]) -> dict:
        return self.http("POST", f"{REST}/repos/{self.repo}/issues",
                         headers=self._rest_headers(),
                         body={"title": title, "body": body, "labels": labels})

    def add_labels(self, number: int, labels: list[str]) -> dict:
        return self.http("POST", f"{REST}/repos/{self.repo}/issues/{number}/labels",
                         headers=self._rest_headers(), body={"labels": labels})

    def remove_label(self, number: int, name: str) -> dict:
        return self.http("DELETE", f"{REST}/repos/{self.repo}/issues/{number}/labels/{name}",
                         headers=self._rest_headers())

    def close_issue(self, number: int, reason: str = "not_planned") -> dict:
        return self.http("PATCH", f"{REST}/repos/{self.repo}/issues/{number}",
                         headers=self._rest_headers(),
                         body={"state": "closed", "state_reason": reason})

    def list_open_issues(self, labels: list[str] | None = None) -> list:
        url = f"{REST}/repos/{self.repo}/issues?state=open&per_page=100"
        if labels:
            url += "&labels=" + ",".join(labels)
        return self.http("GET", url, headers=self._rest_headers()) or []

    # ---- GraphQL: discussions (published feed) ----
    def repo_id(self) -> str:
        if self._repo_id:
            return self._repo_id
        q = "query($o:String!,$n:String!){repository(owner:$o,name:$n){id}}"
        data = self.http("POST", GRAPHQL, headers=self._gql_headers(),
                         body={"query": q, "variables": {"o": self.owner, "n": self.name}})
        self._repo_id = (((data or {}).get("data") or {}).get("repository") or {}).get("id")
        return self._repo_id

    def list_discussion_categories(self) -> list:
        q = ("query($o:String!,$n:String!){repository(owner:$o,name:$n){"
             "discussionCategories(first:50){nodes{id name}}}}")
        data = self.http("POST", GRAPHQL, headers=self._gql_headers(),
                         body={"query": q, "variables": {"o": self.owner, "n": self.name}})
        repo = ((data or {}).get("data") or {}).get("repository") or {}
        return (repo.get("discussionCategories") or {}).get("nodes") or []

    def find_discussion_category_id(self, name: str) -> str | None:
        """Resolve a category name to its node id, tolerant of emoji/case/punctuation, so config
        can carry a human name ('Security Advisories') instead of an opaque copied node id."""
        def norm(s: str) -> str:
            return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()
        target = norm(name)
        cats = self.list_discussion_categories()
        for c in cats:                              # exact (normalized) match first
            if norm(c.get("name", "")) == target:
                return c["id"]
        for c in cats:                              # then containment either way
            n = norm(c.get("name", ""))
            if target and (target in n or n in target):
                return c["id"]
        return None

    def create_discussion(self, category_id: str, title: str, body: str) -> dict:
        mutation = (
            "mutation($repositoryId:ID!,$categoryId:ID!,$title:String!,$body:String!){"
            "createDiscussion(input:{repositoryId:$repositoryId,categoryId:$categoryId,"
            "title:$title,body:$body}){discussion{url number}}}"
        )
        variables = {"repositoryId": self.repo_id(), "categoryId": category_id,
                     "title": title, "body": body}
        data = self.http("POST", GRAPHQL, headers=self._gql_headers(),
                         body={"query": mutation, "variables": variables})
        return (((data or {}).get("data") or {}).get("createDiscussion") or {}).get("discussion") or {}
