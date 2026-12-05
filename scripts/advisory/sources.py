"""Advisory sources: GitHub Advisory Database (GraphQL) and the CISA KEV catalog.

Every fetch takes an injected `http` callable so the network is mockable in tests:

    http(method: str, url: str, headers: dict | None = None, body: dict | None = None) -> dict

It returns the parsed JSON body as a dict. `default_http` (bottom of file) is the real
urllib-backed implementation used by the workflows.
"""
from __future__ import annotations

import json
import urllib.request

from .model import Advisory

GRAPHQL_URL = "https://api.github.com/graphql"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

_NODE_FIELDS = """
  ghsaId
  summary
  description
  severity
  cvss { score }
  publishedAt
  identifiers { type value }
  references { url }
  vulnerabilities(first: 50) {
    nodes { package { ecosystem name } vulnerableVersionRange }
  }
"""

_LIST_QUERY = """
query($after: String) {
  securityAdvisories(first: 100, after: $after, orderBy: {field: PUBLISHED_AT, direction: DESC}) {
    nodes { %s }
    pageInfo { hasNextPage endCursor }
  }
}
""" % _NODE_FIELDS

_BY_CVE_QUERY = """
query($cve: String!) {
  securityAdvisories(first: 1, identifier: {type: CVE, value: $cve}) {
    nodes { %s }
    pageInfo { hasNextPage endCursor }
  }
}
""" % _NODE_FIELDS

_BY_GHSA_QUERY = """
query($ghsa: String!) {
  securityAdvisory(ghsaId: $ghsa) { %s }
}
""" % _NODE_FIELDS


def _cvss_score(node: dict) -> float | None:
    cvss = node.get("cvss") or {}
    score = cvss.get("score")
    # GHSA reports null (unscored) or sometimes 0.0 for unscored; treat both as "no score"
    # so they sort last rather than above a real low-severity advisory.
    if score is None or score == 0:
        return None
    return float(score)


def _advisory_from_ghsa_node(node: dict) -> Advisory:
    idents = {i["type"].lower(): i["value"] for i in (node.get("identifiers") or [])}
    cve = idents.get("cve")
    ghsa = node.get("ghsaId") or idents.get("ghsa")
    packages = []
    for v in ((node.get("vulnerabilities") or {}).get("nodes") or []):
        pkg = v.get("package") or {}
        packages.append(
            (str(pkg.get("ecosystem", "")).lower(), pkg.get("name", ""), v.get("vulnerableVersionRange", ""))
        )
    return Advisory(
        id=cve or ghsa or "",
        source="ghsa",
        identifiers={k: val for k, val in (("cve", cve), ("ghsa", ghsa)) if val},
        packages=packages,
        cvss=_cvss_score(node),
        severity=str(node.get("severity") or ""),
        kev=False,
        summary=node.get("summary") or "",
        details=node.get("description") or "",
        references=[r.get("url") for r in (node.get("references") or []) if r.get("url")],
        published_at=node.get("publishedAt") or "",
    )


def _ghsa_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}", "Accept": "application/json"}


def fetch_ghsa(token: str, http, *, max_pages: int = 20) -> list[Advisory]:
    """Fetch recent GitHub security advisories, following pagination until hasNextPage is false."""
    out: list[Advisory] = []
    after = None
    for _ in range(max_pages):
        body = {"query": _LIST_QUERY, "variables": {"after": after}}
        data = http("POST", GRAPHQL_URL, headers=_ghsa_headers(token), body=body)
        conn = (((data or {}).get("data") or {}).get("securityAdvisories") or {})
        for node in (conn.get("nodes") or []):
            out.append(_advisory_from_ghsa_node(node))
        page = conn.get("pageInfo") or {}
        if not page.get("hasNextPage"):
            break
        after = page.get("endCursor")
    return out


def fetch_by_id(advisory_id: str, token: str, http) -> Advisory | None:
    """Re-fetch a single advisory by CVE or GHSA id. Returns None if not found.

    Used at publish time to re-validate the identifier a maintainer approved, so a tampered
    proposal body cannot inject attacker-controlled content into the published post.
    """
    aid = (advisory_id or "").strip()
    if aid.upper().startswith("GHSA-"):
        body = {"query": _BY_GHSA_QUERY, "variables": {"ghsa": aid}}
        data = http("POST", GRAPHQL_URL, headers=_ghsa_headers(token), body=body)
        node = ((data or {}).get("data") or {}).get("securityAdvisory")
        return _advisory_from_ghsa_node(node) if node else None
    body = {"query": _BY_CVE_QUERY, "variables": {"cve": aid}}
    data = http("POST", GRAPHQL_URL, headers=_ghsa_headers(token), body=body)
    nodes = ((((data or {}).get("data") or {}).get("securityAdvisories") or {}).get("nodes") or [])
    return _advisory_from_ghsa_node(nodes[0]) if nodes else None


def fetch_kev(http) -> list[Advisory]:
    """Fetch the CISA Known Exploited Vulnerabilities catalog; every entry is kev=True."""
    data = http("GET", KEV_URL)
    out: list[Advisory] = []
    for v in ((data or {}).get("vulnerabilities") or []):
        cve = v.get("cveID") or ""
        vendor = v.get("vendorProject") or ""
        product = v.get("product") or ""
        name = v.get("vulnerabilityName") or ""
        desc = v.get("shortDescription") or ""
        out.append(
            Advisory(
                id=cve,
                source="kev",
                identifiers={"cve": cve} if cve else {},
                packages=[("", product, "")] if product else [],
                cvss=None,
                severity="KEV",
                kev=True,
                summary=f"{name} — {desc}".strip(" —"),
                details=f"{vendor} {product}. Listed in the CISA KEV catalog (added {v.get('dateAdded', '?')}).",
                references=[
                    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                    f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else "",
                ],
                published_at=v.get("dateAdded") or "",
            )
        )
    for a in out:
        a.references = [r for r in a.references if r]
    return out


def default_http(method: str, url: str, headers: dict | None = None, body: dict | None = None) -> dict:
    """Real urllib-backed HTTP client. Raises urllib.error.HTTPError on non-2xx."""
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"User-Agent": "evigauge-community-advisory-bot", "Content-Type": "application/json"}
    hdrs.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 (fixed https hosts)
        return json.loads(resp.read().decode())
