import json
import pathlib

from scripts.advisory.sources import fetch_ghsa, fetch_kev, fetch_by_id

FIX = pathlib.Path(__file__).parent / "fixtures"


def _load(name):
    return json.loads((FIX / name).read_text())


def make_ghsa_http(page1, page2):
    """Fake http: returns page1 on the first (no-cursor) call, page2 when 'after' is set."""
    calls = {"n": 0}

    def http(method, url, headers=None, body=None):
        assert method == "POST"
        after = (body or {}).get("variables", {}).get("after")
        calls["n"] += 1
        return page1 if after is None else page2

    http.calls = calls
    return http


def test_fetch_ghsa_paginates_all_pages():
    http = make_ghsa_http(_load("ghsa_page1.json"), _load("ghsa_page2.json"))
    advisories = fetch_ghsa(token="t", http=http)
    assert http.calls["n"] == 2                      # followed hasNextPage
    ids = [a.id for a in advisories]
    assert ids == ["CVE-2026-1111", "GHSA-dddd-eeee-ffff"]  # CVE preferred as canonical id
    first = advisories[0]
    assert first.cvss == 8.1
    assert first.packages == [("pip", "langchain", "< 0.3.1")]
    assert first.source == "ghsa"


def test_fetch_ghsa_null_cvss_becomes_none():
    http = make_ghsa_http(_load("ghsa_page1.json"), _load("ghsa_page2.json"))
    advisories = fetch_ghsa(token="t", http=http)
    assert advisories[1].cvss is None               # null score must not crash or coerce to 0


def test_fetch_kev_marks_kev_and_keys_on_cve():
    kev = _load("kev.json")

    def http(method, url, headers=None, body=None):
        assert method == "GET"
        return kev

    advisories = fetch_kev(http=http)
    by_id = {a.id: a for a in advisories}
    assert by_id["CVE-2026-1111"].kev is True
    assert by_id["CVE-2026-1111"].source == "kev"
    assert "router-firmware" in by_id["CVE-2026-2222"].summary or \
           "router" in str(by_id["CVE-2026-2222"].packages)


def test_fetch_by_id_found_and_missing():
    page = _load("ghsa_page1.json")
    empty = {"data": {"securityAdvisories": {"nodes": [], "pageInfo": {"hasNextPage": False, "endCursor": None}}}}

    def http_found(method, url, headers=None, body=None):
        return page

    def http_missing(method, url, headers=None, body=None):
        return empty

    adv = fetch_by_id("CVE-2026-1111", token="t", http=http_found)
    assert adv is not None and adv.id == "CVE-2026-1111"
    assert fetch_by_id("CVE-2026-0000", token="t", http=http_missing) is None
