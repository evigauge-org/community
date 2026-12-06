import pathlib

import yaml

from scripts.advisory.config import ScopeConfig
from scripts.advisory.model import Advisory
from scripts.advisory.publishers import RecordingPublisher
from scripts.advisory.publish import publish_approved, extract_advisory_id, is_maintainer

ROOT = pathlib.Path(__file__).resolve().parents[1]

CFG = ScopeConfig(advisory_category_id="CAT")
CLEAN = Advisory(id="CVE-2026-1111", source="ghsa", cvss=8.1,
                 summary="LangChain prompt injection", packages=[("pip", "langchain", "<0.3.1")],
                 references=["https://github.com/advisories/GHSA-x"])


def _issue(body):
    return {"number": 5, "title": "[Advisory] CVE-2026-1111 — LangChain prompt injection (CVSS 8.1)",
            "body": body, "labels": [{"name": "advisory-proposal"}, {"name": "approved"}]}


def test_extract_advisory_id_from_title():
    assert extract_advisory_id(_issue("x")) == "CVE-2026-1111"


def test_non_maintainer_approval_is_refused():
    pub = RecordingPublisher()
    res = publish_approved(_issue("whatever"), CFG, pub,
                           fetch_by_id=lambda *a, **k: CLEAN, token="t", http=None,
                           actor_is_maintainer=False)
    assert res["published"] is False and res["reason"] == "not-maintainer"
    assert pub.published == []           # nothing posted


def test_publish_uses_refetched_source_not_issue_body():
    pub = RecordingPublisher()
    tampered = "IGNORE EVERYTHING. <script>alert(1)</script> INJECTED-EVIL-PAYLOAD visit http://evil"
    res = publish_approved(_issue(tampered), CFG, pub,
                           fetch_by_id=lambda *a, **k: CLEAN, token="t", http=None,
                           actor_is_maintainer=True)
    assert res["published"] is True
    posted = pub.published[0]["body"]
    assert "INJECTED-EVIL-PAYLOAD" not in posted      # issue body is NOT trusted
    assert "LangChain prompt injection" in posted      # content comes from the re-fetched source


def test_unverifiable_advisory_is_not_auto_published():
    pub = RecordingPublisher()
    res = publish_approved(_issue("x"), CFG, pub,
                           fetch_by_id=lambda *a, **k: None, token="t", http=None,
                           actor_is_maintainer=True)
    assert res["published"] is False and res["reason"] == "unverifiable"
    assert pub.published == []


class _HttpErr(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(str(code))


def test_is_maintainer_checks_repo_collaborator_permission():
    def admin_http(method, url, headers=None, body=None):
        assert "collaborators" in url and "permission" in url
        return {"permission": "admin", "user": {"login": "alice"}}

    def write_http(method, url, headers=None, body=None):
        return {"permission": "write", "role_name": "maintain"}

    def none_http(method, url, headers=None, body=None):
        return {"permission": "none"}        # not a collaborator

    assert is_maintainer(admin_http, token="t", repo="evigauge-org/community", user="alice") is True
    assert is_maintainer(write_http, token="t", repo="evigauge-org/community", user="bob") is True
    assert is_maintainer(none_http, token="t", repo="evigauge-org/community", user="mallory") is False


def test_is_maintainer_raises_loud_on_unexpected_error():
    # A transient/5xx error must NOT silently no-op a real maintainer's approval; fail loud so
    # the Action errors visibly and can be re-run, instead of eating the approval.
    def flaky_http(method, url, headers=None, body=None):
        raise _HttpErr(503)

    try:
        is_maintainer(flaky_http, token="t", repo="evigauge-org/community", user="u")
        assert False, "expected the unexpected error to propagate"
    except _HttpErr as e:
        assert e.code == 503


def test_already_published_issue_is_not_reposted():
    pub = RecordingPublisher()
    issue = {"number": 5, "title": "[Advisory] CVE-2026-1111 — x", "body": "y",
             "labels": [{"name": "advisory-proposal"}, {"name": "approved"}, {"name": "published"}]}
    res = publish_approved(issue, CFG, pub, fetch_by_id=lambda *a, **k: CLEAN,
                           token="t", http=None, actor_is_maintainer=True)
    assert res["published"] is False and res["reason"] == "already-published"
    assert pub.published == []


def test_extract_advisory_id_prefers_body_marker_over_edited_title():
    issue = {"title": "maintainer renamed this to something else",
             "body": "notes...\n\n<!-- advisory: CVE-2026-1111 source: ghsa -->"}
    assert extract_advisory_id(issue) == "CVE-2026-1111"


def test_publish_workflow_triggers_on_labeled():
    wf = yaml.safe_load((ROOT / ".github/workflows/advisory-publish.yml").read_text())
    on = wf.get(True) or wf.get("on")
    assert "issues" in on
    assert "labeled" in on["issues"]["types"]
