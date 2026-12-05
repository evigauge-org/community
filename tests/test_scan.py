import datetime as dt
import pathlib

import yaml

from scripts.advisory.config import ScopeConfig
from scripts.advisory.model import Advisory
from scripts.advisory.publishers import RecordingPublisher
from scripts.advisory.scan import run, expire_stale, gather_advisories

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _cfg(cap=15, expiry=14):
    return ScopeConfig(ecosystems={"pip": ["langchain", "vllm"]}, keywords=["prompt injection"],
                       per_run_cap=cap, expiry_days=expiry, advisory_category_id="CAT",
                       sources={"ghsa": True, "kev": True})


def test_run_opens_proposals_and_updates_seen():
    advs = [
        Advisory(id="CVE-A", source="ghsa", packages=[("pip", "langchain", "<1")], summary="prompt injection", cvss=9.0),
        Advisory(id="CVE-B", source="kev", kev=True, packages=[("pip", "vllm", "<1")], summary="LLM rce"),
    ]
    pub = RecordingPublisher()
    seen = set()
    result = run(advs, seen, _cfg(), pub)
    assert sorted(result["opened_ids"]) == ["CVE-A", "CVE-B"]
    assert seen == {"CVE-A", "CVE-B"}
    assert len(pub.proposals) == 2
    # labels carry the proposal + triage + source labels
    labels = pub.proposals[0]["labels"]
    assert "advisory-proposal" in labels and "needs-triage" in labels
    assert any(l.startswith("source:") for l in labels)


def test_run_respects_per_run_cap():
    advs = [Advisory(id=f"CVE-{i}", source="ghsa", packages=[("pip", "langchain", "<1")],
                     summary="prompt injection", cvss=float(i)) for i in range(5)]
    pub = RecordingPublisher()
    run(advs, set(), _cfg(cap=2), pub)
    assert len(pub.proposals) == 2


class FakeAPI:
    def __init__(self):
        self.closed = []

    def close_issue(self, number, reason="not_planned"):
        self.closed.append((number, reason))
        return {}

    def add_labels(self, number, labels):
        self.closed.append((number, "label:" + ",".join(labels)))
        return {}


def test_expire_closes_old_unactioned_proposals_only():
    now = dt.datetime(2026, 12, 20, tzinfo=dt.timezone.utc)
    issues = [
        {"number": 1, "created_at": "2026-12-01T00:00:00Z", "labels": [{"name": "advisory-proposal"}]},  # 19d old -> expire
        {"number": 2, "created_at": "2026-12-18T00:00:00Z", "labels": [{"name": "advisory-proposal"}]},  # 2d old -> keep
        {"number": 3, "created_at": "2026-11-01T00:00:00Z", "labels": [{"name": "advisory-proposal"}, {"name": "approved"}]},  # approved -> keep
    ]
    api = FakeAPI()
    closed = expire_stale(issues, api, _cfg(expiry=14), now=now)
    assert closed == [1]
    assert (1, "not_planned") in api.closed


def test_run_embeds_machine_readable_advisory_marker():
    a = Advisory(id="CVE-A", source="ghsa", packages=[("pip", "langchain", "<1")],
                 summary="prompt injection", cvss=9.0)
    pub = RecordingPublisher()
    run([a], set(), _cfg(), pub)
    assert "<!-- advisory: CVE-A source: ghsa -->" in pub.proposals[0]["body"]


def test_gather_advisories_fails_open_when_one_source_errors():
    def ok_kev(http):
        return [Advisory(id="CVE-KEV", source="kev", kev=True)]

    def broken_ghsa(token, http):
        raise RuntimeError("GHSA 503")

    advs = gather_advisories(_cfg(), token="t", http=None,
                             fetch_ghsa=broken_ghsa, fetch_kev=ok_kev)
    assert [a.id for a in advs] == ["CVE-KEV"]   # GHSA failure did not suppress KEV


def test_scan_workflow_yaml_is_valid_and_scheduled():
    wf = yaml.safe_load((ROOT / ".github/workflows/advisory-scan.yml").read_text())
    assert "schedule" in (wf.get(True) or wf.get("on"))   # PyYAML parses bare `on:` as True
    joined = (ROOT / ".github/workflows/advisory-scan.yml").read_text()
    assert "scripts.advisory.scan" in joined
