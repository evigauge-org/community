import json

from scripts.advisory.config import load_config
from scripts.advisory.model import Advisory
from scripts.advisory.select import dedupe, order_and_cap, select_new
from scripts.advisory.state import load_seen, save_seen

CFG = load_config("config/ai-scope.yml")


def test_dedupe_merges_same_cve_across_sources():
    ghsa = Advisory(id="CVE-2026-1111", source="ghsa", cvss=8.1, kev=False,
                    summary="LangChain prompt injection", packages=[("pip", "langchain", "< 0.3.1")],
                    references=["https://github.com/advisories/GHSA-x"])
    kev = Advisory(id="CVE-2026-1111", source="kev", cvss=None, kev=True,
                   summary="LangChain Prompt Injection Vulnerability",
                   references=["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"])
    merged = dedupe([ghsa, kev])
    assert len(merged) == 1
    m = merged[0]
    assert m.kev is True                 # KEV status preserved
    assert m.cvss == 8.1                  # richer GHSA score kept
    assert m.packages == [("pip", "langchain", "< 0.3.1")]
    assert len(m.references) == 2         # references unioned


def test_order_and_cap_prefers_kev_then_cvss_and_limits():
    advs = [
        Advisory(id="A", kev=False, cvss=9.8),
        Advisory(id="B", kev=True, cvss=4.0),
        Advisory(id="C", kev=False, cvss=7.0),
    ]
    out = order_and_cap(advs, cap=2)
    assert [a.id for a in out] == ["B", "A"]   # KEV first, then highest CVSS; capped to 2


def test_select_new_drops_seen_and_out_of_scope():
    in_ai = Advisory(id="CVE-NEW", packages=[("pip", "langchain", "<1")], summary="prompt injection")
    seen_one = Advisory(id="CVE-SEEN", packages=[("pip", "vllm", "<1")], summary="LLM crash")
    off_topic = Advisory(id="CVE-OFF", packages=[("npm", "leftpad", "<1")], summary="string bug")
    selected = select_new([in_ai, seen_one, off_topic], seen={"CVE-SEEN"}, cfg=CFG)
    assert [a.id for a in selected] == ["CVE-NEW"]


def test_state_roundtrip(tmp_path):
    p = tmp_path / "seen.json"
    save_seen(str(p), {"CVE-2", "CVE-1"})
    assert json.loads(p.read_text()) == ["CVE-1", "CVE-2"]   # sorted, stable
    assert load_seen(str(p)) == {"CVE-1", "CVE-2"}


def test_load_seen_missing_file_is_empty(tmp_path):
    assert load_seen(str(tmp_path / "nope.json")) == set()
