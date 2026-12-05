from scripts.advisory.model import Advisory
from scripts.advisory.format import render_title, render_body, FUNNEL_MARKER

FULL = Advisory(
    id="CVE-2026-1111", source="ghsa", cvss=8.1, kev=True, severity="HIGH",
    summary="LangChain prompt injection lets attackers exfiltrate data",
    details="A crafted document can override system instructions.",
    packages=[("pip", "langchain", "< 0.3.1")],
    references=["https://github.com/advisories/GHSA-x", "https://nvd.nist.gov/vuln/detail/CVE-2026-1111"],
)
NOSCORE = Advisory(id="GHSA-y", source="ghsa", cvss=None, kev=False, severity="MODERATE",
                   summary="Something", details="", packages=[("npm", "langchain", "< 1")])


def test_title_includes_id_summary_and_kev_marker():
    t = render_title(FULL)
    assert "CVE-2026-1111" in t
    assert "LangChain prompt injection" in t
    assert "KEV" in t                       # urgency surfaced in the title


def test_body_lists_packages_severity_and_references():
    b = render_body(FULL)
    assert "pip:langchain" in b and "< 0.3.1" in b
    assert "8.1" in b
    assert "https://nvd.nist.gov/vuln/detail/CVE-2026-1111" in b


def test_body_marks_kev_urgency():
    assert "Known exploited" in render_body(FULL)
    assert "Known exploited" not in render_body(NOSCORE)


def test_body_has_exactly_one_evigauge_funnel_line():
    b = render_body(FULL)
    assert b.count(FUNNEL_MARKER) == 1      # minimal, non-spammy funnel


def test_null_cvss_renders_without_the_word_none():
    b = render_body(NOSCORE)
    assert "None" not in b
    assert "n/a" in b.lower() or "unscored" in b.lower()
