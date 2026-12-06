from scripts.advisory.config import load_config
from scripts.advisory.model import Advisory


def test_load_config_parses_scope_and_thresholds():
    cfg = load_config("config/ai-scope.yml")
    assert "langchain" in cfg.packages("pip")
    assert cfg.per_run_cap == 15 and cfg.expiry_days == 14
    assert cfg.advisory_category == "Security Advisories"
    assert cfg.sources["ghsa"] is True


def test_advisory_sort_key_prefers_kev_then_cvss():
    a = Advisory(id="GHSA-x", kev=True, cvss=4.0)
    b = Advisory(id="GHSA-y", kev=False, cvss=9.8)
    assert a.sort_key() < b.sort_key()  # KEV outranks higher CVSS


def test_advisory_null_cvss_sorts_last_within_group():
    high = Advisory(id="A", kev=False, cvss=9.0)
    null = Advisory(id="B", kev=False, cvss=None)
    assert high.sort_key() < null.sort_key()
