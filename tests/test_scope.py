from scripts.advisory.config import load_config
from scripts.advisory.model import Advisory
from scripts.advisory.scope import in_scope

CFG = load_config("config/ai-scope.yml")


def test_package_in_allowlisted_ecosystem_is_in_scope():
    a = Advisory(id="CVE-1", packages=[("pip", "langchain", "< 0.3.1")], summary="x", details="y")
    assert in_scope(a, CFG) is True


def test_unrelated_package_without_keywords_is_out_of_scope():
    a = Advisory(id="CVE-2", packages=[("npm", "some-random-web-lib", "< 1.2")],
                 summary="SQL injection in a web form", details="not AI")
    assert in_scope(a, CFG) is False


def test_kev_non_ai_entry_is_out_of_scope():
    a = Advisory(id="CVE-3", kev=True, packages=[("", "router-firmware", "")],
                 summary="Acme Router OS Command Injection — a network appliance bug", details="")
    assert in_scope(a, CFG) is False


def test_keyword_match_brings_unlisted_package_into_scope():
    a = Advisory(id="CVE-4", packages=[("pip", "obscure-lib", "< 1.0")],
                 summary="Prompt injection bypass", details="")
    assert in_scope(a, CFG) is True


def test_keyword_match_is_case_insensitive():
    a = Advisory(id="CVE-5", packages=[], summary="A flaw in an llm inference server", details="")
    assert in_scope(a, CFG) is True
