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


def test_kev_ai_product_without_keyword_is_in_scope():
    # KEV entries carry an empty ecosystem; a known-exploited AI package must still be caught even
    # if its short description has no scope keyword.
    a = Advisory(id="CVE-6", kev=True, packages=[("", "langchain", "")],
                 summary="Acme product remote code execution", details="")
    assert in_scope(a, CFG) is True


def test_kev_non_ai_product_with_empty_ecosystem_stays_out():
    a = Advisory(id="CVE-7", kev=True, packages=[("", "router-firmware", "")],
                 summary="network appliance command injection", details="")
    assert in_scope(a, CFG) is False


def test_substring_false_positives_are_rejected():
    # Regression: 'RAG' must not match inside 'storage'/'coverage', nor 'embedding' inside the
    # non-AI phrase 'Object Linking & Embedding' (OLE). These flooded the live KEV feed.
    for summary in [
        "Cleartext Storage of a Password Vulnerability",
        "Microsoft Windows Storage Link Following Vulnerability",
        "Object Linking & Embedding (OLE) Remote Code Execution",
        "Information Disclosure with insufficient coverage",
    ]:
        a = Advisory(id="X", kev=True, packages=[("", "some-product", "")], summary=summary, details="")
        assert in_scope(a, CFG) is False, summary


def test_acronym_keywords_match_as_whole_words():
    assert in_scope(Advisory(id="Y", summary="A RAG pipeline data exfiltration", details=""), CFG) is True
    assert in_scope(Advisory(id="Z", summary="MCP server tool poisoning", details=""), CFG) is True
