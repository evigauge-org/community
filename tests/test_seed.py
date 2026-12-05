import json
import pathlib

from scripts.seed.seed import load_manifest, run_seed

ROOT = pathlib.Path(__file__).resolve().parents[1]
SEED = ROOT / "seed"


def test_manifest_and_files_are_consistent():
    manifest = load_manifest(str(SEED / "manifest.json"))
    md_files = {p.name for p in SEED.glob("*.md")}
    referenced = {item["file"] for item in manifest}
    assert md_files == referenced            # every seed file is posted, none orphaned
    for item in manifest:
        assert item["title"] and item["category"]
        assert (SEED / item["file"]).read_text().strip()   # non-empty content


def test_run_seed_dry_run_posts_one_per_item():
    manifest = load_manifest(str(SEED / "manifest.json"))
    posted = []

    def poster(category_id, title, body):
        posted.append({"category_id": category_id, "title": title, "body": body})
        return {"url": "dry-run", "number": len(posted)}

    category_ids = {"Announcements": "C1", "Security Advisories": "C2",
                    "Resources & Tools": "C3", "AI Security": "C4"}
    result = run_seed(manifest, str(SEED), category_ids, poster)
    assert len(posted) == len(manifest)
    # body is the file content, category resolved from the name map
    welcome = next(p for p in posted if p["title"].startswith("👋"))
    assert welcome["category_id"] == "C1"
    assert "Welcome to the" in welcome["body"]
    assert len(result) == len(manifest)


def test_run_seed_errors_on_unknown_category():
    manifest = [{"file": "announcements-welcome.md", "title": "x", "category": "Nope"}]
    try:
        run_seed(manifest, str(SEED), {"Announcements": "C1"}, lambda *a: None)
        assert False, "expected KeyError for unmapped category"
    except KeyError:
        pass
