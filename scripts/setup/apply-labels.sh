#!/usr/bin/env bash
# Apply the label set in .github/labels.yml to a repo. Usage: apply-labels.sh owner/repo
# Needs a Python with PyYAML and an authenticated gh. Uses the repo venv if present.
set -euo pipefail
REPO="${1:?usage: apply-labels.sh owner/repo}"
PY="python3"; [ -x "./.venv/bin/python" ] && PY="./.venv/bin/python"
"$PY" - "$REPO" <<'PY'
import subprocess, sys, pathlib
try:
    import yaml
except ModuleNotFoundError:
    sys.exit("PyYAML required: pip install pyyaml (or run from the repo .venv)")
repo = sys.argv[1]
labels = yaml.safe_load(pathlib.Path(".github/labels.yml").read_text())
for l in labels:
    base = ["gh", "label", "create", l["name"], "--repo", repo,
            "--color", l["color"], "--description", l.get("description", "")]
    r = subprocess.run(base, capture_output=True, text=True)
    if r.returncode != 0 and "already exists" in (r.stderr + r.stdout):
        subprocess.run(["gh", "label", "edit", l["name"], "--repo", repo,
                        "--color", l["color"], "--description", l.get("description", "")], check=True)
        print("updated:", l["name"])
    elif r.returncode != 0:
        sys.exit(r.stderr or r.stdout)
    else:
        print("created:", l["name"])
PY
