#!/usr/bin/env bash
# Apply the label set in .github/labels.yml to a repo. Usage: apply-labels.sh owner/repo
set -euo pipefail
REPO="${1:?usage: apply-labels.sh owner/repo}"
python3 - "$REPO" <<'PY'
import subprocess, sys, yaml, pathlib
repo = sys.argv[1]
labels = yaml.safe_load(pathlib.Path(".github/labels.yml").read_text())
for l in labels:
    # create, or update if it already exists
    base = ["gh", "label", "create", l["name"], "--repo", repo,
            "--color", l["color"], "--description", l.get("description", "")]
    r = subprocess.run(base, capture_output=True, text=True)
    if r.returncode != 0 and "already exists" in (r.stderr + r.stdout):
        subprocess.run(["gh", "label", "edit", l["name"], "--repo", repo,
                        "--color", l["color"], "--description", l.get("description", "")], check=True)
    elif r.returncode != 0:
        sys.exit(r.stderr or r.stdout)
    print("ok:", l["name"])
PY
