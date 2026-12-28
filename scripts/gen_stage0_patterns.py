#!/usr/bin/env python3
"""Copy the Stage-0 pattern file into the Go package for embedding."""
import json
import os

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, "ml_engine", "sensitivity", "patterns", "secrets.json")
DST = os.path.join(ROOT, "proxy", "internal", "stage0", "patterns.json")

data = json.load(open(SRC, encoding="utf-8"))
os.makedirs(os.path.dirname(DST), exist_ok=True)
with open(DST, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(data, fh, ensure_ascii=False, indent=1)
    fh.write("\n")
print(f"copied {len(data['prefix_patterns'])} patterns -> {DST}")
