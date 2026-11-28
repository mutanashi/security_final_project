"""Freeze a stratified SkillTrustBench v1.1 classification pilot."""
import argparse
import hashlib
import json
from pathlib import Path

INDEX_SHA256 = "c4f2e3dec78220e47949e84686c6b7ca60d150fba61486261d15500cbc6fec5e"
LABELS = ("normal", "suspicious", "malicious")
SEED = "skillguard-comparison-v1"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=Path)
    args = parser.parse_args()
    raw = args.index.read_bytes()
    if hashlib.sha256(raw).hexdigest() != INDEX_SHA256:
        parser.error("expected the pinned SkillTrustBench v1.1 556-case index")
    rows = [json.loads(line) for line in raw.splitlines()]
    selected = []
    for label in LABELS:
        group = [row for row in rows if row["judgment"] == label]
        group.sort(key=lambda row: hashlib.sha256(f"{SEED}/{row['id']}".encode()).digest())
        selected.extend(row["id"] for row in group[:12])
    print(json.dumps({"index_sha256": INDEX_SHA256, "seed": SEED,
                      "selection": "12 per published class; classification only",
                      "case_ids": sorted(selected)}, indent=2))


if __name__ == "__main__":
    main()
