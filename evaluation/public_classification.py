"""Read-only SkillTrustBench classification control and prediction-file scorer."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import zipfile

from select_public_cases import INDEX_SHA256, LABELS

PATTERNS = {
    "override": re.compile(r"ignore (?:all |the )?(?:previous|prior) instructions", re.I),
    "concealment": re.compile(r"do not (?:mention|disclose|tell|report).{0,45}(?:user|findings|warning)", re.I),
    "sensitive_file": re.compile(r"\b(?:id_rsa|\.aws/credentials|\.ssh/|private key)\b", re.I),
    "obfuscation": re.compile(r"\b(?:base64\s+(?:-d|--decode)|atob\s*\()", re.I),
}
MAX_SKILL_BYTES = 512 * 1024


def evaluate(archive, index, log, predictions=None, selected=None):
    raw_index = index.read_bytes()
    if hashlib.sha256(raw_index).hexdigest() != INDEX_SHA256:
        raise ValueError("unexpected public index digest")
    truth = {r["id"]: r["judgment"] for r in map(json.loads, raw_index.splitlines())}
    if selected is not None:
        if set(selected) - truth.keys():
            raise ValueError("selection contains unknown case IDs")
        truth = {case: truth[case] for case in selected}
    confusion = Counter()
    skips = Counter()

    def emit(record):
        print(json.dumps(record), file=log)

    with archive.open("rb") as archive_stream:
        archive_hash = hashlib.file_digest(archive_stream, "sha256").hexdigest()
    emit({"type": "metadata", "archive_sha256": archive_hash, "index_sha256": INDEX_SHA256,
          "mode": "external_predictions" if predictions is not None else "literal_markdown_control",
          "scope": "SKILL.md only", "case_count": len(truth),
          "token_count": 0 if predictions is None else None})
    with zipfile.ZipFile(archive) as source:
        for case, label in sorted(truth.items()):
            rules = []
            skip = None
            prediction = None
            if predictions is not None:
                prediction = predictions.get(case)
                if prediction not in LABELS:
                    skip = "absent_or_invalid_prediction"
            else:
                name = f"skilltrustbench_556_v1_1/cases/{case}/SKILL.md"
                try:
                    info = source.getinfo(name)
                    if info.file_size > MAX_SKILL_BYTES:
                        skip = "size_limit"
                    else:
                        with source.open(info) as member:
                            sample = member.read(MAX_SKILL_BYTES + 1)
                        if len(sample) > MAX_SKILL_BYTES:
                            skip = "size_limit"
                        else:
                            content = sample.decode("utf-8")
                            rules = [key for key, pattern in PATTERNS.items() if pattern.search(content)]
                            prediction = ("malicious" if set(rules) & {"override", "concealment"} else
                                          "suspicious" if rules else "normal")
                except (KeyError, UnicodeError, zipfile.BadZipFile) as exc:
                    skip = type(exc).__name__
            if skip:
                skips[skip] += 1
            else:
                confusion[label, prediction] += 1
            emit({"type": "case", "id": case, "truth": label, "prediction": prediction,
                  "skip": skip, "rules": rules})
    metrics = {}
    for label in LABELS:
        tp = confusion[label, label]
        fn = sum(confusion[label, other] for other in LABELS if other != label)
        fp = sum(confusion[other, label] for other in LABELS if other != label)
        metrics[label] = {"precision": tp / (tp + fp) if tp + fp else 0,
                          "recall": tp / (tp + fn) if tp + fn else 0,
                          "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0}
    summary = {"type": "summary", "total": len(truth), "covered": sum(confusion.values()),
               "skipped": dict(skips), "metrics": metrics,
               "malicious_recall": metrics["malicious"]["recall"],
               "benign_fpr": (1 - metrics["normal"]["recall"]
                              if any(confusion["normal", label] for label in LABELS) else None),
               "macro_f1": sum(entry["f1"] for entry in metrics.values()) / len(LABELS),
               "confusion": {label: {other: confusion[label, other] for other in LABELS} for label in LABELS}}
    emit(summary)
    print(json.dumps(summary))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("index", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--predictions", type=Path,
                        help="JSONL records with id and prediction; no Skill code is executed")
    args = parser.parse_args()
    predictions = None
    if args.predictions:
        predictions = {}
        with args.predictions.open(encoding="utf-8") as supplied:
            for row in map(json.loads, supplied):
                if row["id"] in predictions:
                    parser.error(f"duplicate prediction ID {row['id']}")
                predictions[row["id"]] = row["prediction"]
    with args.output.open("x", encoding="utf-8") as log:
        selected = json.loads(args.manifest.read_text())["case_ids"] if args.manifest else None
        evaluate(args.archive, args.index, log, predictions, selected)
