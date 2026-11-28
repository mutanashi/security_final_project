"""Normalize SkillSpector recommendations while preserving coverage status."""
import argparse
import gzip
import json
from pathlib import Path

LABELS = {"SAFE": "normal", "CAUTION": "suspicious", "DO_NOT_INSTALL": "malicious"}


def reports(path):
    if path.name.endswith(".jsonl.gz"):
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            for row in map(json.loads, stream):
                if row.get("report") is not None:
                    yield row["report"]
    else:
        yield json.loads(path.read_text())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    for report in reports(args.report):
        for scan in report["skills"]:
            case = scan.get("path")
            if not isinstance(case, str) or not case.startswith("case_"):
                continue
            prediction = LABELS.get(scan.get("risk_assessment", {}).get("recommendation"))
            status = scan.get("analysis_completeness", {}).get("status")
            print(json.dumps({"id": case, "prediction": prediction, "coverage_status": status,
                              "execution_successful": scan.get("execution_successful")}))
