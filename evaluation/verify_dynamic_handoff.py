"""Verify that a versioned profile and event store match their raw evidence."""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3


def verify(root):
    profile = json.loads((root / "profile.json").read_text())
    assert profile["profile_version"] == 1
    assert profile["event_store"] == "events.sqlite3"
    database = root / "events.sqlite3"
    assert not database.is_symlink()
    with closing(sqlite3.connect(f"{database.resolve().as_uri()}?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (1,)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        stored = [json.loads(metadata) for metadata, in db.execute("SELECT metadata FROM events")]
        assert sorted(stored, key=lambda e: e["evidence_id"]) == sorted(
            profile["observations"], key=lambda e: e["evidence_id"])
    raw = {}
    for context in profile["contexts"]:
        evidence = context["evidence"]
        if evidence["file"] is None:
            continue
        assert evidence["file"] == f"{context['context_id']}.strace"
        assert Path(evidence["file"]).name == evidence["file"]
        path = root / evidence["file"]
        assert not path.is_symlink()
        contents = path.read_bytes()
        assert hashlib.sha256(contents).hexdigest() == evidence["sha256"]
        raw[context["context_id"]] = contents.splitlines()
    for event in profile["observations"]:
        assert all(1 <= number <= len(raw[event["context_id"]]) for number in event["raw_lines"])
    return {"mode": profile["scan_mode"], "coverage": profile["coverage"],
            "observations": len(stored),
            "events_by_resource": Counter(e["resource_type"] for e in stored),
            "denied_targets": Counter(e["target"] for e in stored if e["result"] == "denied"),
            "functional_successes": sum(row["functional_check_passed"] for row in profile["contexts"])}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directories", type=Path, nargs="+")
    for path in parser.parse_args().directories:
        print(json.dumps(verify(path)))
