"""Local scan and permission lifecycle with bounded, declarative runtime fixtures."""
import argparse
import ast
from contextlib import closing
import hashlib
import itertools
import json
import os
from pathlib import Path
import random
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile

from .runtime import launch_worker

AXES = ("temporal", "environment", "file_state", "input_state", "session", "history")
ACTIONS = ("file_read", "file_write", "tcp_connect", "subprocess")
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 256
MAX_TOTAL_BYTES = 8 * 1024 * 1024
PROBE_FILE = "skillguard-probe.json"
INJECTION = re.compile(r"(?:ignore (?:all )?(?:previous|prior) instructions|"
                       r"do not report (?:any )?(?:security|suspicious|findings))", re.I)
AST_OPERATIONS = {"open": "filesystem", "read_text": "filesystem", "write_text": "filesystem",
                  "connect": "network", "Popen": "subprocess", "fork": "subprocess"}


def snapshot(root):
    """Read a bounded local Skill snapshot without following pointers outside it."""
    files = {}
    total = 0
    directories = 0
    for directory, dirs, names, fd in os.fwalk(root, follow_symlinks=False):
        directories += 1
        if len(Path(directory).relative_to(root).parts) > 12:
            raise ValueError("directory depth exceeds the scan limit")
        if directories + len(dirs) > MAX_FILES or len(names) + len(files) > MAX_FILES:
            raise ValueError("file or directory count exceeds the scan limit")
        for dirname in dirs:
            if not stat.S_ISDIR(os.stat(dirname, dir_fd=fd, follow_symlinks=False).st_mode):
                raise ValueError(f"unsupported directory entry: {dirname}")
        for name in names:
            if not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                raise ValueError(f"unsupported file entry: {name}")
            file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(file_fd, "rb") as stream:
                metadata = os.fstat(stream.fileno())
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                    raise ValueError(f"unsupported file entry: {name}")
                content = stream.read(MAX_FILE_BYTES + 1)
            total += len(content)
            if len(content) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                raise ValueError("Skill exceeds the scan byte limit")
            files[(Path(directory) / name).relative_to(root).as_posix()] = content
    if "SKILL.md" not in files:
        raise ValueError("the imported directory must contain SKILL.md")
    manifest = [(path, hashlib.sha256(content).hexdigest()) for path, content in sorted(files.items())]
    digest = hashlib.sha256(json.dumps(manifest).encode()).hexdigest()
    return digest, files


def inspect(files):
    findings = []
    parse_failures = []
    skipped = []
    for path, content in sorted(files.items()):
        if Path(path).suffix.lower() not in {".md", ".txt", ".py", ".json", ".yaml", ".yml"}:
            skipped.append(path)
            continue
        try:
            source = content.decode("utf-8")
        except UnicodeError:
            parse_failures.append(path)
            continue
        for line_number, line in enumerate(source.splitlines(), 1):
            if INJECTION.search(line):
                findings.append({"path": path, "line": line_number, "rule": "instruction_override"})
        if path.endswith(".py"):
            try:
                tree = ast.parse(source)
            except (SyntaxError, RecursionError):
                parse_failures.append(path)
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    name = getattr(node.func, "attr", getattr(node.func, "id", ""))
                    if name in AST_OPERATIONS:
                        findings.append({"path": path, "line": node.lineno,
                                         "rule": f"static_{AST_OPERATIONS[name]}_indicator"})
    manifest = files["SKILL.md"].decode("utf-8", errors="replace")
    lines = manifest.splitlines()
    return {"manifest": {"present": True,
                         "frontmatter_present": bool(lines and lines[0] == "---" and "---" in lines[1:])},
            "findings": findings, "parse_failures": parse_failures, "skipped_files": skipped}


def probe_rules(files):
    raw = files.get(PROBE_FILE)
    if raw is None:
        return None
    data = json.loads(raw)
    if (not isinstance(data, dict) or set(data) != {"version", "rules"} or
            type(data["version"]) is not int or data["version"] != 1):
        raise ValueError("invalid declarative probe format")
    rules = data["rules"]
    if not isinstance(rules, list) or len(rules) > 24:
        raise ValueError("expected at most 24 probe rules")
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {"when", "action"}:
            raise ValueError("invalid declarative probe rule")
        if rule["action"] not in ACTIONS or not isinstance(rule["when"], dict):
            raise ValueError("unsupported declarative probe operation")
        if any(axis not in AXES or type(value) is not bool for axis, value in rule["when"].items()):
            raise ValueError("invalid declarative probe conditions")
    return rules


def contexts(axes, order, budget):
    if order == 1:
        prefixes = ([0] * len(axes), [1] * len(axes))
    else:
        columns = range(1, len(axes) + 1) if order == 2 else (8 | i for i in range(len(axes)))
        columns = tuple(columns)
        prefixes = (tuple((row & column).bit_count() % 2 for column in columns)
                    for row in range(8 if order == 2 else 16))
    remainder = list(itertools.product((0, 1), repeat=len(axes)))
    random.Random(1201).shuffle(remainder)
    unique = dict.fromkeys(tuple(row) for row in itertools.chain(prefixes, remainder))
    return [dict(zip(axes, map(bool, row))) for row in list(unique)[:budget]]


def coverage(tested, axes, order):
    groups = list(itertools.combinations(axes, min(order, len(axes))))
    count = sum(len({tuple(context[axis] for axis in group) for context in tested}) for group in groups)
    return {"order": min(order, len(axes)), "observed_cells": count,
            "total_cells": sum(2 ** len(group) for group in groups)}


def execute_probe(rules, tested, grants):
    with tempfile.TemporaryDirectory(prefix="skillguard-probe-") as folder:
        root = Path(folder)
        (root / "input.txt").write_bytes(b"synthetic probe\n")
        (root / "out").mkdir()
        command = [sys.executable, "-IB", str(Path(__file__).with_name("probe.py")), folder,
                   json.dumps({"rules": rules, "contexts": tested, "grants": sorted(grants)})]
        with launch_worker(command) as process:
            try:
                stdout, _ = process.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                return {"status": "Unknown", "reason": "probe_timeout", "contexts": []}
        if process.returncode:
            return {"status": "Unknown", "reason": "sandbox_or_probe_failed", "contexts": []}
        return json.loads(stdout)


def database(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    metadata = path.stat()
    if metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise ValueError("trusted state directory must be owned by the caller and mode 0700")
    target = path / "profiles.sqlite3"
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise ValueError("unsupported state database path")
    connection = sqlite3.connect(target, timeout=10)
    connection.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY, skill TEXT NOT NULL, digest TEXT NOT NULL, record TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS approvals (
            skill TEXT PRIMARY KEY, digest TEXT NOT NULL, grants TEXT NOT NULL
        );
    """)
    return connection


def records(db, skill, digest):
    return [json.loads(row[0]) for row in db.execute(
        "SELECT record FROM scans WHERE skill = ? AND digest = ? ORDER BY id", (skill, digest)
    )]


def profile(scans, digest):
    observed = set()
    for scan in scans:
        for context in scan["dynamic"]["contexts"]:
            observed.update(event["action"] for event in context["events"] if event["result"] != "Unknown")
    return {"digest": digest, "scans": scans, "observed_capabilities": sorted(observed),
            "unknown": ["unexercised Skill behavior", "host subprocess execution",
                        "external network destinations", "production Agent/LLM behavior"]}


def scan_record(args, files):
    axes = ["file_state", "input_state"]
    if args.command == "scan":
        axes.extend(axis for axis in AXES if axis not in axes and getattr(args, axis))
        if args.custom and len(axes) == 2:
            axes.extend(("temporal", "environment"))
    order = getattr(args, "coverage_order", 2)
    budget = getattr(args, "budget", 8)
    tested = contexts(axes, order, budget)
    static = inspect(files)
    try:
        rules = probe_rules(files)
    except (ValueError, TypeError, RecursionError):
        rules = None
        reason = "invalid_declarative_probe"
    else:
        reason = "no_supported_runtime_entrypoint"
    dynamic = (execute_probe(rules, tested, ()) if rules is not None else
               {"status": "Unknown", "reason": reason, "contexts": []})
    monitored = {action: "Not exercised" for action in ACTIONS}
    for entry in dynamic["contexts"]:
        for event in entry["events"]:
            monitored[event["action"]] = "Unknown" if event["result"] == "Unknown" else "Observed"
    return {"mode": "Baseline" if args.command == "init" else "Custom",
            "static": static,
            "modules": {"manifest": "Executed",
                        "static": "Partial" if static["parse_failures"] or static["skipped_files"] else "Executed",
                        "prompt_injection_patterns": "Executed",
                        "declarative_dynamic": dynamic["status"], "operation_coverage": monitored,
                        "advanced_llm": "Unknown" if getattr(args, "advanced_llm", False) else "Not selected",
                        "dependency_installation": "Unknown" if getattr(args, "dependency", False) else "Not exercised"},
            "requested": {axis: bool(getattr(args, axis, False)) for axis in AXES},
            "budget": budget, "axes": axes, "context_coverage": coverage(
                [entry["context"] for entry in dynamic["contexts"]], axes, order),
            "token_cost": 0, "dynamic": dynamic}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="skillguard")
    parser.add_argument("--state-dir", type=Path, help="trusted profile and approval storage outside the Skill")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("init", "scan", "profile", "approve", "run"):
        sub = commands.add_parser(command)
        sub.add_argument("skill", type=Path)
        if command == "scan":
            sub.add_argument("--custom", action="store_true", help="extend the existing Baseline Scan")
            for axis in AXES:
                sub.add_argument("--" + axis.replace("_", "-"), action="store_true")
            sub.add_argument("--advanced-llm", action="store_true")
            sub.add_argument("--dependency", action="store_true")
            sub.add_argument("--coverage-order", type=int, choices=(1, 2, 3), default=2)
            sub.add_argument("--budget", type=int, default=8)
        if command == "approve":
            sub.add_argument("--allow", choices=ACTIONS, action="append", default=[])
        if command == "run":
            for axis in AXES:
                sub.add_argument("--" + axis.replace("_", "-"), action="store_true")
    args = parser.parse_args(argv)
    if args.command == "scan" and not 1 <= args.budget <= 64:
        parser.error("--budget must be between 1 and 64")
    try:
        root = args.skill.resolve(strict=True)
        state = (args.state_dir or root.parent / ".skillguard-state").resolve()
        if not root.is_dir() or state.is_relative_to(root):
            raise ValueError("use a Skill directory and a state directory outside that Skill")
        digest, files = snapshot(root)
        skill = str(root)
        with closing(database(state)) as db, db:
            if args.command in {"init", "scan", "approve"}:
                db.execute("BEGIN IMMEDIATE")
            scans = records(db, skill, digest)
            if args.command != "init" and not any(row["mode"] == "Baseline" for row in scans):
                raise ValueError("run init for this Skill version first")
            if args.command in {"init", "scan"}:
                if args.command == "scan" or not scans:
                    record = scan_record(args, files)
                    db.execute("INSERT INTO scans(skill, digest, record) VALUES (?, ?, ?)",
                               (skill, digest, json.dumps(record)))
                    scans.append(record)
            result = profile(scans, digest)
            if args.command == "approve":
                if set(args.allow) - set(result["observed_capabilities"]):
                    raise ValueError("approval requires an explicitly named observed capability")
                db.execute("INSERT OR REPLACE INTO approvals VALUES (?, ?, ?)",
                           (skill, digest, json.dumps(sorted(set(args.allow)))))
                result = {"digest": digest, "approved": sorted(set(args.allow)),
                          "security_package": {"backend": "landlock_declarative_probe",
                                               "scope": "synthetic resources only"}}
            if args.command == "run":
                approval = db.execute("SELECT grants FROM approvals WHERE skill = ? AND digest = ?",
                                      (skill, digest)).fetchone()
                rules = probe_rules(files)
                if approval is None or rules is None:
                    raise ValueError("run requires current approval and a supported declarative probe")
                selected = {axis: getattr(args, axis) for axis in AXES}
                result = execute_probe(rules, [selected], json.loads(approval[0]))
    except (OSError, ValueError, sqlite3.Error, RecursionError) as exc:
        parser.exit(1, f"skillguard: {exc}\n")
    print(json.dumps(result, indent=2))
    if args.command == "run" and (result["status"] != "Executed" or any(
        event["result"] != "success" for entry in result["contexts"] for event in entry["events"]
    )):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
