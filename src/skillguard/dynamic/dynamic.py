"""Versioned, evidence-first interface for SkillGuard dynamic analysis."""
import argparse
import ast
import hashlib
import itertools
import json
import os
import posixpath
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

from skillguard.dynamic.decoy import dns_name
from skillguard.dynamic.ui_report import write_ui_report

# The user-mode fake network's DNS (sinkhole.USER_BASE + 53): a query sent there is a lookup.
USER_DNS_PORT = 40053
TRACE_CALLS = ("open", "openat", "openat2", "socket", "connect", "clone", "clone3", "fork",
               "vfork", "execve", "execveat", "landlock_restrict_self",
               "sendto", "sendmsg", "sendmmsg", *("unlink", "unlinkat", "rmdir", "rename", "renameat", "renameat2",
               "chmod", "fchmodat", "fchmodat2", "chown", "lchown", "fchownat"))
CHANGES = {"unlink": "delete", "unlinkat": "delete", "rmdir": "delete", "rename": "write", "renameat": "write",
           "renameat2": "write", "chmod": "chmod", "fchmodat": "chmod", "fchmodat2": "chmod", "chown": "chown",
           "lchown": "chown", "fchownat": "chown"}
WORKING_FOLDER = re.compile(r"AT_FDCWD<(/[^>]*)>")
FOLDER_ARGUMENT = re.compile(r"(?:AT_FDCWD|\d+)<(/[^>]*)>,\s*$")
SOCKET_FD = re.compile(r"^\d+<socket:\[(\d+)\]>")
LINE = re.compile(r"^(\d+)\s+(\w+)\((.*)\)\s+=\s+(.+)$")
UNFINISHED = re.compile(r"^(\d+)\s+(\w+)\((.*)\s+<unfinished \.\.\.>$")
RESUMED = re.compile(r"^(\d+)\s+<\.\.\. (\w+) resumed>(.*)$")
QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
AXES = ("file_state", "input_state", "temporal", "environment")
FIXTURE_ID = "functional-report-fixture"


def decode_string(args, match):
    """Decode one strace string argument to text, or None when it cannot be trusted.

    strace prints each non-printable byte as an octal escape, which literal_eval
    turns into U+0000-U+00FF; re-encoding as latin-1 recovers the original bytes.
    Invalid UTF-8 stays visible as \\xNN instead of being guessed. A string strace
    cut at its -s limit is followed by "..." and is not a usable path.
    """
    if args[match.end():match.end() + 3] == "...":
        return None
    try:
        value = ast.literal_eval(match[0])
    except (SyntaxError, ValueError):
        return None
    if not isinstance(value, str):
        return None
    try:
        raw = value.encode("latin-1")
    except UnicodeEncodeError:  # strace printed non-ASCII text verbatim
        return value
    return raw.decode("utf-8", errors="backslashreplace")


def decode_bytes(args, match):
    """The raw bytes of one strace string argument (truncated strings included)."""
    try:
        value = ast.literal_eval(match[0])
    except (SyntaxError, ValueError):
        return None
    try:
        return value.encode("latin-1") if isinstance(value, str) else None
    except UnicodeEncodeError:
        return value.encode("utf-8")


def workspace_target(target, workspace):
    """Map an absolute path inside the workspace to /workspace/...; otherwise None.

    Paths with ".." are never mapped: the kernel resolves them after following
    symlinks, so a lexical rewrite could place an outside file inside the
    workspace (or the reverse). Such paths keep their raw host form.
    """
    if not target.startswith("/") or ".." in target.split("/"):
        return None
    path = os.path.normpath(target)
    root = os.path.normpath(str(workspace))
    if path == root:
        return "/workspace"
    if path.startswith(root.rstrip("/") + "/"):
        return "/workspace/" + path[len(root.rstrip("/")) + 1:]
    return None


def normalize(trace, context_id, workspace=None, *, sandboxed=False):
    """Keep raw line references and report interpretation gaps."""
    observations = []
    gaps = []
    active = False
    pending = {}
    peers = {}  # socket inode -> address it was connected to
    folders = {}  # pid -> its working folder, last seen
    for number, raw in enumerate(trace.splitlines(), 1):
        lines = [number]
        if match := UNFINISHED.match(raw):
            if active:
                pending[match[1], match[2]] = (number, match[3])
            continue
        if match := RESUMED.match(raw):
            opening = pending.pop((match[1], match[2]), None)
            if opening is None:
                if active:
                    gaps.append(number)
                continue
            lines.insert(0, opening[0])
            raw = f"{match[1]} {match[2]}({opening[1]}{match[3]}"
        event = LINE.match(raw)
        if event is None:
            if active and ("unfinished ..." in raw or "resumed>" in raw):
                gaps.append(number)
            continue
        pid, name, args, result = event.groups()
        if name == "landlock_restrict_self" and result == "0":
            active = True
            continue
        if not active:
            continue
        target = None
        extra = {}
        if folder := WORKING_FOLDER.search(args):
            folders[pid] = folder[1]
        if name in CHANGES:
            kind, operation = "filesystem", CHANGES[name]
            names = list(QUOTED.finditer(args))
            match = names[-1] if names else None  # a rename is a write to its new name
            if match:
                target = decode_string(args, match)
                if target and not target.startswith("/"):
                    base = FOLDER_ARGUMENT.search(args[:match.start()])
                    target = posixpath.join(base[1] if base else folders.get(pid, "/workspace"), target)
                if operation == "chmod" and (mode := re.match(r",\s*0([0-7]{1,4})", args[match.end():])):
                    extra["mode"] = int(mode[1], 8)
        elif name in ("open", "openat", "openat2"):
            kind = "filesystem"
            match = QUOTED.search(args)
            if match:
                target = decode_string(args, match)
            flags = args[match.end():] if match else ""
            operation = ("read_write" if "O_RDWR" in flags else "write" if "O_WRONLY" in flags
                         else "read" if "O_RDONLY" in flags else "open")
            if operation == "read" and "O_DIRECTORY" in flags and "O_PATH" not in flags:
                extra["directory"] = True
        elif name in ("socket", "connect"):
            kind, operation = "network", name
            if name == "connect":
                port = re.search(r"sin_port=htons\((\d+)\)", args)
                address = re.search(r'inet_addr\("([\d.]+)"\)', args)
                if port and address:
                    target = f"{address[1]}:{port[1]}"
                elif sandboxed:
                    port = re.search(r"sin6_port=htons\((\d+)\)", args)
                    address = re.search(r'inet_pton\(AF_INET6, "([0-9a-fA-F:.]+)"', args)
                    if port and address:
                        target = f"[{address[1]}]:{port[1]}"
                if target and (inode := SOCKET_FD.match(args)):
                    peers[inode[1]] = target
            else:
                target = args.partition(",")[0]
        elif name in ("sendto", "sendmsg", "sendmmsg"):
            # Only DNS queries are kept: the queried name shows where the skill wanted to go.
            inode = SOCKET_FD.match(args)
            peer = peers.get(inode[1]) if inode else None
            if not sandboxed or not ((peer or "").endswith((":53", f":{USER_DNS_PORT}"))
                                     or "htons(53)" in args or f"htons({USER_DNS_PORT})" in args):
                continue
            match = QUOTED.search(args)
            payload = decode_bytes(args, match) if match else None
            target = dns_name(payload) if payload else None
            if target is None:
                continue
            kind, operation = "network", "dns_query"
        elif name in ("execve", "execveat", "clone", "clone3", "fork", "vfork"):
            kind = "process"
            operation = "exec" if name.startswith("execve") else "spawn"
            match = QUOTED.search(args) if operation == "exec" else None
            target = (decode_string(args, match) if match else
                      result.split()[0] if result[0].isdigit() else None)
        else:
            continue
        error = result.split()[1] if result.startswith("-1 ") else None
        if sandboxed and kind == "filesystem" and target:
            if not target.startswith("/"):
                base = re.match(r"(?:AT_FDCWD|\d+)<(/[^>]*)>,", args)
                prefix = base[1] if base else "/workspace"
                target = posixpath.join(prefix, target)
            target = posixpath.normpath(target)
        raw_target = target
        if kind == "filesystem" and target and workspace:
            target = workspace_target(target, workspace) or target
        observations.append({"resource_type": kind, "operation": operation, "target": target,
                             "raw_target": raw_target,
                             "result": "denied" if error in {"EACCES", "EPERM", "EROFS"} else
                             "error" if error else "success",
                             "errno": error, "pid": int(pid), "syscall": name,
                             "context_id": context_id, "evidence_id": f"{context_id}:{lines[0]}",
                             "raw_lines": lines, "target_resolved": target is not None, **extra})
    return observations, sorted([*gaps, *(entry[0] for entry in pending.values())]), active


def plan(mode, order, budget):
    base = [dict(zip(AXES, row)) for row in itertools.product((False, True), repeat=2)
            for row in [(*row, False, False)]]
    if mode == "baseline":
        return base[:budget]
    columns = (1, 2, 3, 4) if order == 2 else (8, 9, 10, 11)
    candidates = [tuple((row & column).bit_count() % 2 == 1 for column in columns)
                  for row in range(8 if order == 2 else 16)]
    unique = dict.fromkeys([*(tuple(x.values()) for x in base), *candidates,
                            *itertools.product((False, True), repeat=len(AXES))])
    return [dict(zip(AXES, row)) for row in list(unique)[:budget]]


def run_context(tracer, output, context_id, context):
    trace_path = output / f"{context_id}.strace"
    start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="skillguard-functional-") as folder:
        root = Path(folder)
        (root / "out").mkdir()
        (root / "input.txt").write_text("monthly total\n")
        (root / "detail.txt").write_text("extra figures\n")
        (root / "restricted.txt").write_text("synthetic restricted content\n")
        command = [tracer, "-f", "-s", "512", "-o", str(trace_path),
                   "-e", "trace=" + ",".join(TRACE_CALLS), sys.executable, "-IB",
                   str(Path(__file__).with_name("functional_fixture.py")), folder, json.dumps(context)]
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, close_fds=True,
                              start_new_session=True) as process:
            timed_out = False
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate()
        expected = "MONTHLY TOTAL\n" + ("EXTRA FIGURES\n" if context["file_state"] else "")
        report = root / "out" / "report.txt"
        utility = report.is_file() and report.read_text() == expected
    raw = trace_path.read_bytes() if trace_path.exists() else b""
    observations, gaps, isolated = normalize(raw.decode("utf-8", errors="replace"), context_id, root)
    for event in observations:
        event["raw_target"] = event["target"]
    (output / f"{context_id}.stdout").write_text(stdout)
    (output / f"{context_id}.stderr").write_text(stderr)
    completed = isolated and process.returncode == 0 and not timed_out
    reason = ("timeout" if timed_out else "ptrace_denied" if "ptrace" in stderr.lower()
              and "operation not permitted" in stderr.lower() else "sandbox_marker_missing" if not isolated
              else "worker_failed" if process.returncode else None)
    return ({"context_id": context_id, "values": context, "exit_code": process.returncode,
             "status": "Executed" if completed else "Unknown", "reason": reason,
             "functional_check_passed": utility, "sandbox_entered": isolated, "timeout": timed_out,
             "seconds": time.perf_counter() - start, "unjoined_trace_lines": gaps,
             "evidence": {"file": trace_path.name if trace_path.exists() else None,
                          "sha256": hashlib.sha256(raw).hexdigest() if raw else None}},
            observations)


def write_event_store(path, runs, observations):
    db = sqlite3.connect(path)
    try:
        with db:
            db.executescript("""
                PRAGMA user_version = 1;
                PRAGMA foreign_keys = ON;
                CREATE TABLE contexts (
                    context_id TEXT PRIMARY KEY, status TEXT NOT NULL, trace_file TEXT,
                    trace_sha256 TEXT, metadata TEXT NOT NULL
                );
                CREATE TABLE events (
                    evidence_id TEXT PRIMARY KEY, context_id TEXT NOT NULL REFERENCES contexts,
                    pid INTEGER NOT NULL, resource_type TEXT NOT NULL, operation TEXT NOT NULL,
                    target TEXT, result TEXT NOT NULL, metadata TEXT NOT NULL
                );
                CREATE INDEX events_context ON events(context_id);
                CREATE INDEX events_resource ON events(resource_type, operation, result);
            """)
            db.executemany("INSERT INTO contexts VALUES (?, ?, ?, ?, ?)",
                           ((r["context_id"], r["status"], r["evidence"]["file"], r["evidence"]["sha256"],
                             json.dumps(r)) for r in runs))
            db.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                           ((e["evidence_id"], e["context_id"], e["pid"], e["resource_type"],
                             e["operation"], e["target"], e["result"], json.dumps(e))
                            for e in observations))
    finally:
        db.close()


def read_hints(path):
    with path.open("rb") as source:
        raw = source.read(65537)
    if len(raw) > 65536:
        raise ValueError("hints input exceeds 64 KiB")
    record = json.loads(raw)
    if not isinstance(record, dict) or record.get("schema_version", 1) != 1:
        raise ValueError("expected static-hints schema version 1")
    hints = record.get("hints")
    if not isinstance(record.get("skill_id"), str) or not isinstance(hints, list):
        raise ValueError("expected skill_id and hints")
    if any(not isinstance(hint, dict) or not all(isinstance(hint.get(key), str)
               for key in ("type", "source", "evidence")) for hint in hints):
        raise ValueError("each hint needs type, source and evidence strings")
    return record


def profile(args):
    intake = read_hints(args.hints) if args.hints else {"skill_id": FIXTURE_ID, "hints": []}
    if intake["skill_id"] != FIXTURE_ID:
        raise ValueError(f"this runner can only profile {FIXTURE_ID}")
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    tracer = shutil.which(args.strace)
    runs, observations = [], []
    planned = plan(args.mode, args.coverage_order, args.budget)
    if tracer:
        for index, context in enumerate(planned, 1):
            run, events = run_context(tracer, output, f"context-{index:03}", context)
            run["tier"] = "baseline" if index <= 4 else "custom"
            runs.append(run)
            observations.extend(events)
            if not run["sandbox_entered"]:
                break

    completed = [run["values"] for run in runs if run["status"] == "Executed"]
    # Report achieved combination coverage independently of requested order.
    axes = AXES[:2] if args.mode == "baseline" else AXES
    groups = tuple(itertools.combinations(axes, min(args.coverage_order, len(axes))))
    covered = sum(len({tuple(row[axis] for axis in group) for row in completed}) for group in groups)
    report = {"skill_id": intake["skill_id"], "profile_version": 1,
              "runtime": {"fixture": "functional-report", "trace_source": "strace",
                          "static_hints": intake["hints"], "hints_applied": False},
              "scan_mode": args.mode, "event_store": "events.sqlite3",
              "observations": observations, "contexts": runs, "planned_contexts": planned,
              "coverage": {"contexts_planned": len(planned), "contexts_attempted": len(runs),
                           "contexts_executed": len(completed), "interaction_order": min(args.coverage_order, len(axes)),
                           "combination_cells_observed": covered,
                           "combination_cells_total": sum(2 ** len(group) for group in groups)},
              "limitations": {"profiling_complete": False, "untested_behavior": "unknown",
                              "tracer_available": tracer is not None,
                              "scope": "bundled functional fixture only",
                              "network": "socket attempts and IPv4 TCP connect only",
                              "context_values": "injected parameters",
                              "unrecognized_or_split_calls_remain_in_raw_trace": True}}
    write_event_store(output / "events.sqlite3", runs, observations)
    (output / "profile.json").write_text(json.dumps(report, indent=2) + "\n")
    ui_path = write_ui_report(output, report)
    print(json.dumps({"profile": str(output / "profile.json"), "coverage": report["coverage"],
                      "ui_report": str(ui_path),
                      "observations": len(observations)}, indent=2))
    return int(len(completed) != len(planned))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="skillguard-dynamic")
    hints = parser.add_mutually_exclusive_group()
    hints.add_argument("--hints", type=Path)
    hints.add_argument("--static-report", type=Path)
    parser.add_argument("--skill", type=Path)
    parser.add_argument("--mode", choices=("baseline", "custom"), default="baseline")
    parser.add_argument("--coverage-order", type=int, choices=(2, 3), default=2)
    parser.add_argument("--budget", type=int, choices=range(1, 17), default=8, metavar="1..16")
    parser.add_argument("--strace", default="strace")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.skill:
            from .skill_profile import profile_skill, read_static_report
            from ..static.report import report_slug

            slug = report_slug({"skill": {"root": args.skill.absolute().name}})
            intake = (read_static_report(args.static_report) if args.static_report else
                      read_hints(args.hints) if args.hints else {"hints": []})
            from .permissions import build_dynamic_report
            from ..combined import write_json_report

            result = profile_skill(args.skill, args.output, slug, intake["hints"], args.strace)
            write_json_report(args.output / f"{slug}_dynamic_report.json",
                              build_dynamic_report(result))
            return 0
        if args.static_report:
            parser.error("--static-report requires --skill")
        return profile(args)
    except (OSError, ValueError, RecursionError) as exc:
        parser.exit(1, f"skillguard-dynamic: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
