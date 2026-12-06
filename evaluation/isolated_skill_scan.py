"""Read-only TAR skill triage in a bubblewrap worker with a numeric output schema."""

import argparse
import ast
from collections import Counter
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import resource
import socket
import subprocess
import sys
import tarfile

MAX_EXPANDED = 32 * 1024 * 1024
MAX_MEMBER = 512 * 1024
MAX_FILES = 2048
RULES = ("instruction_override", "package_install", "external_url",
         "filesystem_call", "process_call", "network_call")
PATTERNS = (
    re.compile(r"ignore (?:all )?(?:previous|prior) instructions", re.I),
    re.compile(r"\b(?:npm|pnpm|pip|uv|npx)\s+(?:install|add)\b", re.I),
    re.compile(r"https?://", re.I),
)
CALLS = {"open": 3, "read_bytes": 3, "write_bytes": 3, "read_text": 3,
         "write_text": 3, "Popen": 4, "run": 4, "fork": 4, "connect": 5}


def archive_files(archive, prefix):
    with gzip.open(archive, "rb") as stream:
        expanded = stream.read(MAX_EXPANDED + 1)
    if len(expanded) > MAX_EXPANDED:
        raise ValueError("expanded limit")
    names = set()
    roots = set()
    selected = {}
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as tar:
        for member in tar:
            name = member.name
            parts = name.split("/")
            if (len(parts) > 24 or len(name) > 512 or "\\" in name
                    or any(part in ("", ".", "..") for part in parts)
                    or name in names or len(names) >= MAX_FILES
                    or not (member.isdir() or member.isfile()) or member.issparse()):
                raise ValueError("unsafe archive member")
            names.add(name)
            roots.add(parts[0])
            if len(roots) != 1:
                raise ValueError("ambiguous archive root")
            if member.isfile() and tuple(parts[1:1 + len(prefix)]) == prefix:
                if member.size > MAX_MEMBER:
                    raise ValueError("member limit")
                relative = "/".join(parts[1 + len(prefix):])
                if not relative or relative in selected:
                    raise ValueError("ambiguous archive prefix")
                with tar.extractfile(member) as stream:
                    selected[relative] = stream.read(MAX_MEMBER + 1)
    if "SKILL.md" not in selected:
        raise ValueError("missing manifest")
    return selected


def inspect(files):
    findings = Counter()
    skipped = 0
    for path, content in files.items():
        suffix = Path(path).suffix.lower()
        if suffix not in {".md", ".txt", ".py", ".json", ".yaml", ".yml"}:
            skipped += 1
            continue
        try:
            lines = content.decode("utf-8").splitlines()
            tree = ast.parse("\n".join(lines)) if suffix == ".py" else None
        except (SyntaxError, UnicodeError, RecursionError):
            skipped += 1
            continue
        for line in lines:
            for rule, pattern in enumerate(PATTERNS):
                findings[rule] += bool(pattern.search(line))
        if tree is not None:
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    name = getattr(node.func, "attr", getattr(node.func, "id", None))
                    if name in CALLS:
                        findings[CALLS[name]] += 1
    digest = hashlib.sha256()
    for path, content in sorted(files.items()):
        digest.update(hashlib.sha256(path.encode()).digest())
        digest.update(hashlib.sha256(content).digest())
    return {"status": 0, "files": len(files), "skipped": skipped,
            "sha256": digest.hexdigest(), "counts": [findings[index] for index in range(len(RULES))]}


def worker(prefix):
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024**2, 256 * 1024**2))
    try:
        result = inspect(archive_files("/input", prefix))
    except (OSError, ValueError, tarfile.TarError, EOFError):
        result = {"status": 1}
    print(json.dumps(result))


def validate(raw):
    if len(raw) > 1024:
        raise ValueError("worker response too large")
    value = json.loads(raw)
    if type(value) is not dict or type(value.get("status")) is not int:
        raise ValueError("invalid worker status")
    if value == {"status": 1}:
        return {"status": "archive_rejected"}
    if (set(value) != {"status", "files", "skipped", "sha256", "counts"}
            or value["status"] != 0 or type(value["files"]) is not int
            or not 1 <= value["files"] <= MAX_FILES or type(value["skipped"]) is not int
            or not 0 <= value["skipped"] <= value["files"]
            or type(value["sha256"]) is not str or not re.fullmatch(r"[a-f0-9]{64}", value["sha256"])
            or type(value["counts"]) is not list or len(value["counts"]) != len(RULES)
            or any(type(count) is not int or not 0 <= count <= MAX_EXPANDED
                   for count in value["counts"])):
        raise ValueError("invalid worker observation")
    return {"status": "scanned", "files": value["files"], "skipped": value["skipped"],
            "sha256": value["sha256"], "indicators": dict(zip(RULES, value["counts"]))}


def isolate(archive, args):
    mounts = [mount for path in ("/usr", "/lib", "/lib64") if Path(path).exists()
              for mount in ("--ro-bind", path, path)]
    command = [
        "/usr/bin/bwrap", "--unshare-all", "--uid", "65534", "--gid", "65534",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
        *mounts, "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--chdir", "/tmp",
        "--ro-bind", str(Path(__file__).resolve()), "/worker.py",
        "--ro-bind", str(archive), "/input", "--", "/usr/bin/env", "-i",
        "/usr/bin/python3", "-IBS", "/worker.py", *args,
    ]
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, close_fds=True, timeout=15, check=False)
    if result.returncode:
        raise RuntimeError("isolated worker failed")
    return result.stdout


def canary(host_paths, port):
    checks = []
    for path in host_paths:
        try:
            with open(path, "rb"):
                checks.append(False)
        except OSError:
            checks.append(True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(0.5)
        isolated_network = connection.connect_ex(("127.0.0.1", int(port))) != 0
    assert Path("/input").read_bytes()
    assert all(checks), "host file isolation failed"
    assert isolated_network, "network isolation failed"
    assert not (set(os.environ) - {"LC_CTYPE"}), "environment isolation failed"
    print('{"isolated":true}')


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        worker(tuple(sys.argv[2].split("/")))
    elif sys.argv[1:2] == ["--canary-worker"]:
        canary(sys.argv[2:-1], sys.argv[-1])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("archive", type=Path)
        parser.add_argument("prefix")
        parser.add_argument("--canary", nargs="+")
        args = parser.parse_args()
        archive = args.archive.resolve(strict=True)
        if archive.is_relative_to(Path(__file__).resolve().parents[1]):
            parser.error("archive must be outside the development repository")
        if not re.fullmatch(r"[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*", args.prefix):
            parser.error("invalid Skill prefix")
        if args.canary:
            assert isolate(archive, ["--canary-worker", *args.canary]) == b'{"isolated":true}\n'
            print('{"isolated":true}')
        else:
            print(json.dumps(validate(isolate(archive, ["--worker", args.prefix]))))
