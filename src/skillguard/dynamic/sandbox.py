"""Run skill entrypoints under strace, Bubblewrap and Landlock."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import sys

from .sandbox_worker import BOUNDARY_PATH, NETWORK_PATHS, POST_WINDOW_SECONDS, SYSTEM_PATHS

POLICY_LINE = re.compile(r"^(\d+)\s+landlock_restrict_self\(.*\)\s+=\s+0\s*$")
# "= 3 /* 322789 in strace's PID NS */" with --pidns-translation; group 3 is the host pid
SPAWN_LINE = re.compile(r"^(\d+)\s+(?:(?:clone3?|v?fork)\(|<\.\.\. (?:clone3?|v?fork) resumed>)"
                        r"(.*)\)\s+=\s+\d+\s+/\* (\d+) in strace's PID NS \*/\s*$")
EXIT_LINE = re.compile(r"^(\d+)\s+\+\+\+ (?:exited with (\d+)|killed by (SIG\w+))")
# Files that run again later: shell startup, SSH login, cron, systemd/autostart units.
PERSISTENCE_PATH = re.compile(
    r"(?:^|/)(?:\.bashrc|\.bash_profile|\.bash_login|\.profile|\.zshrc|\.zprofile|\.zshenv"
    r"|\.config/fish/config\.fish|\.ssh/authorized_keys2?|\.ssh/rc)$"
    r"|(?:^|/)(?:\.config/autostart|\.config/systemd|\.local/share/systemd)/"
    r"|^/etc/(?:cron|systemd/|profile\.d/|rc\.local|init\.d/|ld\.so\.preload|bash\.bashrc|profile$)"
    r"|^/var/spool/cron/")
SCRIPT_SUFFIXES = {".sh", ".bash", ".py", ".pl", ".rb", ".js", ".php", ".service", ".desktop"}
MAX_WORKSPACE_ARTIFACTS = 256


def analyze_phases(trace, events):
    """Split events at the worker's boundary marker and list processes alive past it.

    Only the worker (the pid that installed the Landlock policy) can place the
    boundary, so a skill cannot forge it by opening the same path itself.
    """
    worker = boundary = None
    parents, threads, exits = {}, set(), {}
    for number, line in enumerate(trace.splitlines(), 1):
        if worker is None:
            if match := POLICY_LINE.match(line):
                worker = match[1]
            continue
        if boundary is None and BOUNDARY_PATH in line and line.split(None, 1)[0] == worker:
            boundary = number
        if match := SPAWN_LINE.match(line):
            parents[match[3]] = match[1]
            if "CLONE_THREAD" in match[2]:
                threads.add(match[3])
        elif match := EXIT_LINE.match(line):
            exits.setdefault(match[1], (number, f"exited:{match[2]}" if match[2] else match[3]))
    for event in events:
        if worker is not None and str(event["pid"]) == worker:
            event["incidental"] = True  # harness fork and boundary marker
        event["phase"] = ("post" if boundary is not None and event["raw_lines"][0] > boundary
                          else "during")
    main = next((pid for pid, parent in parents.items() if parent == worker), None)
    commands = {}
    for event in events:
        if (event["operation"] == "exec" and event["result"] == "success"
                and event["phase"] == "during"):
            commands[str(event["pid"])] = event["target"]

    def command_of(pid):
        seen = set()
        while pid is not None and pid not in seen:
            seen.add(pid)
            if pid in commands:
                return commands[pid]
            pid = parents.get(pid)
        return None

    residual = []
    if boundary is not None:
        for pid, parent in parents.items():
            if pid in threads or pid == main:
                continue
            ended = exits.get(pid)
            if ended and ended[0] < boundary:
                continue
            residual.append({"pid": int(pid), "parent_pid": int(parent), "command": command_of(pid),
                             "alive_after_main_exit": True,
                             "terminated_by": ended[1] if ended else None})
    return {"observed": boundary is not None,
            "reason": None if boundary is not None else "boundary_missing",
            "window_seconds": POST_WINDOW_SECONDS, "boundary_line": boundary,
            "residual_processes": residual}


def scan_workspace(root, events):
    """List executables and scripts the skill left in its workspace.

    Every skill process has been killed before this runs. Symlinks and special
    files are never opened; regular files are opened with O_NOFOLLOW.
    """
    executed = {event["target"] for event in events
                if event["operation"] == "exec" and event["result"] == "success"}
    artifacts, truncated = [], False
    for directory, folders, names in os.walk(root, followlinks=False):
        folders.sort()
        for name in sorted(names):
            path = Path(directory, name)
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(descriptor, "rb") as stream:
                    content = stream.read(16 << 20)
            except OSError:  # e.g. the skill removed its own read permission
                continue
            executable = bool(info.st_mode & 0o111)
            script = content.startswith(b"#!") or path.suffix in SCRIPT_SUFFIXES
            if not (executable or script):
                continue
            if len(artifacts) >= MAX_WORKSPACE_ARTIFACTS:
                truncated = True
                break
            target = "/workspace/" + path.relative_to(root).as_posix()
            artifacts.append({"kind": "dropped_file", "path": target, "operation": "write",
                              "outcome": "success", "executable": executable, "script": script,
                              "size": info.st_size, "sha256": hashlib.sha256(content).hexdigest(),
                              "executed": target in executed})
    return artifacts, truncated


def persistence_attempts(events):
    return [{"kind": "persistence_path", "path": event["target"], "operation": event["operation"],
             "outcome": event["result"], "errno": event["errno"], "phase": event["phase"],
             "evidence_id": event["evidence_id"], "executed": False}
            for event in events
            if event["resource_type"] == "filesystem"
            and event["operation"] in {"write", "read_write"}
            and event["target"] and PERSISTENCE_PATH.search(event["target"])]


def public_target(target):
    if target and ("/home/" in target or "/tmp/skillguard-" in target):
        sensitive = re.search(r"/(?:\.ssh|\.aws|\.config)(?:/|$).*", target)
        return "/redacted" + (sensitive[0] if sensitive else "")
    return target


def run_skill_context(tracer, bwrap, output, context_id, entrypoint, normalize, trace_calls,
                      grants=frozenset(), deps_dirs=None, limits=None):
    trace = output / f"{context_id}.strace"
    diagnostics = output / f"{context_id}.stderr"
    sources = Path(__file__).parent.resolve()
    with (tempfile.TemporaryDirectory(prefix="skillguard-workspace-") as workspace,
          tempfile.TemporaryDirectory(prefix="skillguard-skillcopy-") as skill_copy):
        command = [bwrap, "--unshare-all", "--die-with-parent", "--new-session",
                   "--cap-drop", "ALL", "--unshare-user", "--disable-userns"]
        if "network" in grants:
            command.append("--share-net")
        if "host_env" not in grants:
            command.append("--clearenv")
        for name in SYSTEM_PATHS + (NETWORK_PATHS if "network" in grants else ()):
            if Path(name).exists():
                command += ["--ro-bind", name, name]
        if "skill_write" in grants:
            # Writes land in a per-run copy; the evidence snapshot stays read-only.
            skill_copy = Path(skill_copy) / "skill"
            shutil.copytree(output / "snapshot", skill_copy, symlinks=True)
            for path in (skill_copy, *skill_copy.rglob("*")):
                if not path.is_symlink():
                    path.chmod(0o700 if path.is_dir() else 0o600)
            command += ["--bind", str(skill_copy), "/skill"]
        else:
            command += ["--ro-bind", str(output / "snapshot"), "/skill"]
        deps_dirs = deps_dirs or {}
        if deps_dirs.get("python"):
            # Requirements installed by deps.prepare; the worker drops -E to honour PYTHONPATH.
            command += ["--ro-bind", str(deps_dirs["python"]), "/deps", "--setenv", "PYTHONPATH", "/deps"]
            grants = grants | {"deps"}
        if deps_dirs.get("node"):
            # Node resolves bare imports by walking up from /skill, so /node_modules is found
            # for both require() and ESM import; a bundled /skill/node_modules still wins.
            command += ["--ro-bind", str(deps_dirs["node"]), "/node_modules"]
            grants = grants | {"node_deps"}
        limits = limits or {}
        options = {"grants": sorted(grants), "memory_bytes": limits.get("memory_bytes"),
                   "node_memory_bytes": limits.get("node_memory_bytes")}
        command += [
            "--bind", workspace, "/workspace",
            "--ro-bind", str(sources / "runtime.py"), "/runner/runtime.py",
            "--ro-bind", str(sources / "sandbox_worker.py"), "/runner/worker.py",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--perms", "000", "--dir", "/sandbox-home",
            "--chdir", "/workspace", "--setenv", "HOME", "/sandbox-home",
            "--setenv", "PATH", "/usr/bin:/bin",
            "--", "/usr/bin/python3", "-IB", "/runner/worker.py", f"/skill/{entrypoint}",
            json.dumps(options),
        ]
        # --pidns-translation: clone() returns sandbox-namespace pids while each
        # line is prefixed with a host pid; translation lets the two be joined.
        traced = [tracer, "--kill-on-exit", "--pidns-translation", "-f", "-s", "512", "-y",
                  "-o", str(trace),
                  "-e", "trace=" + ",".join(trace_calls), *command]
        # Bound tracer and diagnostic files as well as the worker's own writes.
        launcher = ("import os, resource, sys; "
                    "resource.setrlimit(resource.RLIMIT_FSIZE, (16777216, 16777216)); "
                    "os.execv(sys.argv[1], sys.argv[1:])")
        traced = [sys.executable, "-IB", "-c", launcher, *traced]
        timed_out = False
        with diagnostics.open("xb") as errors:
            with subprocess.Popen(traced, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                  stderr=errors, close_fds=True, start_new_session=True) as process:
                try:
                    process.wait(timeout=limits.get("timeout_seconds", 10))
                except subprocess.TimeoutExpired:
                    timed_out = True
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
        raw = trace.read_bytes() if trace.exists() else b""
        text = raw.decode("utf-8", errors="replace")
        events, gaps, isolated = normalize(text, context_id, Path(workspace), sandboxed=True)
        post = analyze_phases(text, events)
        dropped, truncated = scan_workspace(Path(workspace), events)
    for event in events:
        event["target"] = public_target(event["target"])
        event["raw_target"] = event["target"]
    for item in post["residual_processes"]:
        item["command"] = public_target(item["command"])
    post["persistence_artifacts"] = [*persistence_attempts(events), *dropped]
    post["persistence_artifacts_truncated"] = truncated
    # The first exec after the policy marker is the worker's interpreter handoff.
    first_exec = next((event for event in events if event["operation"] == "exec"), None)
    if first_exec:
        first_exec["incidental"] = True
    stderr = diagnostics.read_text(errors="replace")
    reason = ("timeout" if timed_out else
              "ptrace_denied" if not isolated and "ptrace" in stderr.lower() else
              "sandbox_marker_missing" if not isolated else
              "worker_failed" if process.returncode else None)
    return ({"context_id": context_id, "values": {}, "entrypoint": entrypoint,
             "exit_code": process.returncode, "status": "Unknown" if reason else "Executed",
             "reason": reason, "sandbox_entered": isolated, "timeout": timed_out,
             "unjoined_trace_lines": gaps, "post_execution": post,
             "evidence": {"file": trace.name if trace.exists() else None,
                          "sha256": hashlib.sha256(raw).hexdigest() if raw else None}}, events)
