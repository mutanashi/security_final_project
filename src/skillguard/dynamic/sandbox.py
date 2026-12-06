"""Run skill entrypoints under strace, Bubblewrap and Landlock."""

import hashlib
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import sys

from .sandbox_worker import SYSTEM_PATHS


def public_target(target):
    if target and ("/home/" in target or "/tmp/skillguard-" in target):
        sensitive = re.search(r"/(?:\.ssh|\.aws|\.config)(?:/|$).*", target)
        return "/redacted" + (sensitive[0] if sensitive else "")
    return target


def run_skill_context(tracer, bwrap, output, context_id, entrypoint, normalize, trace_calls):
    trace = output / f"{context_id}.strace"
    diagnostics = output / f"{context_id}.stderr"
    sources = Path(__file__).parent.resolve()
    with tempfile.TemporaryDirectory(prefix="skillguard-workspace-") as workspace:
        command = [bwrap, "--unshare-all", "--die-with-parent", "--new-session",
                   "--clearenv", "--cap-drop", "ALL", "--unshare-user", "--disable-userns"]
        for name in SYSTEM_PATHS:
            if Path(name).exists():
                command += ["--ro-bind", name, name]
        command += [
            "--ro-bind", str(output / "snapshot"), "/skill",
            "--bind", workspace, "/workspace",
            "--ro-bind", str(sources / "runtime.py"), "/runner/runtime.py",
            "--ro-bind", str(sources / "sandbox_worker.py"), "/runner/worker.py",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--perms", "000", "--dir", "/sandbox-home",
            "--chdir", "/workspace", "--setenv", "HOME", "/sandbox-home",
            "--setenv", "PATH", "/usr/bin:/bin",
            "--", "/usr/bin/python3", "-IB", "/runner/worker.py", f"/skill/{entrypoint}",
        ]
        traced = [tracer, "--kill-on-exit", "-f", "-s", "512", "-y", "-o", str(trace),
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
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
        raw = trace.read_bytes() if trace.exists() else b""
        events, gaps, isolated = normalize(raw.decode("utf-8", errors="replace"), context_id,
                                          Path(workspace), sandboxed=True)
    for event in events:
        event["target"] = public_target(event["target"])
        event["raw_target"] = event["target"]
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
             "unjoined_trace_lines": gaps,
             "evidence": {"file": trace.name if trace.exists() else None,
                          "sha256": hashlib.sha256(raw).hexdigest() if raw else None}}, events)
