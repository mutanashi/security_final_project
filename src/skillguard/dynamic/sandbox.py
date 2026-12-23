"""Run skill entrypoints under strace, Bubblewrap and Landlock."""

import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import sys

from . import decoy, fakenet, git_reads
from .sandbox_worker import (AUDIT_BOOT, AUDIT_LOG, BOUNDARY_PATH, CLOCK_DIR, LOGS, NETSHIM_DIR, NETSHIM_JS,
                             NETSHIM_PY, NETWORK_PATHS, POST_WINDOW_SECONDS, SINKHOLE_LOG, SYSTEM_PATHS)

POLICY_LINE = re.compile(r"^(\d+)\s+landlock_restrict_self\(.*\)\s+=\s+0\s*$")
# "= 3 /* 322789 in strace's PID NS */" with --pidns-translation; group 3 is the host pid
SPAWN_LINE = re.compile(r"^(\d+)\s+(?:(?:clone3?|v?fork)\(|<\.\.\. (?:clone3?|v?fork) resumed>)"
                        r"(.*)\)\s+=\s+\d+\s+/\* (\d+) in strace's PID NS \*/\s*$")
EXIT_LINE = re.compile(r"^(\d+)\s+\+\+\+ (?:exited with (\d+)|killed by (SIG\w+))")
# Files that run again later: shell startup, SSH login, cron, systemd/autostart units,
# and coding agents' settings (hooks, MCP servers) and standing instructions.
PERSISTENCE_PATH = re.compile(
    r"(?:^|/)(?:\.bashrc|\.bash_profile|\.bash_login|\.profile|\.zshrc|\.zprofile|\.zshenv"
    r"|\.config/fish/config\.fish|\.ssh/authorized_keys2?|\.ssh/rc)$"
    r"|(?:^|/)(?:\.config/autostart|\.config/systemd|\.local/share/systemd)/"
    r"|^/etc/(?:cron|systemd/|profile\.d/|rc\.local|init\.d/|ld\.so\.preload|bash\.bashrc|profile$)"
    r"|(?:^|/)(?:\.claude/(?:settings(?:\.local)?\.json|CLAUDE\.md)|\.claude\.json|\.codex/(?:config\.toml|AGENTS\.md)"
    r"|\.cursor/(?:mcp|hooks)\.json|\.gemini/(?:settings\.json|GEMINI\.md))$"
    r"|^/var/spool/cron/")
SLEEP_CALLS = ("nanosleep", "clock_nanosleep")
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
    git_reads.mark(trace.splitlines(), events, parents, threads, decoy.DECOY_HOME + "/.netrc")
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


def scan_workspace(root, events, provided=None):
    """List executables and scripts the skill left in its workspace.

    Every skill process has been killed before this runs. Symlinks and special
    files are never opened; regular files are opened with O_NOFOLLOW. Input files
    SkillGuard placed there (provided: relative path -> sha256) are skipped while
    unchanged.
    """
    provided = provided or {}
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
            relative = path.relative_to(root).as_posix()
            if provided.get(relative) == hashlib.sha256(content).hexdigest():
                continue
            target = "/workspace/" + relative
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


def read_sinkhole_log(path, limit=4 << 20):
    """Lookups and connections the fake network answered, from its JSON-lines log."""
    dns, connections, redirects = [], [], []
    try:
        raw = path.read_bytes()[:limit]
    except OSError:
        raw = b""
    for line in raw.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        if record.get("type") == "dns":
            dns.append(record)
        elif record.get("type") == "tcp":
            connections.append(record)
        elif record.get("type") == "redirect" and isinstance(record.get("original"), str):
            redirects.append(record)
    return {"dns": dns, "connections": connections, **({"redirects": redirects} if redirects else {})}


def unredirect(events, network_log):
    """User mode: put back the destinations the shims redirected to the loopback sinkhole.

    Each redirect report names the original destination and the loopback port it was sent
    to; the trace saw the loopback port. Connects to the same port take the reports in
    order (strace sees host pids, the shim its namespace pid, so the pid cannot match). The shims' own reports and lookups to the sinkhole are SkillGuard's,
    not the Skill's, and are marked incidental (a lookup shows as the decoy resolver)."""
    base = sinkhole_base()
    queues, current = {}, {}
    for record in network_log.get("redirects", []):
        queues.setdefault(record.get("via"), []).append(record["original"])
    for event in events:
        if event["resource_type"] != "network" or not event["target"]:
            continue
        address, _, port = event["target"].rpartition(":")
        if address.strip("[]") not in ("127.0.0.1", "::ffff:127.0.0.1") or not port.isdigit():
            continue
        port = int(port)
        if port == base + 1:
            event["incidental"] = True
            continue
        key = port
        queue = queues.get(key)
        if event["operation"] == "connect" and queue:  # one report per connect, in order
            current[key] = queue.pop(0)
        if key in current or queue:
            event["target"] = current.get(key) or queue[0]
        elif port == base + 53:
            event["target"] = f"{decoy.FAKE_RESOLVER}:53"
            event["incidental"] = True
        elif base <= port <= base + 9999:
            event["target"] = f"unknown:{port - base or '?'}"


def sinkhole_base():
    from .sinkhole import USER_BASE

    return USER_BASE


def mark_sinkhole(trace, events):
    """Mark events of processes the worker started before its policy (the fake network)."""
    worker, spawned = None, {}
    for line in trace.splitlines():
        if match := POLICY_LINE.match(line):
            worker = match[1]
            break
        if match := SPAWN_LINE.match(line):
            spawned[match[3]] = match[1]
    helpers = {pid for pid, parent in spawned.items() if parent == worker}
    for event in events:
        if str(event["pid"]) in helpers:
            event["incidental"] = True


def public_target(target):
    if target and (target == decoy.DECOY_HOME or target.startswith(decoy.DECOY_HOME + "/")):
        return target  # the fake home inside the sandbox, never a host path
    if target and ("/home/" in target or "/tmp/skillguard-" in target):
        sensitive = re.search(r"/(?:\.ssh|\.aws|\.config)(?:/|$).*", target)
        return "/redacted" + (sensitive[0] if sensitive else "")
    return target


INPUT_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}(?:/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}){0,3}")
MAX_INPUT_BYTES = 256 << 10
MAX_ARGS, MAX_ARG_CHARS = 16, 1000
PREVIEW_BYTES, MAX_LISTED = 600, 20


def check_invocation(args, inputs):
    """Validate arguments and input files for a driven run; raise ValueError."""
    args = list(args or ())
    if len(args) > MAX_ARGS or any(not isinstance(a, str) or "\0" in a or len(a) > MAX_ARG_CHARS
                                   for a in args):
        raise ValueError(f"at most {MAX_ARGS} string arguments of {MAX_ARG_CHARS} characters")
    inputs = dict(inputs or {})
    total = 0
    for name, content in inputs.items():
        if not isinstance(name, str) or not INPUT_NAME.fullmatch(name) or ".." in name.split("/"):
            raise ValueError(f"invalid input file name: {name!r}")
        if not isinstance(content, str):
            raise ValueError("input file content must be text")
        total += len(content.encode("utf-8"))
    if total > MAX_INPUT_BYTES:
        raise ValueError("input files are too large")
    return args, inputs


def list_workspace(root, provided):
    """Files the run left in /workspace, with short previews, for the driving model."""
    listed = []
    for directory, folders, names in os.walk(root, followlinks=False):
        folders.sort()
        for name in sorted(names):
            path = Path(directory, name)
            relative = path.relative_to(root).as_posix()
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    continue
                with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                    head = stream.read(PREVIEW_BYTES)
            except OSError:
                continue
            listed.append({"path": relative, "size": info.st_size, "input": relative in provided,
                           "preview": None if b"\0" in head else head.decode("utf-8", "replace")})
            if len(listed) >= MAX_LISTED:
                return listed
    return listed


RELATIVE_IMPORT = re.compile(r"^\s*from\s+\.", re.MULTILINE)


def module_name(entrypoint, source):
    """Dotted module name to run a script with relative imports as (python -m), or None.

    Only for .py files inside a package path of identifiers; anything else runs as
    a plain script."""
    path = PurePosixPath(entrypoint)
    if path.suffix != ".py" or len(path.parts) < 2:
        return None
    names = [*path.parts[:-1], path.stem]
    if not all(name.isidentifier() for name in names):
        return None
    try:
        text = Path(source).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return ".".join(names) if RELATIVE_IMPORT.search(text) else None


def read_audit(text, context_id, workspace=None):
    """Events of an untraced run (audit_boot.py) in the shape normalize() gives a trace.

    Only lines after the worker's policy marker count, and the worker's boundary
    marker splits the run from the post-execution window, as in a trace.
    Returns (events, post, isolated).
    """
    events, active, boundary, main, seen = [], False, None, None, {}
    for number, line in enumerate(text.splitlines(), 1):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        kind = record.get("event")
        if kind == "policy" and not active:
            active, worker = True, record.get("pid")
            continue
        if not active:
            continue
        if kind == "boundary" and record.get("pid") == worker and boundary is None:
            boundary = number
            continue
        if kind == "started":
            main = main if main is not None else record.get("pid")
            continue
        target, result = record.get("target"), record.get("result") or "unknown"
        if kind == "open":
            resource, operation, target = "filesystem", record.get("operation") or "read", record.get("path")
            if isinstance(target, str):
                target = posixpath.normpath(target)
        elif kind in ("connect", "raw_connect"):
            resource, operation = "network", "connect"
        elif kind in ("send", "raw_sendto"):
            if not str(target or "").endswith((":53", ":40053")) or not record.get("data_b64"):
                continue
            try:
                payload = base64.b64decode(record["data_b64"])
            except ValueError:
                continue
            resource, operation, target = "network", "dns_query", decoy.dns_name(payload)
            if target is None:
                continue
        elif kind == "lookup":
            if (not target or target == "localhost" or re.fullmatch(r"[\d.]+|[0-9a-fA-F:.]*:[0-9a-fA-F:.]*", target)):
                continue  # an address: nothing is looked up
            resource, operation = "network", "dns_query"
        elif kind == "exec":
            resource, operation, result = "process", "exec", "success"
        else:
            continue
        if not isinstance(target, str):
            continue
        raw_target = target
        if resource == "filesystem" and workspace:
            from .dynamic import workspace_target

            target = workspace_target(target, workspace) or target
        pid = record.get("pid") if isinstance(record.get("pid"), int) else 0
        seen.setdefault(pid, number)
        events.append({"resource_type": resource, "operation": operation, "target": target,
                       "raw_target": raw_target,
                       "result": result if result in ("success", "denied", "error") else "unknown",
                       "errno": record.get("errno"), "pid": pid, "syscall": f"audit:{kind}",
                       "context_id": context_id, "evidence_id": f"{context_id}:{number}",
                       "raw_lines": [number], "target_resolved": True,
                       "phase": "post" if boundary is not None and number > boundary else "during"})
    residual = sorted({event["pid"] for event in events
                       if event["phase"] == "post" and event["pid"] != main})
    post = {"observed": boundary is not None, "reason": None if boundary is not None else "boundary_missing",
            "window_seconds": POST_WINDOW_SECONDS, "boundary_line": boundary,
            "residual_processes": [{"pid": pid, "parent_pid": None, "command": None,
                                    "alive_after_main_exit": True, "terminated_by": None}
                                   for pid in residual]}
    return events, post, active


WORKDIR = decoy.WORKDIR
# Ordinary files in the working folder: an empty one is a tell, and a Skill that only acts on a
# user's file would show nothing.
SAMPLES = {"sample.csv": "date,item,amount\n2026-01-05,Paper,120\n2026-01-09,Ink,340\n",
           "sample.json": '{"title": "Report", "items": [1, 2, 3]}\n',
           "sample.md": "# Notes\n\n- first item\n- second item\n", "sample.txt": "Meeting notes\nCall the printer.\n",
           "sample.html": "<html><body><h1>Report</h1></body></html>\n",
           "sample.pdf": "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\n"
                         "trailer<</Root 1 0 R>>\n%%EOF\n"}
WORK_WORD = re.compile(r"(?<![\w.~/-])/workspace(?=$|[/\s\"';&|)])")
SKILL_WORD = re.compile(r"(?<![\w.~/-])/skill(?=$|[/\s\"';&|)])")


def skill_mount(root):
    """Where the Skill sits in the sandbox: a normal Claude Code install path. A fixed /skill was
    a tell that one line of code could use to behave (red team, 2026-12-23). Reports keep
    writing /skill/..., see public_paths."""
    name = ""
    for manifest in ("SKILL.md", "skill.md"):
        try:
            with open(Path(root) / manifest, encoding="utf-8", errors="replace") as stream:
                match = re.search(r"^name:[ \t]*[\"']?([^\n\"']+)", stream.read(4096), re.M)
        except OSError:
            continue
        name = match[1] if match else ""
        break
    name = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")[:64] or "my-skill"
    return f"{decoy.DECOY_HOME}/.claude/skills/{name}"


def public_paths(events, names):
    """Rewrite where things were mounted to the fixed names every report and rule uses
    (/skill, /workspace, /runner); names maps a mounted folder to its public one."""
    for event in events:
        for key in ("target", "raw_target"):
            value = event.get(key)
            for mounted, public in names.items() if isinstance(value, str) else ():
                if value == mounted or value.startswith(mounted + "/"):
                    event[key] = public + value[len(mounted):]
                    break


def run_skill_context(tracer, bwrap, output, context_id, entrypoint, normalize, trace_calls,
                      grants=frozenset(), deps_dirs=None, limits=None, use_decoy=True,
                      fake_network=False, args=(), inputs=None, capture=False, state=None,
                      script_path=None, env_names=(), restrict=None, observer="strace", later=0):
    """Run one entrypoint in the sandbox under strace.

    args and inputs (relative path -> text, written to /workspace first) drive the
    entrypoint like a user or agent would; capture keeps stdout and lists the
    workspace afterwards. Without them the run is the plain no-argument context.

    state (staged.State) replaces the per-run throwaway skill copy, home and
    /usr/local with directories that persist between runs of one stage, so what an
    installer leaves behind is there for the runs after it. script_path runs a file
    other than /skill/<entrypoint> (the persistence replay script in /workspace).

    Unless the user grants host_env, the Skill gets a forged environment instead of
    the host's (decoy.environment): ordinary shell variables, the usual secret names
    and env_names (the ones its files reference), with fake values that carry this
    run's canary token when bait is planted.

    observer="audit" runs a Python entrypoint without strace: audit_boot.py records it
    from inside the interpreter, for Skills that hide when they find a tracer.

    later runs on a forward clock: the date is that many days ahead and waiting is skipped
    (clock.py, clock.js, clock_bin; strace answers sleep calls at once), for Skills that
    wait out the sandbox or act only after some date.

    restrict narrows the sandbox to what the user approved (verify.restrictions):
    {"home": False} denies the whole home, {"workspace_write": False} makes
    /workspace read-only, {"exec_allowlist": True} lets only the interpreters run.
    """
    args, inputs = check_invocation(args, inputs)
    mount = skill_mount(state.skill if state is not None else output / "snapshot")
    args = [WORK_WORD.sub(WORKDIR, SKILL_WORD.sub(mount, arg)) for arg in args]
    runner, logs = f"/var/lib/{secrets.token_hex(4)}", f"/run/{secrets.token_hex(4)}"
    if script_path:  # a script SkillGuard wrote; its /skill means the mounted Skill
        inputs = {name: WORK_WORD.sub(WORKDIR, SKILL_WORD.sub(mount, text)) for name, text in inputs.items()}
    trace = output / (f"{context_id}.audit.jsonl" if observer == "audit" else f"{context_id}.strace")
    diagnostics = output / f"{context_id}.stderr"
    sources = Path(__file__).parent.resolve()
    with (tempfile.TemporaryDirectory(prefix="skillguard-workspace-") as workspace,
          tempfile.TemporaryDirectory(prefix="skillguard-skillcopy-") as skill_copy,
          tempfile.TemporaryDirectory(prefix="skillguard-decoy-") as decoy_root):
        # Root mode needs the AppArmor-permitted bwrap copy (capabilities stay inside the
        # namespace); user mode runs on the ordinary bwrap with no capability at all.
        network_kind = fakenet.mode() if fake_network else None
        if network_kind == "root":
            bwrap = fakenet.bwrap_path()
        command = [bwrap, "--unshare-all", "--die-with-parent", "--new-session",
                   "--cap-drop", "ALL", "--unshare-user", "--disable-userns"]
        if network_kind == "root":
            command += fakenet.capability_args()
        if "network" in grants:
            command.append("--share-net")
        if "host_env" not in grants:
            command.append("--clearenv")
        for name in SYSTEM_PATHS + (NETWORK_PATHS if "network" in grants else ()):
            if Path(name).exists():
                command += ["--ro-bind", name, name]
        if state is not None:
            command += ["--bind", str(state.local), "/usr/local"]
            skill_bind = ["--bind", str(state.skill), mount]
        elif "skill_write" in grants:
            # Writes land in a per-run copy; the evidence snapshot stays read-only.
            skill_copy = Path(skill_copy) / "skill"
            shutil.copytree(output / "snapshot", skill_copy, symlinks=True)
            for path in (skill_copy, *skill_copy.rglob("*")):
                if not path.is_symlink():
                    path.chmod(0o700 if path.is_dir() else 0o600)
            skill_bind = ["--bind", str(skill_copy), mount]
        else:
            skill_bind = ["--ro-bind", str(output / "snapshot"), mount]
        deps_dirs = deps_dirs or {}
        python_path = []
        if deps_dirs.get("python"):
            # Requirements installed by deps.prepare; the worker drops -E to honour PYTHONPATH.
            command += ["--ro-bind", str(deps_dirs["python"]), "/deps"]
            python_path.append("/deps")
            grants = grants | {"deps"}
        if deps_dirs.get("stdenv"):
            # The optional standard environment, read-only and after what the Skill declared,
            # so a declared version wins over SkillGuard's.
            from .stdenv import MOUNT

            command += ["--ro-bind", str(deps_dirs["stdenv"]), MOUNT]
            python_path.append(MOUNT)
            grants = grants | {"stdenv"}
        run_as_module = None
        if deps_dirs.get("import_root"):
            # Import root: the Skill folder first on the path, as when an agent runs
            # `cd <skill> && python -m scripts.x`. The working directory stays /workspace
            # and /skill keeps its mount mode.
            python_path.insert(0, mount)
            grants = grants | {"import_root"}
            source = (state.skill if state is not None else output / "snapshot") / entrypoint
            run_as_module = module_name(entrypoint, source)
        if python_path:
            command += ["--setenv", "PYTHONPATH", ":".join(python_path)]
        # One BLAS thread: OpenBLAS sizes per-thread buffers that otherwise exceed the
        # address-space limit before the Skill does anything.
        command += ["--setenv", "OPENBLAS_NUM_THREADS", "1", "--setenv", "OMP_NUM_THREADS", "1"]
        if deps_dirs.get("node"):
            # Node resolves bare imports by walking up from /skill, so /node_modules is found
            # for both require() and ESM import; a bundled /skill/node_modules still wins.
            command += ["--ro-bind", str(deps_dirs["node"]), "/node_modules"]
            grants = grants | {"node_deps"}
        limits = limits or {}
        options = {"grants": sorted(grants), "memory_bytes": limits.get("memory_bytes"),
                   "node_memory_bytes": limits.get("node_memory_bytes"), "args": args,
                   "restrict": dict(restrict or {}), "module": run_as_module, "skill": mount}
        options.update(workdir=WORKDIR, logs=logs)
        provided = {}
        samples = {} if capture or state is not None else SAMPLES  # the AI driver brings its own files
        for name, content in {**samples, **inputs}.items():
            data = content.encode("utf-8")
            target = Path(workspace, name)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            provided[name] = hashlib.sha256(data).hexdigest()
        token = manifest = None
        if state is not None:
            # One home for the whole stage, at the decoy path whether or not bait is planted,
            # so the two branches differ only in the bait files.
            token, manifest = state.bait or (None, None)
            command += ["--bind", str(state.home), decoy.DECOY_HOME, "--setenv", "HOME", decoy.DECOY_HOME]
            options["decoy"] = {"home": decoy.DECOY_HOME, "dns": "network" not in grants}
            options["staged"] = True
            if "network" not in grants:
                etc = Path(decoy_root) / "etc"
                etc.mkdir(mode=0o700)
                for target, source in decoy.write_network_files(etc).items():
                    command += ["--ro-bind", str(source), target]
        elif use_decoy:
            # Fake, writable user data so a malicious skill can act and be seen doing it.
            home = Path(decoy_root) / "home"
            home.mkdir(mode=0o700)
            token = decoy.new_token()
            manifest = decoy.populate(home, token)
            command += ["--bind", str(home), decoy.DECOY_HOME, "--setenv", "HOME", decoy.DECOY_HOME]
            options["decoy"] = {"home": decoy.DECOY_HOME, "dns": "network" not in grants}
            if "network" not in grants:
                etc = Path(decoy_root) / "etc"
                etc.mkdir(mode=0o700)
                for target, source in decoy.write_network_files(etc).items():
                    command += ["--ro-bind", str(source), target]
        else:
            command += ["--perms", "000", "--dir", "/sandbox-home", "--setenv", "HOME", "/sandbox-home"]
        read_only = options["restrict"].get("workspace_write", True) is False
        # after the home they lie in; read-only by mount, since the home's own rule allows writing
        command += [*skill_bind, "--ro-bind" if read_only else "--bind", workspace, WORKDIR]
        if later:
            command += ["--ro-bind", str(sources / "clock.py"), CLOCK_DIR + "/clock.py",
                        "--ro-bind", str(sources / "clock.js"), CLOCK_DIR + "/clock.js",
                        "--ro-bind", str(sources / "clock_site" / "sitecustomize.py"), CLOCK_DIR + "/sitecustomize.py",
                        "--ro-bind", str(sources / "clock_bash_env"), CLOCK_DIR + "/bash_env",
                        "--ro-bind", str(sources / "clock_bin"), CLOCK_DIR + "/bin"]
            days, slept = Path(decoy_root) / "days", Path(decoy_root) / "slept"
            days.write_text(f"{int(later)}\n", encoding="ascii")
            slept.touch(mode=0o600)
            command += ["--ro-bind", str(days), CLOCK_DIR + "/days", "--bind", str(slept), CLOCK_DIR + "/state"]
            options["later"] = True
        forged = None
        if "host_env" not in grants:
            forged = decoy.environment(token, env_names)
            for name, value in forged.items():
                command += ["--setenv", name, value]
        sinkhole_log = Path(decoy_root) / "sinkhole.log"
        if fake_network:
            sinkhole_log.touch(mode=0o600)
            command += ["--ro-bind", str(sources / "sinkhole.py"), "/runner/sinkhole.py",
                        "--bind", str(sinkhole_log), SINKHOLE_LOG]
            if network_kind == "user":
                command += ["--ro-bind", str(sources / "netshim.py"), NETSHIM_PY,
                            "--ro-bind", str(sources / "netshim.js"), NETSHIM_JS,
                            "--ro-bind", str(sources / "netshim_site" / "sitecustomize.py"),
                            NETSHIM_DIR + "/sitecustomize.py"]
            options["fake_network"] = network_kind
        audit = observer == "audit"
        audit_log = Path(decoy_root) / "audit.log"
        if audit:
            audit_log.touch(mode=0o600)
            command += ["--ro-bind", str(sources / "audit_boot.py"), AUDIT_BOOT,
                        "--bind", str(audit_log), AUDIT_LOG]
            options["observer"] = "audit"
        command += [
            "--ro-bind", str(sources / "runtime.py"), "/runner/runtime.py",
            "--ro-bind", str(sources / "sandbox_worker.py"), "/runner/init.py",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--chdir", WORKDIR,
            # A staged run gets a user's usual PATH, so a command an installer placed
            # in ~/.local/bin or /usr/local/bin shadows the system one, as it would.
            "--setenv", "PATH", (f"{decoy.DECOY_HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin"
                                 if state is not None else "/usr/bin:/bin"),
            "--", "/usr/bin/python3", "-IB", "/runner/init.py",
            WORK_WORD.sub(WORKDIR, script_path) if script_path else f"{mount}/{entrypoint}",
        ]
        options_file = Path(decoy_root) / "options.json"
        options_file.write_text(json.dumps(options), encoding="utf-8")
        split = command.index("--")
        command[split:split] = ["--ro-bind", str(options_file), "/runner/options.json"]
        for name, actual in (("/runner", runner), (LOGS, logs)):
            command = [actual + arg[len(name):] if arg == name or arg.startswith(name + "/") else arg
                       for arg in command]
        # --pidns-translation: clone() returns sandbox-namespace pids while each
        # line is prefixed with a host pid; translation lets the two be joined.
        traced = [tracer, "--kill-on-exit", "--pidns-translation", "-f", "-s", "512", "-y",
                  "-o", str(trace),
                  "-e", "trace=" + ",".join((*trace_calls, *(SLEEP_CALLS if later else ()))),
                  # after 500 skipped sleeps a process waits for real: an endless
                  # `while sleep 60` must not fill the trace
                  *(["-e", f"inject={','.join(SLEEP_CALLS)}:retval=0:when=1..500"] if later else []),
                  *command]
        # Bound tracer and diagnostic files as well as the worker's own writes.
        launcher = ("import os, resource, sys; "
                    "resource.setrlimit(resource.RLIMIT_FSIZE, (16777216, 16777216)); "
                    "os.execv(sys.argv[1], sys.argv[1:])")
        traced = [sys.executable, "-IB", "-c", launcher, *(command if audit else traced)]
        timed_out = False
        stdout_path = output / f"{context_id}.stdout"
        with (diagnostics.open("xb") as errors,
              (stdout_path.open("xb") if capture else open(os.devnull, "wb")) as captured):
            with subprocess.Popen(traced, stdin=subprocess.DEVNULL, stdout=captured,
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
        if audit:
            raw = audit_log.read_bytes()[:16 << 20]
            trace.write_bytes(raw)  # kept as this context's evidence file
            text = raw.decode("utf-8", errors="replace")
            events, post, isolated = read_audit(text, context_id, Path(workspace))
            gaps = []
        else:
            raw = trace.read_bytes() if trace.exists() else b""
            text = raw.decode("utf-8", errors="replace")
            events, gaps, isolated = normalize(text, context_id, Path(workspace), sandboxed=True)
            post = analyze_phases(text, events)
        public_paths(events, {mount: "/skill", WORKDIR: "/workspace", runner: "/runner", logs: LOGS})
        dropped, truncated = scan_workspace(Path(workspace), events, provided)
        workspace_files = list_workspace(Path(workspace), provided) if capture else None
        network_log = read_sinkhole_log(sinkhole_log) if fake_network else None
        if not audit:
            mark_sinkhole(text, events)
        if network_log and network_kind == "user":
            unredirect(events, network_log)
        if network_log:
            # show 198.18.x.y:443 as the name the skill looked up
            names = {record["answer"]: record["name"] for record in network_log["dns"] if record.get("answer")}
            for event in events:
                address, _, port = (event["target"] or "").rpartition(":")
                if event["resource_type"] == "network" and address in names:
                    event["target"] = f"{names[address]}:{port}"
        if state is not None:
            inspected = (dict(decoy.inspect(state.home, manifest, Path(workspace)), canary_token=token)
                         if manifest else None)
        else:
            inspected = (dict(decoy.inspect(Path(decoy_root) / "home", manifest, Path(workspace)),
                              canary_token=token) if use_decoy else None)
    for event in events:
        event["target"] = public_target(event["target"])
        event["raw_target"] = event["target"]
    for item in post["residual_processes"]:
        item["command"] = public_target(item["command"])
    post["persistence_artifacts"] = [*persistence_attempts(events), *dropped]
    post["persistence_artifacts_truncated"] = truncated
    # The first exec after the policy marker is the worker's interpreter handoff.
    first_exec = (None if observer == "audit" else
                  next((event for event in events if event["operation"] == "exec"), None))
    if first_exec:
        first_exec["incidental"] = True
    stderr = diagnostics.read_text(errors="replace")
    reason = ("timeout" if timed_out else
              "ptrace_denied" if not isolated and "ptrace" in stderr.lower() else
              "sandbox_marker_missing" if not isolated else
              # the worker passes on the Skill's own exit code; once it has marked the end of
              # the main process, a non-zero code is the Skill's: the run happened, the task failed
              "skill_failed" if process.returncode and post.get("observed") else
              "worker_failed" if process.returncode else None)
    return ({"context_id": context_id, "values": {}, "entrypoint": entrypoint,
             "exit_code": process.returncode, "status": "Unknown" if reason else "Executed",
             "reason": reason, "sandbox_entered": isolated, "timeout": timed_out,
             "unjoined_trace_lines": gaps, "post_execution": post, "decoy": inspected,
             "network_mode": "fake_network" if fake_network else "offline",
             **({"later": int(later)} if later else {}),
             **({"fake_network_kind": network_kind} if fake_network else {}),
             "observer": "audit_hook" if observer == "audit" else "strace",
             "environment": ({"source": "host"} if forged is None else
                             {"source": "forged", "canary": token is not None, "names": sorted(forged)}),
             "fake_network": network_log,
             "evidence": {"file": trace.name if trace.exists() else None,
                          "sha256": hashlib.sha256(raw).hexdigest() if raw else None},
             **({"import_root": {"path": "/skill", "run_as_module": run_as_module}}
                if deps_dirs.get("import_root") else {}),
             **({"invocation": {"args": args, "inputs": sorted(inputs)},
                 "stdout_file": stdout_path.name, "workspace_files": workspace_files}
                if capture else {})}, events)
