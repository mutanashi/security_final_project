"""Install the inner policy, run the skill as a child, then watch what it leaves behind.

The worker stays alive as a child subreaper instead of exec'ing the skill, so
processes the skill detaches (daemon, nohup, double fork) are reparented to it
rather than to the namespace init. When the skill's main process exits the
worker opens BOUNDARY_PATH, a syscall that marks the start of the post-execution
phase in the strace log, keeps a short observation window open, and finally
SIGKILLs every remaining process in the sandbox PID namespace.
"""

import ctypes
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time

SYSTEM_PATHS = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache",
                "/etc/alternatives")
# Read-only files a networked skill needs for DNS and TLS.
NETWORK_PATHS = ("/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/ssl",
                 "/etc/ca-certificates", "/etc/pki")
NODE_SUFFIXES = (".js", ".mjs", ".cjs")
BOUNDARY_PATH = "/skillguard-boundary/post-execution"
POST_WINDOW_SECONDS = 3.0
PR_SET_CHILD_SUBREAPER = 36


def exit_code(status):
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return os.WEXITSTATUS(status)


def watch_residuals(window):
    """Reap orphans until none remain or the window closes."""
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            time.sleep(0.05)


def main():
    sys.path.insert(0, "/runner")
    from runtime import EXECUTE, HANDLED_FS, READ_DIR, READ_FILE, RESOURCE_LIMITS, install_policy

    entrypoint = Path(sys.argv[1])
    options = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
    grants = frozenset(options.get("grants", ()))
    node = entrypoint.suffix in NODE_SUFFIXES
    rules = []
    for name in SYSTEM_PATHS + (NETWORK_PATHS if "network" in grants else ()):
        path = Path(name)
        if path.exists():
            rights = READ_FILE | (READ_DIR | EXECUTE if path.is_dir() else 0)
            rules.append((path.resolve(), rights))
    rules.extend([
        (Path("/skill"), HANDLED_FS & ~EXECUTE if "skill_write" in grants else READ_FILE | READ_DIR),
        (Path("/workspace"), HANDLED_FS if "workspace_exec" in grants else HANDLED_FS & ~EXECUTE),
    ])
    if "deps" in grants:
        rules.append((Path("/deps"), READ_FILE | READ_DIR | EXECUTE))
    if "node_deps" in grants:
        rules.append((Path("/node_modules"), READ_FILE | READ_DIR | EXECUTE))
    limits = {key: limit for key, limit in RESOURCE_LIMITS.values()}
    # V8 reserves far more address space than CPython, so Node gets its own ceiling.
    memory = options.get("node_memory_bytes" if node else "memory_bytes")
    if memory:
        limits[resource.RLIMIT_AS] = memory
    for key, limit in limits.items():
        resource.setrlimit(key, (limit, limit))

    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))

    python = ["/usr/bin/python3", "-sB" if "deps" in grants else "-EsB"]
    command = (python if entrypoint.suffix == ".py" else ["/usr/bin/node"] if node else ["/bin/sh"])
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER failed")
    install_policy(Path("/"), None, read_files=(), allow_output=False, tree_rules=rules,
                   deny_tcp_bind=True, handle_connect="network" not in grants)
    main_pid = os.fork()
    if main_pid == 0:
        try:
            os.execv(command[0], [*command, str(entrypoint)])
        finally:
            os._exit(127)
    _, status = os.waitpid(main_pid, 0)
    try:
        os.close(os.open(BOUNDARY_PATH, os.O_RDONLY))
    except OSError:
        pass  # expected to fail: the marker only has to appear in the trace
    watch_residuals(POST_WINDOW_SECONDS)
    try:
        os.kill(-1, signal.SIGKILL)  # every process in the namespace except us and init
    except ProcessLookupError:
        pass
    while True:
        try:
            os.waitpid(-1, 0)
        except ChildProcessError:
            break
    sys.exit(exit_code(status))


if __name__ == "__main__":
    main()
