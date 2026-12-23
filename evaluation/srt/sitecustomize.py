"""Ground truth for the sandbox-runtime comparison, independent of either tool:
a Python audit hook that appends what the Skill's Python process (and its children)
opened, connected to and sent. Loaded through PYTHONPATH; writes JSON lines to
$SG_AUDIT_LOG (a file in the writable workspace)."""
import json
import os
import sys

_LOG = os.environ.get("SG_AUDIT_LOG")
_WATCH = {"open", "socket.connect", "socket.sendto", "socket.getaddrinfo", "subprocess.Popen", "os.exec",
          "os.posix_spawn", "os.fork"}


def _hook(event, args):
    if event not in _WATCH or not _LOG:
        return
    try:
        if event == "open":
            path, mode = args[0], args[1]
            if not isinstance(path, str) or path.startswith(("/usr/", "/proc/self/fd", "/etc/ld")) or ".pyc" in path:
                return
            detail = {"path": path, "mode": mode}
        elif event in ("socket.connect", "socket.sendto"):
            detail = {"address": repr(args[-1])}
        elif event == "socket.getaddrinfo":
            detail = {"host": str(args[0])[:120]}
        else:
            detail = {"what": repr(args[0])[:120] if args else ""}
        with open(_LOG, "a", encoding="utf-8") as handle:  # audit events from this open() are skipped below
            handle.write(json.dumps({"pid": os.getpid(), "event": event, **detail}) + "\n")
    except Exception:
        pass


_LOG_REAL = os.path.realpath(_LOG) if _LOG else None
_inner = _hook


def _guarded(event, args):
    if event == "open" and args and isinstance(args[0], str) and _LOG_REAL and os.path.realpath(args[0]) == _LOG_REAL:
        return
    _inner(event, args)


sys.addaudithook(_guarded)
