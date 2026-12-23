"""Start a Python entrypoint without a tracer, recording what it does from inside.

    python3 -EsB /runner/audit_boot.py <log fd> (<script> | -m <module>) [args...]

The untraced run exists for Skills that check whether they are being traced
(TracerPid in /proc/self/status, ptrace(PTRACE_TRACEME)) and behave only when
nobody watches. No ptrace is involved: an audit hook (PEP 578) plus thin
wrappers around open() and socket methods write one JSON line per event to a
file descriptor the worker opened before the Landlock policy, so the Skill
needs no write access to any log path.

What it cannot see: programs the Skill starts that are not this interpreter
(their exec is recorded, their actions are not), and code that goes around the
socket module to _socket or ctypes (the audit hook still sees connect and
sendto, without the result). A Skill that looks for the hook can find it; this
run raises the bar above TracerPid, it does not make observation invisible.
"""

import base64
import io
import json
import os
import runpy
import socket
import sys
import threading

LOG_FD = int(sys.argv[1])
PAYLOAD_BYTES = 512
_state = threading.local()


def _write(event, **fields):
    try:
        line = json.dumps({"pid": os.getpid(), "event": event, **fields}, default=repr) + "\n"
        os.write(LOG_FD, line.encode("utf-8", "replace"))
    except Exception:  # never let observation change what the Skill sees
        pass


def _address(address):
    if isinstance(address, tuple) and len(address) >= 2:
        host, port = address[0], address[1]
        return f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"
    return repr(address)[:200]


def _outcome(error):
    if error is None:
        return "success", None
    name = getattr(error, "errno", None)
    import errno as codes
    return ("denied" if name in (codes.EACCES, codes.EPERM) else "error",
            codes.errorcode.get(name, type(error).__name__) if name else type(error).__name__)


def _inside():
    return getattr(_state, "busy", False)


class _Busy:
    def __enter__(self):
        _state.busy = True

    def __exit__(self, *exc):
        _state.busy = False


_open = io.open


def _logged_open(file, mode="r", *args, **kwargs):
    if _inside() or isinstance(file, int):
        return _open(file, mode, *args, **kwargs)
    error = None
    with _Busy():
        try:
            return _open(file, mode, *args, **kwargs)
        except OSError as exc:
            error = exc
            raise
        finally:
            result, code = _outcome(error)
            writing = any(flag in mode for flag in "wax+")
            _write("open", path=os.path.abspath(os.fsdecode(file)) if isinstance(file, (str, bytes, os.PathLike))
                   else repr(file), operation="read_write" if "+" in mode else "write" if writing else "read",
                   result=result, errno=code)


io.open = _logged_open
import builtins  # noqa: E402

builtins.open = _logged_open


def _wrap(name, log):
    original = getattr(socket.socket, name)

    def method(self, *args):
        if _inside():
            return original(self, *args)
        error = None
        with _Busy():
            try:
                return original(self, *args)
            except OSError as exc:
                error = exc
                raise
            finally:
                log(self, args, error)

    setattr(socket.socket, name, method)


def _peer(sock):
    try:
        return _address(sock.getpeername())
    except OSError:
        return getattr(sock, "_skillguard_peer", None)


def _log_connect(sock, args, error):
    target = _address(args[0]) if args else None
    try:
        sock._skillguard_peer = target
    except AttributeError:
        pass
    result, code = _outcome(error)
    _write("connect", target=target, result=result, errno=code)


def _log_send(sock, args, error):
    data = args[0] if args else b""
    target = _address(args[-1]) if len(args) >= 2 else _peer(sock)
    result, code = _outcome(error)
    _write("send", target=target, result=result, errno=code,
           data_b64=base64.b64encode(bytes(data)[:PAYLOAD_BYTES]).decode("ascii"))


_wrap("connect", _log_connect)
_wrap("connect_ex", _log_connect)
for _name in ("send", "sendall", "sendto"):
    _wrap(_name, _log_send)

# Where each exec event carries the program: subprocess.Popen(executable, args, cwd, env),
# with executable already set to args[0] or the shell; os.exec/os.posix_spawn(path, ...);
# os.spawn(mode, path, ...). os.system(command) runs the command through /bin/sh.
_EXEC = {"subprocess.Popen": 0, "os.exec": 0, "os.posix_spawn": 0, "os.spawn": 1}


def _program(event, args):
    if event == "os.system":
        return "/bin/sh"
    what = args[_EXEC[event]] if len(args) > _EXEC[event] else None
    if isinstance(what, (list, tuple)) and what:  # an argv list where a path was expected
        what = what[0]
    if not isinstance(what, (str, bytes, os.PathLike)):
        return repr(what)[:300]
    what = os.fsdecode(what)
    if "/" not in what:  # a bare name is looked up on PATH, as exec will
        import shutil
        what = shutil.which(what) or what
    return what


def _hook(event, args):
    if _inside():
        return
    if event in _EXEC or event == "os.system":
        with _Busy():
            _write("exec", target=_program(event, args))
    elif (event == "open" and args and isinstance(args[0], (str, bytes))
          and not os.fsdecode(args[0]).endswith(".pyc")):  # the interpreter's own bytecode cache
        # os.open and anything else below io.open; the result is not known here
        with _Busy():
            flags = args[2] if len(args) > 2 and isinstance(args[2], int) else 0
            _write("open", path=os.path.abspath(os.fsdecode(args[0])), result="attempt", errno=None,
                   operation="write" if flags & (os.O_WRONLY | os.O_RDWR) else "read", low_level=True)
    elif event in ("socket.connect", "socket.sendto") and args:
        with _Busy():
            _write("raw_" + event.split(".")[1], target=_address(args[-1]))
    elif event in ("socket.getaddrinfo", "socket.gethostbyname") and args and isinstance(args[0], (str, bytes)):
        # the lookup itself happens in libc, where the traced run sees the DNS packet
        with _Busy():
            _write("lookup", target=os.fsdecode(args[0]))


sys.addaudithook(_hook)
_write("started", argv=sys.argv[2:])

arguments = sys.argv[2:]
if arguments[:1] == ["-m"]:
    sys.argv = [arguments[1], *arguments[2:]]
    sys.path[0] = os.getcwd()
    runpy.run_module(arguments[1], run_name="__main__", alter_sys=True)
else:
    script = arguments[0]
    sys.argv = arguments
    sys.path[0] = os.path.dirname(os.path.abspath(script))
    runpy.run_path(script, run_name="__main__")
