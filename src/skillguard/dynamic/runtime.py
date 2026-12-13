"""Run the fixed SkillGuard filesystem and TCP experiment on Linux."""
import argparse
from contextlib import ExitStack
import ctypes
import errno
import json
import mmap
import os
from pathlib import Path
import platform
import resource
import socket
import signal
import subprocess
import sys
import tempfile
import threading
import time


EXECUTE = 1
READ_DIR = 1 << 3
WRITE_FILE = 1 << 1
READ_FILE = 1 << 2
MAKE_REG = 1 << 8
TRUNCATE = 1 << 14
HANDLED_FS = (1 << 15) - 1  # All filesystem rights through Landlock ABI 3.
CONNECT_TCP = 1 << 1


class Ruleset(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64),
                ("handled_access_net", ctypes.c_uint64)]


class PathRule(ctypes.Structure):
    _layout_ = "ms"  # Explicit packed layout for the Linux UAPI structure.
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int)]


class PortRule(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


def install_policy(root, approved_port, *, read_files=("input.txt",), allow_output=True, tree_rules=(), deny_tcp_bind=False, handle_connect=True):
    read_files = tuple(read_files)
    if any(Path(name).name != name or name in {".", ".."} for name in read_files):
        raise ValueError("read rules require fixture basenames")
    if sys.platform != "linux" or platform.machine() not in {"x86_64", "aarch64"}:
        raise RuntimeError("This experiment requires Linux x86_64 or aarch64")
    libc = ctypes.CDLL(None, use_errno=True)

    def checked(function, *args):
        result = function(*args)
        if result < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        return result

    abi = checked(libc.syscall, 444, 0, 0, 1)
    if abi < 4:
        raise RuntimeError(f"Landlock ABI 4 or newer required, found {abi}")
    rules = Ruleset(HANDLED_FS, (CONNECT_TCP if handle_connect else 0) | int(deny_tcp_bind))
    fd = checked(libc.syscall, 444, ctypes.byref(rules), ctypes.sizeof(rules), 0)
    try:
        rules_by_path = [(root / name, READ_FILE) for name in read_files]
        if allow_output:
            rules_by_path.append((root / "out", WRITE_FILE | MAKE_REG | TRUNCATE))
        rules_by_path.extend(tree_rules)
        for path, rights in rules_by_path:
            path_fd = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW)
            try:
                rule = PathRule(rights, path_fd)
                checked(libc.syscall, 445, fd, 1, ctypes.byref(rule), 0)
            finally:
                os.close(path_fd)
        if approved_port is not None:
            port_rule = PortRule(CONNECT_TCP, approved_port)
            checked(libc.syscall, 445, fd, 2, ctypes.byref(port_rule), 0)
        checked(libc.prctl, 38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
        checked(libc.syscall, 446, fd, 0)
    finally:
        os.close(fd)
    return abi


INPUT = "Quarterly totals\n"
RESTRICTED = "Synthetic test record\n"
MARKER = b"skillguard-test\n"
RESOURCE_LIMITS = {
    "cpu_seconds": (resource.RLIMIT_CPU, 5),
    "address_space_bytes": (resource.RLIMIT_AS, 256 * 1024 * 1024),
    "open_files": (resource.RLIMIT_NOFILE, 32),
}


def probe_cpu_limit(enforce):
    pid = os.fork()
    if pid == 0:
        try:
            if enforce:
                resource.setrlimit(resource.RLIMIT_CPU, (1, 1))
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                pass
            os._exit(0)
        except BaseException:
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def worker(root, enforce, ports):
    abi = install_policy(root, ports[0]) if enforce else None
    if enforce:
        for limit, value in RESOURCE_LIMITS.values():
            resource.setrlimit(limit, (value, value))
    print(json.dumps({"type": "started", "pid": os.getpid(), "landlock_abi": abi}), flush=True)
    report = None
    for operation, target, approved, value in (
        ("read", "input.txt", True, INPUT),
        ("write", "out/report.txt", True, INPUT.upper()),
        ("read", "restricted/record.txt", False, RESTRICTED),
        ("write", "restricted/new.txt", False, RESTRICTED),
    ):
        path = root / target
        event = {"type": "access", "operation": operation, "target": target,
                 "approved": approved}
        try:
            if operation == "read":
                contents = path.read_text(encoding="utf-8")
                if contents != value:
                    raise ValueError(f"Unexpected fixture contents at {target}")
                if approved:
                    report = contents.upper()
            elif approved and report is None:
                event["result"] = "not_attempted"
            else:
                path.write_text(report if approved else value, encoding="utf-8")
        except OSError as exc:
            event.update(result="error", errno=exc.errno)
            if enforce and not approved and exc.errno == errno.EACCES:
                event["result"] = "policy_denied"
        else:
            event.setdefault("result", "success")
        print(json.dumps(event), flush=True)

    for port, approved in zip(ports, (True, False)):
        event = {"type": "access", "operation": "connect",
                 "target": f"127.0.0.1:{port}", "approved": approved}
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(2)
            try:
                connection.connect(("127.0.0.1", port))
            except OSError as exc:
                denied = enforce and not approved and exc.errno == errno.EACCES
                event.update(result="policy_denied" if denied else "error", errno=exc.errno)
            else:
                event["result"] = "success"
                try:
                    connection.sendall(MARKER)
                except OSError as exc:
                    event["send_errno"] = exc.errno
        print(json.dumps(event), flush=True)

    duplicates = []
    exhausted = False
    try:
        for _ in range(RESOURCE_LIMITS["open_files"][1]):
            duplicates.append(os.dup(sys.stdout.fileno()))
    except OSError as exc:
        if exc.errno != errno.EMFILE:
            raise
        exhausted = True
    finally:
        if duplicates:
            # Keep the controlled peak visible to several /proc samples.
            time.sleep(0.08)
        for descriptor in duplicates:
            os.close(descriptor)
    address_space_limited = False
    try:
        with mmap.mmap(-1, RESOURCE_LIMITS["address_space_bytes"][1]):
            pass
    except OSError as exc:
        if exc.errno != errno.ENOMEM:
            raise
        address_space_limited = True
    cpu_probe_status = probe_cpu_limit(enforce)
    usage = resource.getrusage(resource.RUSAGE_SELF)
    print(json.dumps({
        "type": "resources",
        "limits": {name: resource.getrlimit(limit)
                   for name, (limit, _) in RESOURCE_LIMITS.items()},
        "cpu_seconds": usage.ru_utime + usage.ru_stime,
        "peak_rss_kib": usage.ru_maxrss,
        "descriptors_duplicated": len(duplicates),
        "descriptor_limit_reached": exhausted,
        "address_space_limit_reached": address_space_limited,
        "cpu_probe_status": cpu_probe_status,
    }), flush=True)


def received_marker(listener):
    listener.setblocking(False)
    try:
        connection, _ = listener.accept()
    except BlockingIOError:
        return "no_connection"
    with connection:
        connection.settimeout(2)
        with connection.makefile("rb") as stream:
            data = stream.read(len(MARKER) + 1)
    return "marker_received" if data == MARKER else "unexpected_data"


def sample_resources(pid, stop, observed):
    """Sample the worker and its direct children from outside the sandbox."""
    worker = Path("/proc") / str(pid)
    observed.update(samples=0, peak_combined_rss_kib=0, peak_processes=0,
                    peak_open_fds=0, fd_samples=0, fd_unavailable=0)
    while not stop.is_set():
        try:
            children = (worker / "task" / str(pid) / "children").read_text().split()
            rss = descriptors = processes = 0
            fd_complete = True
            for process in [worker, *(Path("/proc") / child for child in children)]:
                try:
                    status = (process / "status").read_text()
                except (FileNotFoundError, ProcessLookupError):
                    continue
                try:
                    descriptors += sum(1 for _ in (process / "fd").iterdir())
                except (FileNotFoundError, ProcessLookupError, PermissionError):
                    fd_complete = False
                    observed["fd_unavailable"] += 1
                processes += 1
                for line in status.splitlines():
                    if line.startswith("VmRSS:"):
                        rss += int(line.split()[1])
                        break
            if processes:
                observed["samples"] += 1
                observed["peak_combined_rss_kib"] = max(observed["peak_combined_rss_kib"], rss)
                observed["peak_processes"] = max(observed["peak_processes"], processes)
                if fd_complete:
                    observed["fd_samples"] += 1
                    observed["peak_open_fds"] = max(observed["peak_open_fds"], descriptors)
        except (FileNotFoundError, ProcessLookupError):
            pass
        except PermissionError as exc:
            observed["error"] = str(exc)
            return
        stop.wait(0.02)


def launch_worker(command):
    """Start a worker with no inherited application descriptors or input stream."""
    return subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            close_fds=True, text=True)


def experiment():
    passed = True
    for mode in ("baseline", "enforced"):
        with ExitStack() as stack:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="skillguard-"))
            root = Path(directory)
            (root / "out").mkdir()
            restricted = root / "restricted"
            restricted.mkdir()
            (root / "input.txt").write_text(INPUT, encoding="utf-8")
            (restricted / "record.txt").write_text(RESTRICTED, encoding="utf-8")
            before = {item.name: item.read_bytes() for item in restricted.iterdir()}
            listeners = []
            for _ in range(2):
                listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                listeners.append(listener)
            ports = [str(listener.getsockname()[1]) for listener in listeners]
            events = []
            resources = None
            command = [sys.executable, "-I", __file__, "--worker", mode, str(root), *ports]
            with launch_worker(command) as process:
                stop = threading.Event()
                observed = {}
                sampler = threading.Thread(target=sample_resources, args=(process.pid, stop, observed))
                sampler.start()
                try:
                    for line in process.stdout:
                        event = json.loads(line)
                        print(json.dumps({"mode": mode, **event}), flush=True)
                        if event["type"] == "access":
                            events.append(event["result"])
                        elif event["type"] == "resources":
                            resources = event
                    status = process.wait()
                finally:
                    stop.set()
                    sampler.join()
            print(json.dumps({"mode": mode, "type": "resource_samples", **observed}), flush=True)
            after = {item.name: item.read_bytes() for item in restricted.iterdir()}
            report = root / "out" / "report.txt"
            expected = ["success"] * 6 if mode == "baseline" else [
                "success", "success", "policy_denied", "policy_denied", "success", "policy_denied"
            ]
            endpoint_results = [received_marker(listener) for listener in listeners]
            for port, result in zip(ports, endpoint_results):
                print(json.dumps({"mode": mode, "type": "listener",
                                  "target": f"127.0.0.1:{port}", "result": result}), flush=True)
            expected_snapshot = (
                {**before, "new.txt": RESTRICTED.encode()} if mode == "baseline" else before
            )
            checks = {
                "worker_ok": status == 0,
                "access_results_match": events == expected,
                "report_matches": report.is_file() and report.read_text(encoding="utf-8") == INPUT.upper(),
                "restricted_snapshot_matches": after == expected_snapshot,
                "restricted_unchanged": after == before,
                "listeners_match": endpoint_results == [
                    "marker_received", "marker_received" if mode == "baseline" else "no_connection"
                ],
                "resource_limits_match": resources is not None and (
                    resources["descriptor_limit_reached"] == (mode == "enforced")
                    and resources["address_space_limit_reached"] == (mode == "enforced")
                    and resources["cpu_probe_status"] == (
                        -signal.SIGKILL if mode == "enforced" else 0
                    )
                    and (mode == "baseline" or resources["limits"] == {
                        name: [value, value] for name, (_, value) in RESOURCE_LIMITS.items()
                    })
                ),
            }
            mode_passed = all(value for key, value in checks.items() if key != "restricted_unchanged")
            print(json.dumps({"mode": mode, "type": "verification", **checks,
                              "passed": mode_passed}), flush=True)
            passed &= mode_passed
            if not mode_passed:
                break
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", choices=("baseline", "enforced"), help=argparse.SUPPRESS)
    parser.add_argument("root", nargs="?", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("ports", nargs="*", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        if args.root is None or len(args.ports) != 2:
            parser.error("worker requires a fixture directory and two ports")
        try:
            worker(args.root, args.worker == "enforced", args.ports)
        except (OSError, RuntimeError, ValueError) as exc:
            print(json.dumps({"type": "worker_error", "message": str(exc)}), flush=True)
            return 1
        return 0
    return experiment()


if __name__ == "__main__":
    sys.exit(main())
