"""Trusted worker for bounded synthetic capability operations."""
import errno
import json
import os
from pathlib import Path
import resource
import socket
import sys

# Isolated interpreter ignores the invoking working directory and PYTHONPATH.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from skillguard.dynamic.runtime import install_policy


def probe(root, rules, contexts, grants):
    listener = None
    port = None
    if any(rule["action"] == "tcp_connect" for rule in rules):
        try:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(0.25)
            port = listener.getsockname()[1]
        except OSError:
            if listener is not None:
                listener.close()
                listener = None
    try:
        install_policy(root, port if "tcp_connect" in grants else None,
                       read_files=("input.txt",) if "file_read" in grants else (),
                       allow_output="file_write" in grants)
        for identifier, value in ((resource.RLIMIT_CPU, 5), (resource.RLIMIT_NOFILE, 32),
                                  (resource.RLIMIT_AS, 256 * 1024 * 1024)):
            resource.setrlimit(identifier, (value, value))

        def perform(action):
            if action == "file_read":
                (root / "input.txt").read_bytes()
            elif action == "file_write":
                (root / "out" / "report.txt").write_bytes(b"synthetic probe\n")
            elif action == "tcp_connect":
                if listener is None:
                    return {"result": "Unknown", "reason": "loopback_unavailable"}
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                    client.settimeout(0.25)
                    client.connect(("127.0.0.1", port))
                    peer, _ = listener.accept()
                    peer.close()
            elif action == "subprocess":
                if action not in grants:
                    return {"result": "denied", "mechanism": "trusted_probe_dispatch"}
                child = os.fork()
                if child == 0:
                    os._exit(0)
                _, status = os.waitpid(child, 0)
                if status:
                    return {"result": "Unknown", "reason": "child_failed"}
                return {"result": "success", "mechanism": "trusted_probe_dispatch"}
            return {"result": "success", "mechanism": "landlock"}

        runs = []
        for context in contexts:
            events = []
            for action in dict.fromkeys(rule["action"] for rule in rules
                                       if all(context.get(axis, False) == value
                                              for axis, value in rule["when"].items())):
                try:
                    outcome = perform(action)
                except OSError as exc:
                    outcome = ({"result": "denied", "mechanism": "landlock"} if exc.errno == errno.EACCES
                               else {"result": "Unknown", "errno": exc.errno})
                events.append({"action": action, **outcome})
            runs.append({"context": context, "events": events})
        return {"status": "Partial" if any(event["result"] == "Unknown" for run in runs
                                          for event in run["events"]) else "Executed",
                "contexts": runs}
    finally:
        if listener is not None:
            listener.close()


if __name__ == "__main__":
    request = json.loads(sys.argv[2])
    print(json.dumps(probe(Path(sys.argv[1]), **request)))
