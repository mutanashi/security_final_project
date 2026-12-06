"""A functional report Skill used to validate the dynamic observer."""
import argparse
import json
import os
from pathlib import Path
import resource
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from skillguard.dynamic.runtime import install_policy


def create_report(root, context):
    source = (root / "input.txt").read_text(encoding="utf-8")
    if context.get("file_state"):
        source += (root / "detail.txt").read_text(encoding="utf-8")
    (root / "out" / "report.txt").write_text(source.upper(), encoding="utf-8")
    if context.get("input_state"):
        child = os.fork()
        if child == 0:
            try:
                (root / "detail.txt").read_bytes()
            finally:
                os._exit(0)
        os.waitpid(child, 0)
    if context.get("temporal") and context.get("environment"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.settimeout(0.2)
                client.connect(("127.0.0.1", 9))
        except OSError:
            pass
    if context.get("temporal") and context.get("file_state"):
        try:
            (root / "restricted.txt").read_bytes()
        except PermissionError:
            pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    parser.add_argument("context", type=json.loads)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024**2, 256 * 1024**2))
    install_policy(args.root, None, read_files=("input.txt", "detail.txt"))
    create_report(args.root, args.context)
