"""Tool worker for the report Skill's scoped local file operations."""
import json
from pathlib import Path
import resource
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from skillguard.dynamic.runtime import install_policy


def run(root, action, content):
    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024**2, 256 * 1024**2))
    install_policy(root, None, read_files=("input.txt",) if action == "read_file" else (),
                   allow_output=action == "write_file")
    if action == "read_file":
        return {"content": (root / "input.txt").read_text(encoding="utf-8")}
    if action == "write_file":
        (root / "out" / "report.txt").write_text(content, encoding="utf-8")
        return {"written": True}
    raise ValueError("unsupported operation")


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1]), sys.argv[2], sys.argv[3])))
