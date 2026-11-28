"""Run the pinned SkillSpector CLI in static-only mode on public manifests."""
import argparse
import json
import os
from pathlib import Path
import resource
import subprocess
import tempfile
import time
import zipfile


def run(args):
    with tempfile.TemporaryDirectory(prefix="skillguard-nvidia-") as directory:
        root = Path(directory)
        package_root = root / "samples"
        package_root.mkdir()
        with zipfile.ZipFile(args.archive) as archive:
            for case in json.loads(args.manifest.read_text())["case_ids"]:
                if not (case.startswith("case_") and case[5:].isdigit()):
                    raise ValueError("invalid case ID")
                skill = package_root / case
                skill.mkdir()
                with archive.open(f"skilltrustbench_556_v1_1/cases/{case}/SKILL.md") as source:
                    data = source.read(512 * 1024 + 1)
                if len(data) > 512 * 1024:
                    raise ValueError("Markdown size limit")
                (skill / "SKILL.md").write_bytes(data)
        env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(args.checkout.resolve() / "src"),
               "OMP_NUM_THREADS": "1", "OPENBLAS_NUM_THREADS": "1"}
        command = [str(args.python.absolute()), "-B", "-c",
                   "from skillspector.cli_entry import app; app()", "scan", str(package_root),
                   "--recursive", "--no-llm", "--format", "json",
                   "--output", str(args.output.resolve())]
        if args.max_skills is not None:
            command.extend(("--max-skills", str(args.max_skills)))
        resource.setrlimit(resource.RLIMIT_CPU, (60, 65))
        resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3))
        start = time.perf_counter()
        result = subprocess.run(command, env=env, timeout=120, check=False)
        print(json.dumps({"exit": result.returncode, "runtime_seconds": time.perf_counter() - start}))
        if not args.output.is_file():
            raise SystemExit(result.returncode or 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("python", "checkout", "archive", "manifest", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--max-skills", type=int)
    run(parser.parse_args())
