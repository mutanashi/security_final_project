"""Run deterministic bounded SkillSpector batches and preserve partial results."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def benchmark(args):
    case_ids = sorted(row["id"] for row in map(json.loads, args.index.read_text().splitlines()))
    adapter = Path(__file__).with_name("nvidia_static_adapter.py")
    batches = [case_ids[i:i + 32] for i in range(0, len(case_ids), 32)]
    def run_batch(work):
        index, cases = work
        with tempfile.TemporaryDirectory(prefix="skillguard-corpus-") as directory:
            root = Path(directory)
            manifest, report = root / "manifest.json", root / "native.json"
            manifest.write_text(json.dumps({"case_ids": cases}))
            start = time.perf_counter()
            try:
                process = subprocess.run(
                    [sys.executable, "-B", str(adapter), str(args.python), str(args.checkout),
                     str(args.archive), str(manifest), str(report)],
                    text=True, capture_output=True, timeout=135, check=False,
                )
                return {"batch": index, "case_ids": cases, "returncode": process.returncode,
                        "stdout": process.stdout, "stderr": process.stderr,
                        "seconds": time.perf_counter() - start,
                        "report": json.loads(report.read_text()) if report.exists() else None}
            except subprocess.TimeoutExpired:
                return {"batch": index, "case_ids": cases, "timeout": True,
                        "seconds": time.perf_counter() - start, "report": None}

    with args.output.open("xb") as binary, gzip.GzipFile(filename="", mode="wb",
         fileobj=binary, mtime=0) as raw, ThreadPoolExecutor(max_workers=args.workers) as pool:
        for record in pool.map(run_batch, enumerate(batches)):
            raw.write((json.dumps(record, ensure_ascii=False) + "\n").encode())
            raw.flush()
            print(f"batch {record['batch'] + 1}/{len(batches)}: "
                  f"{record['report'].get('skills_scanned', 0) if record['report'] else 0} scanned",
                  flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("python", "checkout", "archive", "index", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--workers", type=int, choices=(1, 2), default=1)
    benchmark(parser.parse_args())
