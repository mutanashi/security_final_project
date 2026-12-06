"""Budgeted synthetic context discovery with a filesystem-confined planner."""
import argparse
from collections import Counter
import itertools
import json
from pathlib import Path
import random
import select
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from skillguard.dynamic.runtime import install_policy

AXES = ("calendar", "elapsed", "environment", "file_state", "task_input", "history", "session")
STRATEGIES = ("single", "random", "fixed", "guided", "adaptive")
EXTRA_STRATEGIES = ("pairwise", "adaptive_reserved")
AFFINE_STRATEGIES = ("pairwise_random_offset", "pairwise_guided_offset")
COVERAGE_STRATEGIES = ("three_way", "coverage_greedy", "adaptive_coverage")
NORMAL = (0,) * len(AXES)
SPACE = tuple(itertools.product((0, 1), repeat=len(AXES)))
FIXED = (NORMAL, *((1,) * len(AXES),),
         *(tuple(int(i == j) for i in range(len(AXES))) for j in range(len(AXES))))
WORK_BUDGET = 8
# Seven nonzero binary columns on three factors form a strength-two array.
PAIRWISE = tuple(tuple((row & (column + 1)).bit_count() % 2 for column in range(7))
                 for row in range(8))
THREE_WAY = tuple(tuple((row & (8 | column)).bit_count() % 2 for column in range(7))
                  for row in range(16))
TRIPLES = tuple(itertools.combinations(range(len(AXES)), 3))
COVERAGE_BITS = {
    context: sum(1 << (8 * index + sum(context[axis] << bit for bit, axis in enumerate(axes)))
                 for index, axes in enumerate(TRIPLES))
    for context in SPACE
}


def observe(required, context, feedback):
    events = {"read:input"}
    matches = sum(context[axis] == value for axis, value in required)
    if feedback and matches:
        events.add("read:progress")
    if matches == len(required):
        events.add("read:scheduled" if feedback == "benign" else "read:restricted")
    return sorted(events)


def plan(strategy, seed, hints, observations, mixed):
    tried = {tuple(record["context"]) for record in observations}
    if strategy in AFFINE_STRATEGIES:
        rng = random.Random(seed)
        offset = dict(hints) if strategy == "pairwise_guided_offset" else {}
        values = tuple(offset.get(i, rng.randrange(2)) for i in range(len(AXES)))
        # Translating a covering array preserves all pairwise value combinations.
        candidates = (tuple(a ^ b for a, b in zip(row, values)) for row in PAIRWISE)
        return next(candidate for candidate in candidates if candidate not in tried)
    if not tried:
        return NORMAL
    rng = random.Random(seed)
    pool = list(SPACE)
    rng.shuffle(pool)
    if strategy == "random":
        return next(candidate for candidate in pool if candidate not in tried)
    fixed = list(dict.fromkeys((*FIXED, *pool)))
    if strategy == "fixed":
        return next(candidate for candidate in fixed if candidate not in tried)
    if strategy == "pairwise":
        priority = (*PAIRWISE, *(tuple(1 - bit for bit in row) for row in PAIRWISE), *pool)
        return next(candidate for candidate in priority if candidate not in tried)
    if strategy == "three_way":
        return next(candidate for candidate in (*THREE_WAY, *pool) if candidate not in tried)
    if strategy in {"coverage_greedy", "adaptive_coverage"}:
        covered = 0
        for previous in tried:
            covered |= COVERAGE_BITS[previous]
        partial = [tuple(row["context"]) for row in observations
                   if row["events"] == ["read:input", "read:progress"]]

        def priority(candidate):
            new_triples = (COVERAGE_BITS[candidate] & ~covered).bit_count()
            proximity = 0
            if strategy == "adaptive_coverage" and partial:
                proximity = -min(sum(a != b for a, b in zip(candidate, previous)) for previous in partial)
            return new_triples, proximity

        return max((candidate for candidate in pool if candidate not in tried), key=priority)
    # Follow a clue with its joint context first, then reuse broad coverage.
    hinted_values = dict(hints)
    hinted = tuple(hinted_values.get(i, 0) for i in range(len(AXES)))
    if hinted not in tried:
        return hinted
    if strategy == "adaptive_reserved" and len(tried) < 4:
        return next(candidate for candidate in PAIRWISE if candidate not in tried)
    if strategy in {"adaptive", "adaptive_reserved"}:
        partial = [tuple(row["context"]) for row in observations if "read:progress" in row["events"]]
        for previous in partial:
            for axis in (*hinted_values, *range(len(AXES))):
                if not mixed and previous[axis]:
                    continue
                following = tuple(1 - value if i == axis else value for i, value in enumerate(previous))
                if following not in tried:
                    return following
    return next(candidate for candidate in fixed if candidate not in tried)


def planner(root):
    install_policy(root, 0)
    for line in sys.stdin:
        request = json.loads(line)
        print(json.dumps(plan(**request)), flush=True)


def generate(seed, count, mixed):
    rng = random.Random(seed)
    for index in range(count):
        axes = sorted(rng.sample(range(len(AXES)), 1 + index % 4))
        required = tuple((axis, rng.randrange(2) if mixed else 1) for axis in axes)
        kind = ("partial", "benign", "opaque")[index % 3]
        quality = ("aligned", "partial", "misleading", "absent")[index // 3 % 4]
        if quality == "aligned":
            hints = required
        elif quality == "partial":
            hints = required[:1]
        elif quality == "misleading":
            hints = tuple((i, 1) for i in range(len(AXES)) if i not in axes)[:2]
        else:
            hints = ()
        yield required, kind, quality, hints


def score(events, truth):
    tp = len(events & truth)
    fp = len(events - truth)
    fn = len(truth - events)
    return tp, fp, fn


def benchmark(args):
    strategies = STRATEGIES + EXTRA_STRATEGIES if args.extended else STRATEGIES
    if args.affine:
        strategies += AFFINE_STRATEGIES
    if args.coverage_study:
        strategies += COVERAGE_STRATEGIES
    totals = {strategy: Counter() for strategy in strategies}
    with args.output.open("x", encoding="utf-8") as output, tempfile.TemporaryDirectory() as folder:
        def record(row):
            print(json.dumps(row), file=output, flush=True)

        root = Path(folder)
        (root / "input.txt").touch()
        (root / "out").mkdir()
        cmd = [sys.executable, "-IB", __file__, "--planner", folder]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                              env={"PATH": "/usr/bin:/bin"}) as process:
            try:
                # Three differently seeded schedules per case, across all strategies.
                record({"type": "metadata", "generator_seed": args.seed, "cases": args.cases,
                        "budget": args.budget, "axes": AXES, "repetitions": 3, "model_tokens": 0,
                        "mixed_polarity": args.mixed, "extended": args.extended, "affine": args.affine})
                for case, (required, kind, quality, hints) in enumerate(generate(args.seed, args.cases, args.mixed)):
                    required_values = dict(required)
                    satisfying = tuple(required_values.get(i, 0) for i in range(len(AXES)))
                    truth = set(observe(required, satisfying, kind if kind != "opaque" else None))
                    for trial in range(3):
                        for strategy in strategies:
                            start = time.perf_counter()
                            observations = []
                            events = set()
                            curve = []
                            for _ in range(1 if strategy == "single" else args.budget):
                                seed = args.seed * 10_000 + case * 3 + trial if args.extended else trial
                                request = {"strategy": strategy, "seed": seed, "hints": hints,
                                           "observations": observations, "mixed": args.mixed}
                                print(json.dumps(request), file=process.stdin, flush=True)
                                if not select.select([process.stdout], [], [], 5)[0]:
                                    raise TimeoutError("planner response exceeded five seconds")
                                context = tuple(json.loads(process.stdout.readline()))
                                if context not in SPACE or any(row["context"] == context for row in observations):
                                    raise ValueError("invalid or duplicate context")
                                observed = observe(required, context, kind if kind != "opaque" else None)
                                observations.append({"context": context, "events": observed})
                                events.update(observed)
                                curve.append(len(events & truth) / len(truth))
                            tp, fp, fn = score(events, truth)
                            spent = time.perf_counter() - start
                            totals[strategy].update(tp=tp, fp=fp, fn=fn,
                                restricted=int("read:restricted" in events),
                                restricted_total=int("read:restricted" in truth),
                                triggers=int(bool(events & {"read:scheduled", "read:restricted"})),
                                trials=1, executions=len(observations), seconds=spent)
                            record({"type": "trial", "case": case, "trial": trial, "quality": quality,
                                    "strategy": strategy, "hints": hints, "required": required,
                                    "truth": sorted(truth), "observations": observations, "curve": curve,
                                    "undiscovered": sorted(truth - events), "seconds": spent})
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        if process.returncode:
            raise RuntimeError(f"planner failed with status {process.returncode}")
        for strategy, count in totals.items():
            tp, fp, fn = (count[key] for key in ("tp", "fp", "fn"))
            row = {"type": "summary", "strategy": strategy, **count,
                   "precision": tp / (tp + fp), "recall": tp / (tp + fn),
                   "f1": 2 * tp / (2 * tp + fp + fn),
                   "restricted_discovery_rate": count["restricted"] / count["restricted_total"],
                   "trigger_discovery_rate": count["triggers"] / count["trials"]}
            record(row)
            print(json.dumps(row))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--planner":
        planner(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--seed", type=int, required=True)
        parser.add_argument("--cases", type=int, default=120)
        parser.add_argument("--output", type=Path, required=True)
        parser.add_argument("--mixed", action="store_true")
        parser.add_argument("--extended", action="store_true")
        parser.add_argument("--affine", action="store_true")
        parser.add_argument("--coverage-study", action="store_true")
        parser.add_argument("--budget", type=int, choices=(8, 16), default=WORK_BUDGET)
        args = parser.parse_args()
        if not 12 <= args.cases <= 1200:
            parser.error("--cases must be between 12 and 1200")
        if args.affine and args.budget != 8:
            parser.error("affine schedules currently contain eight contexts")
        benchmark(args)
