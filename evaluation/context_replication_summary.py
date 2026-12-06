"""Summarize completed context-replication cohorts and paired budget changes."""

import argparse
import json
from pathlib import Path
import statistics


def describe(values):
    return {"mean": statistics.mean(values), "minimum": min(values), "maximum": max(values)}


def summarize(directory):
    cohorts = {8: {}, 16: {}}
    for line in (directory / "run.log").read_text().splitlines():
        fields = line.split()
        if len(fields) != 4 or fields[1] != "complete":
            continue
        seed = int(fields[2].removeprefix("seed="))
        budget = int(fields[3].removeprefix("budget="))
        path = directory / f"seed-{seed}-budget-{budget}.statistics.json"
        cohorts[budget][seed] = json.loads(path.read_text())

    recalls = {
        budget: {
            seed: {strategy: curve[-1]
                   for strategy, curve in cohort["per_prefix_mean_case_recall"].items()}
            for seed, cohort in samples.items()
        }
        for budget, samples in cohorts.items()
    }
    budgets = {}
    for budget, samples in cohorts.items():
        record = {"seeds": sorted(samples)}
        if samples:
            record["per_seed_paired_strategy_effects"] = {
                contrast: describe([
                    sample["paired_comparisons"][contrast]["mean_case_recall_difference"]
                    for sample in samples.values()
                ])
                for contrast in next(iter(samples.values()))["paired_comparisons"]
            }
        budgets[budget] = record

    paired = sorted(recalls[8].keys() & recalls[16].keys())
    budget_effects = {
        strategy: describe([recalls[16][seed][strategy] - recalls[8][seed][strategy]
                            for seed in paired])
        for strategy in recalls[8][paired[0]]
    } if paired else {}
    return {"budgets": budgets, "paired_seeds": paired,
            "per_seed_16_minus_8_mean_case_recall": budget_effects}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(summarize(args.directory), indent=2))
