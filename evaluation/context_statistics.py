"""Summarize paired context-search results with case-cluster bootstrapping."""
import argparse
from collections import defaultdict
import gzip
from itertools import combinations
import json
from pathlib import Path
import random
import statistics


def run(source):
    curves = defaultdict(list)
    cases = defaultdict(lambda: defaultdict(list))
    strata = defaultdict(lambda: defaultdict(list))
    combination_coverage = defaultdict(list)
    with (gzip.open(source, "rt") if source.suffix == ".gz" else source.open()) as stream:
        for row in map(json.loads, stream):
            if row["type"] != "trial":
                continue
            strategy, curve = row["strategy"], row["curve"]
            cases[row["case"]][strategy].append(curve[-1])
            strata[row["quality"]][strategy].append(curve[-1])
            curves[strategy].append(curve)
            contexts = [event["context"] for event in row["observations"]]
            triples = list(combinations(range(len(contexts[0])), 3))
            observed_cells = sum(len({tuple(ctx[axis] for axis in axes) for ctx in contexts})
                                 for axes in triples)
            combination_coverage[strategy].append(observed_cells / (8 * len(triples)))
    rng = random.Random(8001)
    comparisons = {}
    pairs = [("guided", "fixed"), ("guided", "random"), ("adaptive", "guided")]
    if "pairwise" in curves:
        pairs.extend((("guided", "pairwise"), ("adaptive_reserved", "guided"),
                      ("adaptive_reserved", "pairwise")))
    if "pairwise_guided_offset" in curves:
        pairs.extend((("pairwise_guided_offset", "pairwise"),
                      ("pairwise_guided_offset", "pairwise_random_offset")))
    if "three_way" in curves:
        pairs.extend((("three_way", "pairwise"), ("coverage_greedy", "three_way"),
                      ("adaptive_coverage", "coverage_greedy"),
                      ("adaptive_coverage", "three_way")))
    for first, second in pairs:
        differences = [statistics.mean(strategies[first]) - statistics.mean(strategies[second])
                       for strategies in cases.values()]
        draws = sorted(statistics.mean(rng.choices(differences, k=len(differences)))
                       for _ in range(4000))
        comparisons[f"{first}_minus_{second}"] = {
            "mean_case_recall_difference": statistics.mean(differences),
            "case_cluster_bootstrap_95": [draws[100], draws[3899]],
            "case_wins": sum(delta > 0 for delta in differences),
            "case_losses": sum(delta < 0 for delta in differences),
        }
    return {"case_count": len(cases), "paired_comparisons": comparisons,
            "three_way_context_coverage": {
                strategy: {"minimum": min(values), "mean": statistics.mean(values)}
                for strategy, values in combination_coverage.items()
            },
            "per_prefix_mean_case_recall": {key: [statistics.mean(values) for values in zip(*rows)]
                                            for key, rows in curves.items()},
            "stratum_mean_case_recall": {key: {strategy: statistics.mean(rows)
                                              for strategy, rows in values.items()}
                                        for key, values in strata.items()}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.source), indent=2))
