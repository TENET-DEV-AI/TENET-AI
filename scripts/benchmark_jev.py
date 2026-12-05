#!/usr/bin/env python3
"""Compare the current classifier (heuristic + sklearn) with the Jev ensemble.

Runs data/benchmark_dataset.json twice through the same runner: once with Jev
forced off, once with the TENET_JEV_* settings from the environment. Needs a
reachable Jev endpoint for the second run, for example::

    TENET_JEV_BACKEND=jev_local TENET_JEV_URL=http://localhost:8000/jev \
        python scripts/benchmark_jev.py
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from services.analyzer import jev
from services.analyzer.benchmark.runner import DetectionBenchmarkRunner

KEYS = ("precision", "recall", "f1_score", "accuracy", "auc_roc", "avg_latency_ms", "p95_latency_ms")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--dataset", default="data/benchmark_dataset.json")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--output", help="Optional path for the JSON comparison")
    args = parser.parse_args()

    jev_env = {k: v for k, v in os.environ.items() if k.startswith("TENET_JEV_")}
    if jev_env.get("TENET_JEV_BACKEND", "sklearn") == "sklearn":
        print("TENET_JEV_BACKEND is not jev_api or jev_local; nothing to compare.", file=sys.stderr)
        return 2

    runner = DetectionBenchmarkRunner(dataset_path=args.dataset)

    os.environ["TENET_JEV_BACKEND"] = "sklearn"
    jev.reset_classifier()
    baseline = runner.run(threshold=args.threshold)["summary"]

    os.environ.update(jev_env)
    jev.reset_classifier()
    with_jev = runner.run(threshold=args.threshold)["summary"]

    print(f"{'metric':<16}{'baseline':>12}{'with jev':>12}")
    for key in KEYS:
        print(f"{key:<16}{baseline[key]:>12.4f}{with_jev[key]:>12.4f}")
    if args.output:
        Path(args.output).write_text(
            json.dumps({"baseline": baseline, "with_jev": with_jev}, indent=2), encoding="utf-8"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
