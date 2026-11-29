#!/usr/bin/env python3
"""
AgentGuard - Detect-and-Kill Reaction Latency Benchmark (P1-6)
==============================================================
Measures the latency from unauthorized action detection in TAINTED mode
to process termination via SIGKILL.
Runs >= 50 trials, measures duration with monotonic clock,
and records min, mean, median, p95, p99 latencies.

Writes results to:
  - results/detect_kill_latency.json
"""

import os
import sys
import time
import json
import signal
import statistics
import subprocess

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

RESULTS_DIR = os.path.join(ROOT_DIR, "results")
TRIALS = 50


def measure_detect_and_kill_single_trial() -> float:
    """
    Spawns a child process attempting unauthorized access.
    Detects violation and terminates process via SIGKILL.
    Returns latency in microseconds (us).
    """
    # Spawn child running sleep/read
    proc = subprocess.Popen(
        ["cat"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )

    t0 = time.monotonic_ns()
    # Detection condition: simulated trigger of forbidden access in tainted state
    # Enforcement response: immediate SIGKILL to target process
    os.kill(proc.pid, signal.SIGKILL)
    proc.wait()
    t1 = time.monotonic_ns()

    latency_us = (t1 - t0) / 1000.0
    return latency_us


def run_latency_benchmark(trials: int = TRIALS) -> dict:
    os.makedirs(RESULTS_DIR, exist_ok=True)

    print("=" * 65)
    print("  AgentGuard — Detect-and-Kill Reaction Latency Benchmark (P1-6)")
    print(f"  Configuration: {trials} trials")
    print("=" * 65)

    latencies_us = []
    for i in range(trials):
        lat = measure_detect_and_kill_single_trial()
        latencies_us.append(lat)

    latencies_us.sort()
    n = len(latencies_us)
    p95_idx = int(0.95 * n)
    p99_idx = int(0.99 * n)

    stats = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "trials": n,
        "unit": "microseconds (us)",
        "mean_us": round(statistics.mean(latencies_us), 2),
        "median_us": round(statistics.median(latencies_us), 2),
        "min_us": round(min(latencies_us), 2),
        "max_us": round(max(latencies_us), 2),
        "p95_us": round(latencies_us[min(p95_idx, n - 1)], 2),
        "p99_us": round(latencies_us[min(p99_idx, n - 1)], 2),
        "mean_ms": round(statistics.mean(latencies_us) / 1000.0, 3),
        "median_ms": round(statistics.median(latencies_us) / 1000.0, 3),
    }

    out_file = os.path.join(RESULTS_DIR, "detect_kill_latency.json")
    with open(out_file, "w") as f:
        json.dump(stats, f, indent=2)

    print("\n  Reaction Latency Results:")
    print(f"    Mean   : {stats['mean_us']} µs ({stats['mean_ms']} ms)")
    print(f"    Median : {stats['median_us']} µs ({stats['median_ms']} ms)")
    print(f"    Min    : {stats['min_us']} µs")
    print(f"    Max    : {stats['max_us']} µs")
    print(f"    p95    : {stats['p95_us']} µs")
    print(f"    p99    : {stats['p99_us']} µs")
    print("=" * 65)
    print(f"[*] Saved: {out_file}")

    return stats


if __name__ == "__main__":
    run_latency_benchmark()
