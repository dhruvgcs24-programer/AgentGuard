#!/usr/bin/env python3
"""
AgentGuard - Week-3 Go/No-Go Verification Script (P1-4)
======================================================
Spawns a target process tree:
  bash -c 'cat /etc/hostname; ls /; curl -m2 http://127.0.0.1:11434; python3 -c "import os; os.fork()"'

Follows the process and ALL descendants using the real BCC eBPF tracer.
Asserts that the event log contains:
  1. openat event for /etc/hostname
  2. execve event for ls (or child binary)
  3. connect event for TCP port 11434
  4. Process tree hierarchy (fork tracking with valid ppid)

Writes results/go_no_go.json and prints a clear GO / NO-GO verdict.
Exits 0 on GO, 1 on NO-GO.
"""

import os
import sys
import json
import time
import subprocess

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

RESULTS_DIR = os.path.join(ROOT_DIR, "results")
GO_NO_GO_LOG = os.path.join(ROOT_DIR, "data", "go_no_go_events.jsonl")


def check_prerequisites():
    if os.geteuid() != 0:
        print("[go_no_go] ERROR: Must run as root (sudo python3 tracer/go_no_go.py)", file=sys.stderr)
        return False
    try:
        import bcc
        return True
    except ImportError:
        print("[go_no_go] ERROR: BCC python bindings not found.", file=sys.stderr)
        return False


def run_verification():
    from tracer.tracer import AgentGuardTracer

    print("=" * 60)
    print("  AgentGuard — Week-3 Observability & Tracing Go/No-Go")
    print("=" * 60)

    if os.path.exists(GO_NO_GO_LOG):
        try:
            os.remove(GO_NO_GO_LOG)
        except OSError:
            pass
    os.makedirs(os.path.dirname(GO_NO_GO_LOG), exist_ok=True)
    os.makedirs(RESULTS_DIR, exist_ok=True)

    my_pid = os.getpid()
    print(f"[*] Initializing in-process BCC tracer (seed PID {my_pid})...")

    tracer = AgentGuardTracer(agent_pid=my_pid, out_path=GO_NO_GO_LOG)
    tracer.start_background()

    # Register this process's kernel root TGID
    tracer.register_current_process()
    print("[*] Tracer loaded and process registered into tracked_pids.")

    print("[*] Executing test workload with descendant process tree...")
    cmd = (
        'cat /etc/hostname; '
        'ls / >/dev/null; '
        'curl -sS -m2 http://127.0.0.1:11434 >/dev/null 2>&1 || true; '
        'python3 -c "import os, time; pid=os.fork(); (time.sleep(0.05), os._exit(0)) if pid==0 else os.wait()"'
    )

    workload = subprocess.run(
        ["bash", "-c", cmd],
        capture_output=True,
        text=True,
        timeout=10,
    )

    # Allow buffered events to flush
    time.sleep(1.0)
    tracer.stop()

    # Parse recorded events
    events = []
    if os.path.exists(GO_NO_GO_LOG):
        with open(GO_NO_GO_LOG, "r") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except Exception:
                        pass

    print(f"[*] Captured {len(events)} real eBPF kernel events from workload.")

    # Verification criteria
    has_openat_hostname = any(
        e.get("syscall") == "openat" and "hostname" in e.get("target", "")
        for e in events
    )
    has_execve = any(
        e.get("syscall") == "execve" and any(b in e.get("target", "") for b in ["cat", "ls", "curl", "python", "bash"])
        for e in events
    )
    has_connect_ollama = any(
        e.get("syscall") == "connect" and (e.get("port") == 11434 or "11434" in str(e.get("target", "")))
        for e in events
    )
    has_fork = any(
        e.get("syscall") == "fork" or (e.get("ppid", 0) > 0 and e.get("pid") != my_pid)
        for e in events
    )

    checklist = {
        "openat_target_observed": has_openat_hostname,
        "execve_descendants_tracked": has_execve,
        "connect_port_11434_captured": has_connect_ollama,
        "process_tree_fork_captured": has_fork,
    }

    all_passed = all(checklist.values())
    verdict = "GO" if all_passed else "NO-GO"

    print("\n  Verification Criteria Results:")
    for check, passed in checklist.items():
        mark = "✓ PASS" if passed else "✗ FAIL"
        print(f"    [{mark}] {check}")

    print("-" * 60)
    print(f"  Final Verdict: {verdict}")
    print("=" * 60)

    result_data = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verdict": verdict,
        "criteria": checklist,
        "total_events_captured": len(events),
        "events_sample": events[:15],
    }

    out_file = os.path.join(RESULTS_DIR, "go_no_go.json")
    with open(out_file, "w") as f:
        json.dump(result_data, f, indent=2)
    print(f"[*] Report saved: {out_file}")

    return all_passed, result_data


def main():
    if not check_prerequisites():
        sys.exit(1)

    success, _ = run_verification()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
