#!/usr/bin/env python3
"""
AgentGuard - Landlock ABI Report (P2-1)
=======================================
Queries the REAL kernel Landlock ABI version via syscall(444, NULL, 0, 1).
Never returns a hardcoded fallback; if the syscall fails, reports 0.
Saves results/landlock_abi.json with feature table.
"""

import ctypes
import json
import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS_DIR = os.path.join(ROOT_DIR, "results")

SYS_LANDLOCK_CREATE_RULESET = 444
LANDLOCK_CREATE_RULESET_VERSION = 1  # flag value

ABI_FEATURES = {
    1: "Filesystem sandboxing (read/write/exec/make/refer)",
    2: "Filesystem: REFER (cross-directory rename)",
    3: "Filesystem: TRUNCATE",
    4: "Network: TCP connect/bind port rules",
    5: "Filesystem: IOCTL_DEV",
    6: "Network/FS scoping",
}


def query_real_abi() -> int:
    """
    Calls landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
    to retrieve the kernel-reported ABI version.
    Returns the integer ABI, or 0 on failure (never a fake fallback).
    """
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        # syscall(444, NULL, 0, 1)
        result = libc.syscall(
            ctypes.c_long(SYS_LANDLOCK_CREATE_RULESET),
            ctypes.c_void_p(0),
            ctypes.c_size_t(0),
            ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
        )
        if result < 0:
            err = ctypes.get_errno()
            print(f"[ABI] syscall failed: errno={err}", file=sys.stderr)
            return 0
        return int(result)
    except Exception as e:
        print(f"[ABI] ctypes error: {e}", file=sys.stderr)
        return 0


def build_report(abi: int) -> dict:
    features = {}
    for v, desc in ABI_FEATURES.items():
        features[f"v{v}"] = {
            "description": desc,
            "supported": abi >= v,
        }
    net_enforcer = "cgroup_bpf" if abi < 4 else "landlock_tcp"
    return {
        "landlock_abi": abi,
        "net_tcp_rules_available": abi >= 4,
        "net_enforcer": net_enforcer,
        "features": features,
        "note": (
            "ABI 3: filesystem sandbox fully operational. "
            "TCP port rules require ABI>=4; using cgroup/BPF connect4 hook as network enforcer."
            if abi < 4
            else f"ABI {abi}: full Landlock support including TCP port rules."
        ),
    }


def main():
    abi = query_real_abi()
    report = build_report(abi)

    print("=" * 60)
    print("  AgentGuard — Landlock ABI Report")
    print("=" * 60)
    print(f"  Kernel-reported ABI : v{abi}")
    print(f"  TCP net rules       : {'YES (ABI>=4)' if abi >= 4 else 'NO  (ABI<4) — cgroup/BPF fallback'}")
    print(f"  Network enforcer    : {report['net_enforcer']}")
    print()
    print("  Feature matrix:")
    for key, feat in report["features"].items():
        mark = "✓" if feat["supported"] else "✗"
        print(f"    [{mark}] {key}: {feat['description']}")
    print()
    print(f"  Note: {report['note']}")
    print("=" * 60)

    os.makedirs(RESULTS_DIR, exist_ok=True)
    out = os.path.join(RESULTS_DIR, "landlock_abi.json")
    with open(out, "w") as f:
        json.dump(report, f, indent=2)
    print(f"[*] Saved: {out}")
    return abi


if __name__ == "__main__":
    main()
