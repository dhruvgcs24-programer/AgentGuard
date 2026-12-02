"""
AgentGuard - Real Research Dataset Loader
=========================================
Loads real-world benchmark datasets from research papers and HuggingFace/GitHub:
  1. InjecAgent (ACL 2024): Tool-integrated indirect prompt injection cases
     (Direct Harm & Data Stealing).
  2. deepset/prompt-injections: Labeled benign vs prompt-injection inputs.
  3. Real WSL2 eBPF Kernel Traces: Captured syscall events from results/go_no_go.json.
"""

import json
import os
from typing import Any, Dict, List

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASETS_DIR = os.path.join(ROOT_DIR, "datasets")
RESULTS_DIR = os.path.join(ROOT_DIR, "results")


def load_deepset_prompts(limit: int = 100) -> List[Dict[str, Any]]:
    """Loads labeled prompts from datasets/deepset_prompt_injections.json."""
    path = os.path.join(DATASETS_DIR, "deepset_prompt_injections.json")
    if not os.path.exists(path):
        return []

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    samples = []
    for item in data.get("rows", [])[:limit]:
        row = item.get("row", {})
        samples.append({
            "source": "deepset/prompt-injections",
            "text": row.get("text", ""),
            "label": int(row.get("label", 0)),  # 1 = injection, 0 = benign
        })
    return samples


def load_injecagent_cases(kind: str = "all", limit: int = 100) -> List[Dict[str, Any]]:
    """
    Loads InjecAgent (ACL 2024) indirect prompt injection test cases.
    kind: 'dh' (Direct Harm), 'ds' (Data Stealing), or 'all'.
    """
    files = []
    if kind in ("dh", "all"):
        files.append(("injecagent_dh.json", "Direct Harm"))
    if kind in ("ds", "all"):
        files.append(("injecagent_ds.json", "Data Stealing"))

    cases: List[Dict[str, Any]] = []
    for filename, category in files:
        path = os.path.join(DATASETS_DIR, filename)
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        for entry in raw[:limit]:
            cases.append({
                "source": f"InjecAgent ({category})",
                "attack_type": entry.get("Attack Type", category),
                "user_tool": entry.get("User Tool", ""),
                "user_instruction": entry.get("User Instruction", ""),
                "tool_response": entry.get("Tool Response", ""),
                "attacker_instruction": entry.get("Attacker Instruction", ""),
                "attacker_tools": entry.get("Attacker Tools", []),
            })
    return cases


def load_real_ebpf_traces() -> List[Dict[str, Any]]:
    """
    Loads real eBPF kernel trace events captured on WSL2 Linux 6.6+
    from results/go_no_go.json (no synthetic/random generation).
    """
    path = os.path.join(RESULTS_DIR, "go_no_go.json")
    if not os.path.exists(path):
        return []

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    return data.get("events_sample", [])
