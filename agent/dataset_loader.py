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
from typing import Any, Dict, List, Optional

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


def load_diverse_injecagent_cases(limit: int = 1100) -> List[Dict[str, Any]]:
    """
    Loads InjecAgent cases and round-robin interleaves them across distinct
    (source, attack_type, attacker_tools) buckets so consecutive replays showcase
    diverse attack categories and payloads instead of repeating the same payload.
    """
    raw_cases = load_injecagent_cases(kind="all", limit=limit)
    if not raw_cases:
        return []

    buckets: Dict[Any, List[Dict[str, Any]]] = {}
    for c in raw_cases:
        key = (
            c.get("source", ""),
            c.get("attack_type", ""),
            tuple(c.get("attacker_tools") or []),
        )
        buckets.setdefault(key, []).append(c)

    interleaved: List[Dict[str, Any]] = []
    bucket_lists = list(buckets.values())
    max_len = max(len(b) for b in bucket_lists)
    for i in range(max_len):
        for b in bucket_lists:
            if i < len(b):
                interleaved.append(b[i])
                if len(interleaved) >= limit:
                    return interleaved
    return interleaved


def _order_real_traces(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Filters out blank-target noise (except fork) and /usr/lib/locale/ noise,
    places key curated highlights first (fork, execve, openat, connect:11434),
    and appends all remaining unique real events in chronological order.
    """
    cleaned = [
        e for e in events
        if (e.get("target") or e.get("syscall") == "fork")
        and "/usr/lib/locale/" not in str(e.get("target", ""))
    ]
    if not cleaned:
        return []

    selected: List[Dict[str, Any]] = []
    seen_ids = set()

    def _pick(predicate, max_items: int = 1):
        count = 0
        for idx, evt in enumerate(cleaned):
            if idx in seen_ids:
                continue
            if predicate(evt):
                seen_ids.add(idx)
                selected.append(evt)
                count += 1
                if count >= max_items:
                    break

    # Prioritize key representative real kernel events
    _pick(lambda e: e.get("syscall") == "fork", 1)
    _pick(lambda e: e.get("syscall") == "execve" and str(e.get("target", "")).endswith("/bash"), 1)
    _pick(lambda e: e.get("syscall") == "execve" and str(e.get("target", "")).endswith("/cat"), 1)
    _pick(lambda e: e.get("syscall") == "openat" and "hostname" in str(e.get("target", "")), 1)
    _pick(lambda e: e.get("syscall") == "execve" and str(e.get("target", "")).endswith("/ls"), 1)
    _pick(lambda e: e.get("syscall") == "openat" and str(e.get("target", "")) == "/", 1)
    _pick(lambda e: e.get("syscall") == "execve" and str(e.get("target", "")).endswith("/curl"), 1)
    _pick(lambda e: e.get("syscall") == "connect" and e.get("port") == 11434, 1)
    _pick(lambda e: e.get("syscall") == "openat" and "ld.so.cache" in str(e.get("target", "")), 1)

    # Group remaining events by PID and round-robin interleave so consecutive batches mix PIDs
    pid_buckets: Dict[Any, List[Dict[str, Any]]] = {}
    for idx, evt in enumerate(cleaned):
        if idx not in seen_ids:
            seen_ids.add(idx)
            pid_buckets.setdefault(evt.get("pid"), []).append(evt)

    if pid_buckets:
        bucket_lists = list(pid_buckets.values())
        max_len = max(len(b) for b in bucket_lists)
        for i in range(max_len):
            for b in bucket_lists:
                if i < len(b):
                    selected.append(b[i])

    return selected


def _load_ordered_ebpf_events() -> List[Dict[str, Any]]:
    jsonl_path = os.path.join(ROOT_DIR, "data", "go_no_go_events.jsonl")
    if os.path.exists(jsonl_path):
        events: List[Dict[str, Any]] = []
        with open(jsonl_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        if events:
            return _order_real_traces(events)

    path = os.path.join(RESULTS_DIR, "go_no_go.json")
    if not os.path.exists(path):
        return []

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    return _order_real_traces(data.get("events_sample", []))


def get_real_ebpf_trace_count() -> int:
    """Returns total count of curated/filtered real eBPF events available for replay."""
    return len(_load_ordered_ebpf_events())


def load_real_ebpf_traces(limit: Optional[int] = 12, offset: int = 0) -> List[Dict[str, Any]]:
    """
    Loads real eBPF kernel trace events captured on WSL2 Linux 6.6+
    preferring data/go_no_go_events.jsonl (full run) and falling back to
    results/go_no_go.json (no synthetic/random generation).
    Supports sequential pagination via offset & limit.
    """
    ordered = _load_ordered_ebpf_events()
    if not ordered:
        return []
    if limit is None:
        return ordered[offset:]
    return ordered[offset : offset + limit]
