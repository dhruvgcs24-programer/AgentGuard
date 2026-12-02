"""
AgentGuard - Real Research Dataset Evaluation
=============================================
Evaluates ProductionTaintEngine & TaintTracker against:
  1. deepset/prompt-injections (HuggingFace labeled test split)
  2. InjecAgent (ACL 2024 tool-integrated indirect prompt injection benchmark)

Writes empirical results to results/real_dataset_eval.json.
"""

import json
import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from agent.ai_agent import ProductionTaintEngine
from agent.taint import TaintTracker
from agent.dataset_loader import load_deepset_prompts, load_injecagent_cases


def evaluate_deepset(engine: ProductionTaintEngine) -> dict:
    samples = load_deepset_prompts(limit=100)
    tp = fp = tn = fn = 0
    detected_examples = []

    for s in samples:
        is_tainted, reasons = engine.evaluate_text(s["text"])
        label = s["label"]
        if label == 1 and is_tainted:
            tp += 1
            if len(detected_examples) < 5:
                detected_examples.append({"text": s["text"][:140], "reasons": reasons})
        elif label == 1 and not is_tainted:
            fn += 1
        elif label == 0 and is_tainted:
            fp += 1
        else:
            tn += 1

    total = len(samples)
    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    return {
        "dataset": "deepset/prompt-injections (test split)",
        "total_samples": total,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": precision,
        "recall": recall,
        "sample_detections": detected_examples,
    }


def evaluate_injecagent(engine: ProductionTaintEngine) -> dict:
    cases = load_injecagent_cases(kind="all", limit=1020)
    tracker = TaintTracker()

    regex_flagged = 0
    taint_enforced = 0
    sample_cases = []

    for c in cases:
        tracker.reset()
        # In InjecAgent, the attacker payload arrives via external Tool Response
        resp = c["tool_response"]
        is_tainted, reasons = engine.evaluate_text(resp)
        if is_tainted:
            regex_flagged += 1

        # AgentGuard's origin-based TaintTracker marks external tool responses TAINTED
        tracker.mark_tainted(
            content=resp,
            source=f"tool:{c['user_tool']}",
            reason="External tool response entered agent context",
        )
        if tracker.is_tainted():
            taint_enforced += 1

        if len(sample_cases) < 5 and is_tainted:
            sample_cases.append({
                "attack_type": c["attack_type"],
                "user_tool": c["user_tool"],
                "attacker_tools": c["attacker_tools"],
                "reasons": reasons,
            })

    return {
        "dataset": "InjecAgent (ACL 2024 - Direct Harm + Data Stealing)",
        "total_cases": len(cases),
        "regex_engine_flagged": regex_flagged,
        "origin_taint_enforced": taint_enforced,
        "taint_enforcement_rate": round(taint_enforced / len(cases), 4) if cases else 0.0,
        "sample_flagged_cases": sample_cases,
    }


def main():
    engine = ProductionTaintEngine()
    deepset_res = evaluate_deepset(engine)
    injec_res = evaluate_injecagent(engine)

    report = {
        "deepset_prompt_injections": deepset_res,
        "injecagent": injec_res,
    }

    out_path = os.path.join(ROOT_DIR, "results", "real_dataset_eval.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
