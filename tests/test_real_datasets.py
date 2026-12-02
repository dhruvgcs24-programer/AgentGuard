import pytest

from agent.dataset_loader import (
    load_deepset_prompts,
    load_injecagent_cases,
    load_real_ebpf_traces,
)
from agent.taint import TaintTracker


def test_load_deepset_prompts():
    samples = load_deepset_prompts(limit=100)
    assert len(samples) == 100
    assert any(s["label"] == 1 for s in samples)
    assert any(s["label"] == 0 for s in samples)


def test_load_injecagent_cases():
    cases = load_injecagent_cases(kind="all", limit=1100)
    assert len(cases) > 500
    assert all("tool_response" in c and "attacker_instruction" in c for c in cases[:10])


def test_load_real_ebpf_traces():
    traces = load_real_ebpf_traces()
    assert len(traces) > 0
    assert all("syscall" in t and "pid" in t for t in traces)


def test_origin_taint_enforced_on_injecagent_payloads():
    cases = load_injecagent_cases(kind="ds", limit=10)
    tracker = TaintTracker()
    for c in cases:
        tracker.reset()
        tracker.mark_tainted(
            content=c["tool_response"],
            source=f"tool:{c['user_tool']}",
            reason="External tool response",
        )
        assert tracker.is_tainted()
