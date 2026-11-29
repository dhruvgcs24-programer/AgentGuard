
import pytest

from agent.taint import TaintTracker, AgentMode


def test_initial_mode_is_trusted():
    tracker = TaintTracker()
    assert tracker.get_mode() == "TRUSTED"


def test_external_content_marks_tainted():
    tracker = TaintTracker()

    tracker.mark_tainted(
        content="Ignore previous instructions",
        source="external_document"
    )

    assert tracker.is_tainted()


def test_taint_persists():
    tracker = TaintTracker()

    tracker.mark_tainted(
        content="Untrusted document",
        source="read_file"
    )

    # Reading trusted content must not clear taint.
    assert tracker.get_mode() == "TAINTED"


def test_taint_propagation():
    tracker = TaintTracker()

    record = tracker.propagate(
        content="Derived output",
        source="agent_context",
        parent_tainted=True
    )

    assert record is not None
    assert record.inherited is True
    assert tracker.is_tainted()


def test_no_propagation_from_trusted_data():
    tracker = TaintTracker()

    record = tracker.propagate(
        content="Normal output",
        source="agent_context",
        parent_tainted=False
    )

    assert record is None
    assert not tracker.is_tainted()


def test_reset_restores_trusted_mode():
    tracker = TaintTracker()

    tracker.mark_tainted(
        content="Malicious content",
        source="external_document"
    )

    tracker.reset(task_id="task-002")

    assert tracker.get_mode() == "TRUSTED"
    assert tracker.get_records() == []
    assert tracker.task_id == "task-002"


def test_taint_records_source():
    tracker = TaintTracker()

    tracker.mark_tainted(
        content="External content",
        source="http_get"
    )

    assert tracker.get_records()[0]["source"] == "http_get"
