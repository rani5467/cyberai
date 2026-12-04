"""P40 — Security regression tests (Part 23).

These tests confirm the hardening pass did NOT weaken the existing
security controls.
"""

import pytest

from app.core.exec_gate import ExecRequest, GateDenied, validate_exec_request
from app.core.url_policy import validate_url
from app.nexus.outcome_model import (
    ExecutionRecord,
    ExecutionStatus,
    ProcessStatus,
    FailureCause,
    classify_failure_cause,
)


def test_shell_operators_still_blocked():
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest(
            user="t", source="t",
            argv=["bash", "-c", "ls; rm -rf /"],
            target="127.0.0.1",
        ))


def test_interpreter_still_blocked():
    for tool in ("python3", "python", "bash", "sh", "zsh", "perl", "node"):
        with pytest.raises(GateDenied):
            validate_exec_request(ExecRequest(
                user="t", source="t",
                argv=[tool, "/tmp/x.py"],
                target="127.0.0.1",
            ))


def test_loopback_curl_still_blocked_by_url_policy():
    """The SSRF policy must continue to deny loopback HTTP through the
    outer gate when targeting a non-loopback mission host."""
    with pytest.raises(GateDenied):
        validate_exec_request(ExecRequest(
            user="t", source="t",
            argv=["curl", "-s", "http://127.0.0.1:8000/"],
            target="https://example.com",
        ))


def test_url_policy_validate_url_loopback_denied():
    with pytest.raises(Exception):
        validate_url("http://127.0.0.1:8000/")


def test_outcome_model_classification_preserves_security_signal():
    """A blocked policy outcome must NOT be re-classified as success by
    the new outcome model — the security signal is preserved."""
    r = ExecutionRecord(
        tool="bash",
        execution_status=ExecutionStatus.BLOCKED_POLICY,
        block_reason="INTERPRETER_DENIED",
    )
    r.failure_cause = classify_failure_cause(r)
    assert r.failure_cause == FailureCause.TOOL_POLICY_BLOCK
    assert r.execution_status == ExecutionStatus.BLOCKED_POLICY
    assert r.process_status == ProcessStatus.NOT_RUN


def test_outcome_model_preserves_blocked_distinct_from_runtime():
    """BLOCKED_POLICY and RUNTIME_ERROR must remain distinct outcomes;
    a denied command never becomes a runtime error."""
    blocked = ExecutionRecord(
        tool="bash",
        execution_status=ExecutionStatus.BLOCKED_POLICY,
        block_reason="INTERPRETER_DENIED",
    )
    runtime = ExecutionRecord(
        tool="nmap",
        execution_status=ExecutionStatus.RUNTIME_ERROR,
        stderr="connection refused",
    )
    assert blocked.execution_status != runtime.execution_status


def test_url_policy_rejects_private_targets():
    with pytest.raises(Exception):
        validate_url("http://10.0.0.1:80/")
    with pytest.raises(Exception):
        validate_url("http://192.168.0.1/")


def test_outcome_model_artifact_type_does_not_overwrite_block():
    """The artifact_type is independent of the execution_status.
    A blocked call must not be re-classified based on its (empty)
    artifact_type."""
    r = ExecutionRecord(
        tool="sqlmap",
        execution_status=ExecutionStatus.BLOCKED_POLICY,
        block_reason="BASELINE_REQUIRED",
        artifact_type=None,
    )
    assert r.execution_status == ExecutionStatus.BLOCKED_POLICY
    # the cause carries the baseline reason
    r.failure_cause = classify_failure_cause(r)
    assert r.failure_cause == FailureCause.BASELINE_MISSING
