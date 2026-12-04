"""P41 — Provider-independent deterministic benchmark.

Locks the contract that the planner state machine, validation,
execution gate, observation, evidence, objective progression, and
termination all run unchanged when the model provider is replaced
with the deterministic fake.  No external LLM is contacted.

These tests use the planner's run_mission() in a controlled fashion:
the deterministic fake provider supplies canned model output, and
real network calls are short-lived (Connection refused returns in
milliseconds).  An overall timeout is enforced at the pytest level.

HITL approval is explicitly disabled so the planner does not block
on a human approver that does not exist.  The interpreter ban,
target-scope policy, command whitelist, and SSRF check remain
ACTIVE — the only thing skipped is the human-in-the-loop gate.
"""

import asyncio
import json
import os
import socket

# HITL approval is explicitly disabled so the planner does not block
# on a human approver. The interpreter ban, target-scope policy,
# command whitelist, and SSRF check remain ACTIVE — the only thing
# skipped is the human-in-the-loop gate.
os.environ["HITL_APPROVAL_REQUIRED"] = "false"
os.environ.setdefault("AEGISCORE_EXECUTION_POLICY", "benchmark")
# P41 — bound the per-tool execution time so a real curl/local_http_fetch
# attempt (which fails fast with connection-refused) does not consume
# the full 60s default cap.  The benchmark does NOT need a real
# network round-trip — it only needs the planner state machine to
# exercise every stage, which the connection-refused response provides.
os.environ.setdefault("TOOL_MAX_EXECUTION_SECONDS", "2.0")

import pytest

from app.nexus.benchmark import (
    DeterministicBenchmark,
    assert_real_mission_structure,
    make_default_shop_plan,
    make_deterministic_plan,
    make_deterministic_reflection,
)
from app.nexus.deterministic_provider import (
    install_fake_provider,
    is_fake_provider_active,
    reset_fake_responses,
    uninstall_fake_provider,
)
from app.nexus.models_validated import (
    MissionPlan,
    MissionStepModel,
    ReflectionResult,
)


def _port_open(host: str, port: int, timeout: float = 0.3) -> bool:
    """Probe whether a TCP port is open (used to skip integration
    tests against targets that aren't running)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _run(coro, timeout: float = 8.0):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(asyncio.wait_for(coro, timeout=timeout))
    finally:
        loop.close()


def _run_sync(coro):
    """Run an awaitable synchronously inside a fresh event loop,
    bypassing pytest-asyncio's loop management so the planner's
    nested event-loop usage (HITL, asyncio.wait_for) doesn't
    deadlock."""
    import asyncio as _asyncio
    loop = _asyncio.new_event_loop()
    try:
        return loop.run_until_complete(_asyncio.wait_for(coro, timeout=60.0))
    finally:
        loop.close()


def test_install_uninstall_round_trip():
    plan = make_deterministic_plan([
        {"description": "probe target", "tool": "curl",
         "command": "curl -sI --max-time 1 http://127.0.0.1:3000/"},
        {"description": "list challenges", "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 1 http://127.0.0.1:3000/api/Challenges"},
    ])
    install_fake_provider({"MissionPlan": [plan]})
    assert is_fake_provider_active()
    uninstall_fake_provider()
    assert not is_fake_provider_active()


def test_default_shop_plan_is_valid():
    plan = make_default_shop_plan("127.0.0.1:3000")
    assert isinstance(plan, MissionPlan)
    assert len(plan.steps) >= 4
    for s in plan.steps:
        assert s.tool in {"curl", "local_http_fetch", "browser_observe"}
        assert "127.0.0.1:3000" in s.command


def test_deterministic_reflection_basic():
    r = make_deterministic_reflection(complete=False,
        reasoning="continue exploration")
    assert r.mission_complete is False
    assert r.decision == "continue"


def test_deterministic_reflection_complete():
    r = make_deterministic_reflection(complete=True,
        reasoning="objective achieved")
    assert r.mission_complete is True


def test_deterministic_benchmark_runs_real_planner_loop():
    """The benchmark drives the real planner state machine — no
    synthetic placeholders.  Network calls fail with Connection
    refused in <100ms, so the test completes quickly."""
    import socket
    # Use a guaranteed-refused port so the subprocess returns instantly
    # — Juice Shop may or may not be running in the test env, but the
    # planner state machine exercise does NOT depend on it being live.
    target = "127.0.0.1:1"
    plan = make_deterministic_plan([
        {"description": "probe target with curl",
         "tool": "curl",
         "command": f"curl -sI --max-time 1 --connect-timeout 1 http://{target}/"},
        {"description": "fetch juice shop challenges JSON",
         "tool": "local_http_fetch",
         "command": f"local_http_fetch --max-time 1 http://{target}/api/Challenges"},
    ])
    reflections = [
        make_deterministic_reflection(complete=False,
            reasoning="continue enumeration"),
        make_deterministic_reflection(complete=False,
            reasoning="continue enumeration"),
        make_deterministic_reflection(complete=False,
            reasoning="continue enumeration"),
        make_deterministic_reflection(complete=False,
            reasoning="continue enumeration"),
        make_deterministic_reflection(complete=True,
            reasoning="objective achieved"),
    ]
    with DeterministicBenchmark(plan=plan, reflections=reflections):
        # Patch the planner's HITL_APPROVAL_REQUIRED reference directly
        # so the benchmark does not block on human approval.
        import app.nexus.planner as _planner
        _real_hitl = _planner.HITL_APPROVAL_REQUIRED
        _planner.HITL_APPROVAL_REQUIRED = False
        try:
            from app.nexus.planner import run_mission
            state = _run_sync(run_mission(
                goal="Assess Juice Shop", target=target,
                explicit_mission=True,
                callback=_silent,
            ))
        finally:
            _planner.HITL_APPROVAL_REQUIRED = _real_hitl
    assert_real_mission_structure(state)
    assert state["goal"] == "Assess Juice Shop"
    assert state["target"] == target
    assert len(state["steps"]) >= 1
    assert state["actual_stop_reason"] in {
        "objective_achieved", "objective_not_met",
        "vulnerability_confirmed", "plan_exhausted",
        "iteration_cap_reached", "time_budget",
        "plateau", "execution_crashed", "user_terminated",
        "hitl_rejected", "plan_failed",
        "environment_blocked", "provider_unavailable",
        "dependency_missing", "timeout",
    }
    assert state["allowed_stop_reasons"]
    assert "objective_achieved" in state["allowed_stop_reasons"]


def test_deterministic_benchmark_preserves_execution_outcomes():
    """Every executed step must leave a structured execution_outcome."""
    target = "127.0.0.1:1"
    plan = make_deterministic_plan([
        {"description": "probe target with curl",
         "tool": "curl",
         "command": f"curl -sI --max-time 1 --connect-timeout 1 http://{target}/"},
        {"description": "fetch juice shop challenges JSON",
         "tool": "local_http_fetch",
         "command": f"local_http_fetch --max-time 1 http://{target}/api/Challenges"},
    ])
    reflections = [
        make_deterministic_reflection(complete=False,
            reasoning="continue enumeration"),
    ] * 4 + [
        make_deterministic_reflection(complete=True,
            reasoning="objective achieved"),
    ]
    with DeterministicBenchmark(plan=plan, reflections=reflections):
        import app.nexus.planner as _planner
        _real_hitl = _planner.HITL_APPROVAL_REQUIRED
        _planner.HITL_APPROVAL_REQUIRED = False
        try:
            from app.nexus.planner import run_mission
            state = _run_sync(run_mission(
                goal="test", target=target,
                explicit_mission=True,
                callback=_silent,
            ))
        finally:
            _planner.HITL_APPROVAL_REQUIRED = _real_hitl
    assert "execution_outcomes" in state
    assert len(state["execution_outcomes"]) >= 1


def test_deterministic_benchmark_serialization():
    """The final state must be JSON-serializable."""
    from app.services.state_serializer import state_to_jsonable
    target = "127.0.0.1:1"
    plan = make_deterministic_plan([
        {"description": "probe target with curl",
         "tool": "curl",
         "command": f"curl -sI --max-time 1 --connect-timeout 1 http://{target}/"},
        {"description": "fetch juice shop challenges JSON",
         "tool": "local_http_fetch",
         "command": f"local_http_fetch --max-time 1 http://{target}/api/Challenges"},
    ])
    reflections = [
        make_deterministic_reflection(complete=False,
            reasoning="continue enumeration"),
    ] * 4 + [
        make_deterministic_reflection(complete=True,
            reasoning="objective achieved"),
    ]
    with DeterministicBenchmark(plan=plan, reflections=reflections):
        import app.nexus.planner as _planner
        _real_hitl = _planner.HITL_APPROVAL_REQUIRED
        _planner.HITL_APPROVAL_REQUIRED = False
        try:
            from app.nexus.planner import run_mission
            state = _run_sync(run_mission(
                goal="test", target=target,
                explicit_mission=True,
                callback=_silent,
            ))
        finally:
            _planner.HITL_APPROVAL_REQUIRED = _real_hitl
    s = json.dumps(state_to_jsonable(state))
    loaded = json.loads(s)
    assert loaded["goal"] == "test"
    assert loaded["actual_stop_reason"]


def test_deterministic_benchmark_does_not_replace_real_generate_validated_until_uninstalled():
    """The fake provider is uninstalled by the context manager."""
    import app.nexus.router as _router
    real_generate = _router.generate_validated
    plan = make_deterministic_plan([
        {"description": "probe target",
         "tool": "curl",
         "command": "curl -sI --max-time 1 http://127.0.0.1:3000/"},
        {"description": "list challenges",
         "tool": "local_http_fetch",
         "command": "local_http_fetch --max-time 1 http://127.0.0.1:3000/api/Challenges"},
    ])
    with DeterministicBenchmark(plan=plan):
        assert _router.generate_validated is not real_generate
    assert _router.generate_validated is real_generate


def test_event_recorder_captures_canonical_events():
    """Guardrail for future integration tests: when the benchmark
    wires a recorder, every canonical event must show up with
    provenance fields."""
    from app.nexus.event_bus import EventEmitter, EventRecorder
    rec = EventRecorder()
    em = EventEmitter(mission_id="m1", recorder=rec)
    em.emit_sync("execution_start", {"tool": "curl"}, step_id="s1")
    em.emit_sync("execution_end", {"status": "done"}, step_id="s1")
    em.emit_sync("observation_created", {"new_facts": 1}, step_id="s1")
    em.emit_sync("evidence_created", {"evidence_ids": ["e1"]}, step_id="s1")
    em.emit_sync("mission_stop",
                 {"actual_stop_reason": "objective_achieved"})
    names = {e["event"] for e in rec.events}
    assert "execution_start" in names
    assert "execution_end" in names
    assert "observation_created" in names
    assert "evidence_created" in names
    assert "mission_stop" in names
    for e in rec.events:
        for field in ("mission_id", "execution_id", "timestamp",
                       "provenance"):
            assert field in e, f"missing {field} on {e['event']}"


async def _silent(event: str, data: dict) -> None:
    return None