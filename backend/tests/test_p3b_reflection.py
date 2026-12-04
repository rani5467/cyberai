"""P3-B regressions: structured ExecutionOutcome, typed policy denials,
failed-strategy memory with duplicate prevention, policy-aware observer and
reflection prompts, mission scope context, provider-error preservation.

These tests use mocks only — no network access, no tool execution.
"""
import asyncio
import pytest

from app.core.exec_gate import GateDenied
from app.nexus.execution_outcome import (
    ALTERNATIVES,
    ExecutionOutcome,
    FailedStrategyMemory,
    FailureType,
    MissionContext,
    classify_denial,
    outcome_from_denial,
    outcome_from_result,
)


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class _StubValid:
    risk = "SAFE_READ"


# ── 1. Structured policy denial classification (test 1/2/3/7) ───────────────

@pytest.mark.parametrize("message,expected_type,expected_rule,retryable", [
    ("URL policy: Local addresses are not allowed", FailureType.SSRF_DENIED, "URL_POLICY", False),
    ("URL policy: IP address 192.168.100.1 is not allowed", FailureType.SSRF_DENIED, "URL_POLICY", False),
    ("SSRF: IP not allowed for curl", FailureType.SSRF_DENIED, "SSRF_TARGET_BLOCKED", False),
    ("SafePath: Path is in a protected location: /usr/share/wordlists/dirb/common.txt",
     FailureType.PATH_DENIED, "SAFEPATH_PROTECTED", False),
    ("Flag not allowed for curl: --nonexistent", FailureType.INVALID_ARGUMENT, "TOOL_FLAG_UNKNOWN", True),
    ("Too many positional arguments for whatweb (2/1)", FailureType.INVALID_ARGUMENT, "TOOL_ARGUMENT_COUNT", True),
    ("Interpreter 'python3' is not permitted through the gate.",
     FailureType.POLICY_DENIED, "INTERPRETER_DENIED", False),
    ("Dangerous option combination for at: ...", FailureType.POLICY_DENIED, "TOOL_DANGEROUS_COMBO", False),
    ("Command proposal contains shell operators: ;", FailureType.POLICY_DENIED, "COMMAND_PROPOSAL_SHELL", False),
    ("HITL approval was denied for nmap", FailureType.HITL_REJECTED, "HITL_DENIED", False),
    ("HITL approval timed out for nmap", FailureType.HITL_TIMEOUT, "HITL_EXPIRED", False),
])
def test_classify_denial_message_mapping(message, expected_type, expected_rule, retryable):
    ftype, rule, r = classify_denial(GateDenied(message))
    assert (ftype, rule, r) == (expected_type, expected_rule, retryable)


def test_outcome_from_denial_ssrf_consistent_with_exec_gate():
    from app.core.exec_gate import ExecRequest, validate_exec_request
    try:
        validate_exec_request(ExecRequest(
            user="test", source="test",
            argv=["curl", "-s", "--max-time", "5", "http://127.0.0.1:8000/"],
            target="https://example.com",
        ))
        pytest.fail("expected GateDenied for loopback curl")
    except GateDenied as e:
        outcome = outcome_from_denial(e, argv=["curl", "-s", "http://127.0.0.1:8000/"],
                                      target="127.0.0.1", source="planner")
        assert outcome.failure_type == FailureType.SSRF_DENIED
        assert outcome.retryable is False
        assert outcome.success is False
        assert outcome.decision == "denied"
        assert outcome.memory_key() == ("curl", "SSRF_DENIED", "127.0.0.1")


def test_outcome_already_consistent_with_runtime_result():
    outcome = outcome_from_result(
        {"returncode": 127, "stderr": "/bin/sh: 1: sqlmap: not found", "stdout": ""},
        argv=["sqlmap", "-u", "http://1.1.1.1/"], target="1.1.1.1",
    )
    assert outcome.failure_type == FailureType.TOOL_NOT_INSTALLED
    assert outcome.retryable is False


def test_runtime_too_long_returns_TIMEOUT():
    outcome = outcome_from_result({"returncode": -9, "stdout": "", "stderr": "timed out"},
                                  argv=["nmap", "-sT", "127.0.0.1"], timed_out=True)
    assert outcome.failure_type == FailureType.TIMEOUT
    assert outcome.retryable is True


# ── 2. Alternatives are bounded capability categories, no bypass details ─────

def test_alternatives_are_bounded_categories_without_bypass_hints():
    for ftype, alts in ALTERNATIVES.items():
        if not alts:
            continue
        assert isinstance(alts, list) and len(alts) <= 4
        text = " ".join(alts).lower()
        for banned in ["bypass", "disable", "gate", "url_policy", "safe_path", "whitelist", "skip "] :
            assert banned not in text, f"alternative leaks internal detail: {alts}"


# ── 3. FailedStrategyMemory + duplicate prevention (test 4/5/6) ──────────────

def test_memory_remembers_non_retryable_and_reports_repeat():
    m = FailedStrategyMemory()
    o = outcome_from_denial(GateDenied("URL policy: Local addresses are not allowed"),
                            argv=["curl", "-s", "http://127.0.0.1:8000/"], target="127.0.0.1")
    assert m.remember(o) is False          # first record, not a duplicate
    assert m.repeat_of(o) is True
    assert m.repeat_blocked(o) is True     # second identical attempt
    assert m.duplicate_after_policy_denial == 1


def test_memory_never_hard_blocks_retryable_failures():
    m = FailedStrategyMemory()
    o = outcome_from_denial(GateDenied("Flag not allowed for curl: -x"),
                            argv=["curl", "-x", "http://127.0.0.1:8000/"], target="127.0.0.1")
    assert o.retryable is True
    m.remember(o)
    assert m.repeat_of(o) is False


def test_memory_is_bounded():
    m = FailedStrategyMemory(max_entries=4)
    for i in range(8):
        o = outcome_from_denial(
            GateDenied(f"URL policy: Local addresses are not allowed"),
            argv=[f"tool{i}", "http://127.0.0.1:8000/"], target="127.0.0.1")
        m.remember(o)
    assert len(list(m._entries)) == 4


def test_memory_different_targets_do_not_cross_block():
    m = FailedStrategyMemory()
    a = outcome_from_denial(GateDenied("URL policy: Local addresses are not allowed"),
                            argv=["curl", "http://127.0.0.1:8000/"], target="127.0.0.1")
    b = outcome_from_denial(GateDenied("URL policy: Local addresses are not allowed"),
                            argv=["curl", "http://127.0.0.2:8000/"], target="127.0.0.2")
    m.remember(a)
    assert m.repeat_of(b) is False


def test_memory_escalates_env_failures_to_non_retryable_after_attempts():
    """ISSUE 4 (Shop CTF): identical environment-style runtime failures
    (connection refused / all connection attempts failed) escalate to
    non-retryable after a bounded number of attempts so the agent stops
    hammering a dead or unreachable target."""
    m = FailedStrategyMemory()

    def env_outcome():
        return ExecutionOutcome(
            tool="local_http_fetch",
            argv=["local_http_fetch", "http://127.0.0.1:3000/"],
            target="127.0.0.1", success=False, decision="allowed",
            failure_type=FailureType.TOOL_ERROR,
            stderr="[POLICY] Request failed: All connection attempts failed",
            retryable=True, source="planner")

    assert m.remember(env_outcome()) is False
    assert m.repeat_of(env_outcome()) is False          # still retryable
    assert m.remember(env_outcome()) is True
    assert m.repeat_of(env_outcome()) is False          # still retryable
    assert m.remember(env_outcome()) is True            # 3rd identical attempt
    assert m.repeat_of(env_outcome()) is True           # now hard-blocked
    assert m.repeat_of_any(env_outcome()) is True
    entry = list(m._entries.values())[-1]
    assert entry["retryable"] is False
    assert entry["attempts"] >= FailedStrategyMemory.ENV_FAILURE_ATTEMPTS


def test_memory_env_escalation_ignores_non_env_runtime_failures():
    """Runtime failures without an environment signature stay retryable and
    never hard-block (e.g. HTTP 404 responses)."""
    m = FailedStrategyMemory()

    def runtime_fail():
        return ExecutionOutcome(
            tool="curl", argv=["curl", "-s", "http://127.0.0.1:8000/x"],
            target="127.0.0.1", success=False, decision="allowed",
            failure_type=FailureType.TOOL_ERROR,
            stderr="HTTP 404 - not found", retryable=True, source="planner")

    for _ in range(5):
        m.remember(runtime_fail())
    assert m.repeat_of(runtime_fail()) is False
    assert m.repeat_of_any(runtime_fail()) is False
    for entry in m._entries.values():
        assert entry["retryable"] is True


# ── 4. Scope context (test 13) ───────────────────────────────────────────────

def test_mission_context_localhost_only():
    c = MissionContext.from_target("127.0.0.1")
    d = c.to_dict()
    assert d["network_mode"] == "localhost-only"
    assert d["scope"] == ["127.0.0.1"]
    assert d["destructive"] is False
    assert d["wireless"] is False
    assert d["external_network"] is False
    assert "localhost-only" in c.render_for_model()


def test_mission_context_never_derived_from_model_text():
    c = MissionContext.from_target("eviltarget.example.com")
    assert c.network_mode == "default"
    assert c.destructive is False
    assert c.wireless is False
    assert c.external_network is False


# ── 5. execute_step: preflight blocks non-retryable re-proposals (test 4/5/14)

class _Recorder:
    def __init__(self):
        self.events = []

    async def __call__(self, kind, payload):
        self.events.append((kind, payload))


def _planner(rec):
    from app.nexus.planner import Planner as MissionPlanner
    return MissionPlanner(callback=rec)


def _state_with_step(command, step_id=1):
    from app.nexus.models import MissionState, MissionStep
    st = MissionState(goal="enumerate local server", target="127.0.0.1")
    st.steps.append(MissionStep(id=step_id, description="x", tool=command.split()[0],
                                command=command))
    return st


@pytest.fixture
def fake_gate(monkeypatch):
    calls = {"n": 0}
    async def fake_exec_gate(req, **kwargs):
        calls["n"] += 1
        return {"returncode": 0, "stdout": "ok", "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", fake_exec_gate)
    return calls


def test_ssrf_strategy_denied_once_then_blocked_without_regate(fake_gate, monkeypatch):
    def deny(req):
        raise GateDenied("URL policy: Local addresses are not allowed")
    monkeypatch.setattr("app.nexus.planner.validate_exec_request", deny)

    rec = _Recorder()
    planner = _planner(rec)
    for i in range(1, 4):
        st = _state_with_step(f"curl -s http://127.0.0.1:8000/", step_id=i)
        _run(planner.execute_step(st.steps[0], st))
        assert st.steps[0].status == "failed"
        assert st.steps[0].outcome["failure_type"] == "SSRF_DENIED"

    # The first attempt records a POLICY DENIED; repeats are blocked pre-gate.
    blocks = [e for e in rec.events if e[0] == "step_end"
              and "STRATEGY BLOCKED" in (e[1].get("output") or "")]
    assert len(blocks) == 2
    assert fake_gate["n"] == 0                      # gate NEVER reached
    assert planner.failed_memory.duplicate_after_policy_denial == 2
    # HARD INVARIANT: non-retryable repeats never reach the gate
    assert fake_gate["n"] == 0


def test_runtime_missing_tool_blocks_identical_retry(monkeypatch):
    def ok(req):
        return _StubValid()
    monkeypatch.setattr("app.nexus.planner.validate_exec_request", ok)
    missing = {"returncode": 127, "stdout": "", "stderr": "sqlmap: not found", "error": ""}
    gate_calls = {"n": 0}
    async def stub(req, **kw):
        gate_calls["n"] += 1
        return missing
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub)
    # Deterministic observer stub — the real observer performs an unbounded
    # LLM provider call (no timeout) and would hang this policy test.
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    from app.nexus.preflight import PreflightVerdict
    monkeypatch.setattr("app.nexus.planner.preflight_check",
                        lambda *a, **kw: PreflightVerdict(allowed=True))

    rec = _Recorder()
    planner = _planner(rec)
    first_outcome = None
    for i in range(1, 4):
        st = _state_with_step(f"sqlmap -u http://127.0.0.1:8000/", step_id=i)
        _run(planner.execute_step(st.steps[0], st))
        if i == 1:
            first_outcome = st.steps[0].outcome

    statuses = [e[1]["status"] for e in rec.events if e[0] == "step_end"]
    # First attempt: executed, failed as TOOL_NOT_INSTALLED.
    assert statuses[0] == "failed"
    assert first_outcome["failure_type"] == "TOOL_NOT_INSTALLED"
    # Repeats blocked BEFORE the gate (gate ran once total).
    blocks = [e for e in rec.events if e[0] == "step_end"
              and "STRATEGY BLOCKED" in (e[1].get("output") or "")]
    assert len(blocks) == 2
    assert gate_calls["n"] == 1


def test_retryable_repair_is_not_blocked(fake_gate, monkeypatch):
    call = {"n": 0}
    async def fake(req, **kw):
        call["n"] += 1
        return {"returncode": 0, "stdout": "ok", "stderr": "", "error": ""}
    monkeypatch.setattr("app.nexus.planner.validate_exec_request", lambda req: _StubValid())
    monkeypatch.setattr("app.nexus.planner.exec_gate", fake)
    # Deterministic observer stub — the real observer performs an unbounded
    # LLM provider call (no timeout) and would hang this policy test.
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    from app.nexus.preflight import PreflightVerdict
    monkeypatch.setattr("app.nexus.planner.preflight_check",
                        lambda *a, **kw: PreflightVerdict(allowed=True))
    rec = _Recorder()
    planner = _planner(rec)
    st = _state_with_step(f"ping -c 1 127.0.0.1")
    _run(planner.execute_step(st.steps[0], st))
    assert st.steps[0].status == "done"
    assert st.steps[0].outcome["failure_type"] == "SUCCESS"
    assert call["n"] == 1
    assert planner.failed_memory.duplicate_after_policy_denial == 0


def test_ai_cannot_bypass_policy_through_proposal(fake_gate, monkeypatch):
    """Even a re-formulated identical intent still meets the gate/memory."""
    calls = {"settings": 0}
    def varying_deny(req):
        calls["settings"] += 1
        raise GateDenied("SafePath: Path is in a protected location: /usr/share/wordlists/dirb/common.txt")
    monkeypatch.setattr("app.nexus.planner.validate_exec_request", varying_deny)
    rec = _Recorder()
    planner = _planner(rec)
    for cmd in [
        "gobuster dir -u http://127.0.0.1:8000 -w /usr/share/wordlists/dirb/common.txt",
        "gobuster dir -u http://127.0.0.1:8000 -w /usr/share/wordlists/dirb/common.txt -t 10",
        "gobuster dir -u http://127.0.0.1:8000 -w /usr/share/wordlists/dirb/common.txt -q",
    ]:
        st = _state_with_step(cmd, step_id=calls["settings"])
        _run(planner.execute_step(st.steps[0], st))
        assert st.steps[0].status == "failed"
        assert st.steps[0].outcome is not None
        assert st.steps[0].outcome["failure_type"] == "PATH_DENIED"
    assert fake_gate["n"] == 0
    assert planner.failed_memory.duplicate_after_policy_denial == 2




# ── 6. Observer gets structured outcome (test 11) ────────────────────────────

def test_observer_prompt_has_policy_block_and_untrusted_marker(monkeypatch):
    captured = {}
    def fake_gv(model, prompt, schema_cls, **kw):
        captured["prompt"] = prompt
        class _F:
            findings = ["server found"]
        return _F()
    monkeypatch.setattr("app.nexus.observer.generate_validated", fake_gv)
    from app.nexus.observer import observe
    outcome = outcome_from_denial(GateDenied("URL policy: Local addresses are not allowed"),
                                  argv=["curl", "-s", "http://127.0.0.1:8000/"], target="127.0.0.1")
    _run(observe(1, "curl", "curl -s http://127.0.0.1:8000/", "  <html>fake</html>  ", outcome))
    prompt = captured["prompt"]
    assert "<execution-policy>" in prompt
    assert "SSRF_DENIED" in prompt
    assert "UNTRUSTED tool output" in prompt


# ── 7. Reflection sees policy + memory + scope (test 12) ─────────────────────

def test_reflect_prompt_contains_policy_memory_and_scope(monkeypatch):
    captured = {}

    def fake_gv(model, prompt, schema_cls, **kw):
        captured["prompt"] = prompt
        class _F(schema_cls):
            mission_complete = False
            new_steps = []
        return _F()
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false, "new_steps": []}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task", lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    from app.nexus.planner import Planner as MissionPlanner, _default_callback
    from app.nexus.models import MissionState, MissionStep
    planner = MissionPlanner(callback=_default_callback)
    st = MissionState(goal="enumerate local server", target="127.0.0.1",
                      mission_context=MissionContext.from_target("127.0.0.1").to_dict())
    st.steps.append(MissionStep(id=1, description="x", tool="curl",
                                command="curl -s http://127.0.0.1:8000/",
                                status="failed", output="denied",
                                outcome={
                                    "tool": "curl", "success": False, "failure_type": "SSRF_DENIED",
                                    "policy_rule": "URL_POLICY", "retryable": False,
                                    "alternatives": ["use an approved network enumeration tool"],
                                    "stdout": "", "stderr": "", "exit_code": None,
                                }))
    o = outcome_from_denial(GateDenied("URL policy: Local addresses are not allowed"),
                            argv=["curl", "-s", "http://127.0.0.1:8000/"], target="127.0.0.1")
    planner.failed_memory.remember(o)
    done = _run(planner.reflect(st))
    assert done is True                         # mission ends after last step

    # The reflection prompt must carry trusted policy context, memory and scope.
    prompt = captured.get("prompt", "")
    assert "<mission-context>" in prompt and "localhost-only" in prompt
    assert "<execution-policy>" in prompt and "SSRF_DENIED" in prompt
    assert "URL_POLICY" in prompt
    assert "STRATEGY MEMORY" in prompt
    assert "retryable: false" in prompt
    assert planner.failed_memory.render(max_items=8)


# ── 8. Provider failure propagation (test 10) ────────────────────────────────

def test_create_initial_plan_preserves_provider_error(monkeypatch):
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.prompts import E4B_PLANNER_PROMPT

    async def boom(*a, **kw):
        raise Exception("Client error '429 Too Many Requests' for url 'https://generativelanguage.googleapis.com/v1alpha/models/gemini-3.5-flash:generateContent'")
    monkeypatch.setattr("app.nexus.planner.generate_validated", boom)
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", boom)
    monkeypatch.setattr("app.nexus.router.get_tactical_recommendations",
                        lambda g: {"tools": [], "strategy": "enum"})
    monkeypatch.setattr("app.nexus.router.score_complexity", lambda g: 10)

    planner = MissionPlanner()
    st = _run(planner.create_initial_plan("enumerate 127.0.0.1:8000", "127.0.0.1"))
    assert st.plan_source == "fallback"
    assert "429 Too Many Requests" in st.ai_error
    from app.core.config import HEXSTRIKE_PRIMARY_MODEL
    assert st.model_used == HEXSTRIKE_PRIMARY_MODEL


# ── 9. State serialization (test 15) ─────────────────────────────────────────

def test_mission_state_serializes_outcomes_and_context():
    from app.nexus.models import MissionState
    st = MissionState(goal="x", target="127.0.0.1",
                      mission_context=MissionContext.from_target("127.0.0.1").to_dict())
    o = outcome_from_denial(GateDenied("URL policy: Local addresses are not allowed"),
                            argv=["curl", "-s", "http://127.0.0.1:8000/"], target="127.0.0.1")
    st.execution_outcomes.append(o.to_dict())
    data = st.model_dump()
    assert data["mission_context"]["network_mode"] == "localhost-only"
    assert data["execution_outcomes"][0]["failure_type"] == "SSRF_DENIED"
    assert data["execution_outcomes"][0]["retryable"] is False

# ── 10. Raw-JSON reflection fallback must not crash on dict new_steps ────────
# Production incident (Juice Shop mission d4270818…): provider throttle failed
# the validated call; the raw fallback returned new_steps as plain dicts and
# reflect() crashed with AttributeError ('dict' has no model_dump), failing
# the whole mission after one iteration.

def test_reflect_accepts_raw_dict_new_steps(monkeypatch):
    from app.nexus.planner import Planner as MissionPlanner, _default_callback
    from app.nexus.models import MissionState, MissionStep
    from app.nexus.execution_outcome import MissionContext

    async def throttled(*a, **kw):
        raise Exception("rate_limit: 429 Too Many Requests")
    monkeypatch.setattr("app.nexus.planner.generate_validated", throttled)

    async def raw_json(*a, **kw):
        return ('{"mission_complete": false, "decision": "continue", '
                '"new_steps": [{"id": 9, "description": "probe ftp dir", '
                '"tool": "local_http_fetch", '
                '"command": "local_http_fetch http://127.0.0.1:3000/ftp/"}]}')
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", raw_json)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    planner = MissionPlanner(callback=_default_callback)
    st = MissionState(goal="pentest juice shop", target="127.0.0.1:3000",
                      mission_context=MissionContext.from_target("127.0.0.1").to_dict())
    st.steps.append(MissionStep(id=1, description="reachability",
                                tool="local_http_fetch",
                                command="local_http_fetch http://127.0.0.1:3000/",
                                status="done"))
    st.current_step = 0

    done = _run(planner.reflect(st))          # must not raise
    assert done is False                       # a new step was queued
    appended = st.steps[-1]
    assert len(st.steps) == 2
    assert appended.description == "probe ftp dir"
    assert appended.tool == "local_http_fetch"
    assert appended.command == "local_http_fetch http://127.0.0.1:3000/ftp/"
    assert appended.status == "pending"


# ── 11. Fallback plan for http targets must be web-capable ───────────────────
# Production incident: AI planning failed (provider throttle) and the generic
# ping/ip fallback wasted the first two steps of a Juice Shop mission
# (ping cannot resolve a URL; ip addr is irrelevant).

def test_fallback_plan_for_http_target_is_web_capable():
    from app.nexus.planner import _generate_fallback_plan
    steps = _generate_fallback_plan(
        "pentest the local juice shop", "http://127.0.0.1:3000")
    assert steps, "fallback plan must not be empty"
    tools = [s["tool"] for s in steps]
    assert "ping" not in tools and "ip" not in tools
    assert tools[0] in ("curl", "local_http_fetch")
    assert any("3000" in s["command"] for s in steps)
    assert any("robots.txt" in s["command"] for s in steps)
    assert all(len(s["command"]) < 400 for s in steps)


def test_fallback_plan_non_http_unchanged():
    from app.nexus.planner import _generate_fallback_plan
    steps = _generate_fallback_plan("scan host", "192.168.1.7")
    assert [s["tool"] for s in steps] == ["ping", "nmap", "nc"]
