"""P4-D1: Provider/model health router regressions.

Tests the P4-D1 deliverables:

  1. fastest healthy model selected
  2. unhealthy 429 model skipped during cooldown
  3. 402 (credits) model skipped
  4. 404 (model unavailable) model skipped
  5. transient failure cooldown expires
  6. successful call improves health score
  7. slow model loses to faster healthy model
  8. fallback occurs after primary failure
  9. all providers unavailable → loud fallback
  10. provider router does not alter exec_gate behavior
  11. existing P4-C benchmark path remains unchanged
  12. model selection is recorded in mission state

All tests use mocks only — no network access, no tool execution, no real LLM.
"""
import asyncio
import time

import pytest

from app.services.provider_router import (
    get_router, reset_router, classify_failure,
    RATE_LIMIT, CREDITS, MODEL_UNAVAILABLE, CONNECTION, TIMEOUT, OTHER,
)


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@pytest.fixture(autouse=True)
def _clean_router():
    reset_router()
    yield
    reset_router()


class _StubValid:
    risk = "SAFE_READ"


def _mission(**kw):
    from app.nexus.models import MissionState
    from app.nexus.execution_outcome import MissionContext
    kw.setdefault("mission_context", MissionContext.from_target("127.0.0.1:5000").to_dict())
    kw.setdefault("start_time", time.time())
    kw.setdefault("max_duration", 180.0)
    return MissionState(goal="find vulnerable component", target="127.0.0.1:5000", **kw)


# ── 1. fastest healthy model selected ─────────────────────────────────────────

def test_fastest_healthy_model_selected():
    r = get_router()
    _run(r.record_success("gemini/slow", 20.0))
    _run(r.record_success("gemini/fast", 2.0))
    ordered = _run(r.select_models(["gemini/slow", "gemini/fast"]))
    assert ordered[0] == "gemini/fast"
    assert ordered[1] == "gemini/slow"


# ── 2/3/4. unhealthy models skipped during cooldown ───────────────────────────

def test_429_model_skipped_during_cooldown():
    r = get_router()
    _run(r.record_failure("gemini/a", "litellm.RateLimitError: 429 rate limit exceeded"))
    _run(r.record_success("gemini/b", 1.0))
    ordered = _run(r.select_models(["gemini/a", "gemini/b"]))
    assert ordered[0] == "gemini/b"          # healthy first
    assert ordered[-1] == "gemini/a"         # cooling model retained as last resort
    assert classify_failure("429 too many requests") == RATE_LIMIT


def test_402_model_skipped():
    r = get_router()
    _run(r.record_failure("openrouter/x", "402 This request requires more credits"))
    _run(r.record_success("gemini/b", 1.0))
    ordered = _run(r.select_models(["openrouter/x", "gemini/b"]))
    assert ordered[0] == "gemini/b"
    assert ordered[-1] == "openrouter/x"
    assert classify_failure("402 payment required, insufficient balance") == CREDITS


def test_404_model_skipped():
    r = get_router()
    _run(r.record_failure("openrouter/ghost", "404 NotFound: model does not exist"))
    _run(r.record_success("gemini/b", 1.0))
    ordered = _run(r.select_models(["openrouter/ghost", "gemini/b"]))
    assert ordered[0] == "gemini/b"
    assert ordered[-1] == "openrouter/ghost"
    assert classify_failure("404 model_not_found for qwen/x:free") == MODEL_UNAVAILABLE


# ── 5. transient failure cooldown expires ─────────────────────────────────────

def test_transient_failure_cooldown_expires():
    r = get_router()
    _run(r.record_failure("gemini/a", "429 rate limit"))
    assert r.in_cooldown("gemini/a")
    # cooldown is time-based and expires (simulate clock advance)
    r.get_health("gemini/a").cooldown_until = time.time() - 1.0
    assert not r.in_cooldown("gemini/a")
    ordered = _run(r.select_models(["gemini/a", "gemini/b"]))
    assert ordered[0] == "gemini/a"          # eligible again after expiry


# ── 6. successful call improves health score ─────────────────────────────────

def test_successful_call_improves_health_score():
    r = get_router()
    _run(r.record_success("model/a", 25.0))          # slow start
    _run(r.record_success("model/b", 5.0))
    assert _run(r.select_models(["model/a", "model/b"]))[0] == "model/b"
    for _ in range(9):                                # a becomes fast after successes
        _run(r.record_success("model/a", 1.0))
    h = r.get_health("model/a")
    assert h.avg_latency < 5.0                        # EMA dropped below b's
    assert _run(r.select_models(["model/a", "model/b"]))[0] == "model/a"


# ── 7. slow model loses to faster healthy model ──────────────────────────────

def test_slow_model_loses_to_faster_healthy_model():
    r = get_router()
    _run(r.record_success("model/slow", 30.0))
    _run(r.record_success("model/fast", 1.5))
    ordered = _run(r.select_models(["model/slow", "model/fast"]))
    assert ordered == ["model/fast", "model/slow"]


# ── 8. fallback occurs after primary failure ─────────────────────────────────

def _fake_response(content: str):
    class _M:
        pass
    _M.content = content
    class _C:
        message = _M()
    class _R:
        choices = [_C()]
    return _R()


def _blank_provider_keys(monkeypatch):
    """Ensure the candidate queue is exactly [primary, fallback] so tests are
    deterministic regardless of the host environment's configured keys."""
    import os
    import app.services.local_gemma_agent as lga
    from app.core import config
    for name in ("GEMINI_API_KEY", "HEXSTRIKE_CLOUD_API_KEY", "DEEPSEEK_API_KEY",
                 "XAI_API_KEY", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.setattr(config, name, "", raising=False)
    monkeypatch.setattr(config, "DISABLE_LOCAL_FALLBACK", True)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    monkeypatch.setattr(lga.config, "HEXSTRIKE_PRIMARY_MODEL", "test/primary")
    monkeypatch.setattr(lga.config, "HEXSTRIKE_FALLBACK_MODEL", "test/fallback")


def test_fallback_occurs_after_primary_failure(monkeypatch):
    import app.services.local_gemma_agent as lga

    async def _no_sleep(*a, **kw):
        return None
    monkeypatch.setattr(lga.asyncio, "sleep", _no_sleep)
    _blank_provider_keys(monkeypatch)

    calls = []
    async def fake_acompletion(**kw):
        calls.append(kw["model"])
        if kw["model"] == "test/primary":
            raise Exception("429 rate limit exceeded for test/primary")
        return _fake_response("<|think|>use nmap<|/think|><|execute|>nmap -sV 127.0.0.1<|/execute|>")
    monkeypatch.setattr(lga.litellm, "acompletion", fake_acompletion)

    result = _run(lga.call_litellm("scan the target", format_type="json"))
    assert calls[0] == "test/primary"                 # primary attempted first
    assert result["model_used"] == "test/fallback"    # fallback answered
    assert "nmap -sV 127.0.0.1" in result["response"]  # content flowed through
    assert "latency" in result
    # router recorded the failure (cooldown) and the success
    r = get_router()
    assert r.in_cooldown("test/primary")
    assert r.get_health("test/fallback").success_count >= 1


# ── 9. all providers unavailable → loud fallback ─────────────────────────────

def test_all_providers_unavailable_loud_failure(monkeypatch):
    import app.services.local_gemma_agent as lga

    async def _no_sleep(*a, **kw):
        return None
    monkeypatch.setattr(lga.asyncio, "sleep", _no_sleep)
    _blank_provider_keys(monkeypatch)

    async def fake_acompletion(**kw):
        raise Exception(f"{kw['model']}: 429 rate limit exhausted")
    monkeypatch.setattr(lga.litellm, "acompletion", fake_acompletion)

    with pytest.raises(Exception) as ei:
        _run(lga.call_litellm("scan"))
    msg = str(ei.value)
    assert "All models in the switchboard failed" in msg   # loud, never silent
    assert "test/primary" in msg and "test/fallback" in msg  # exact provider summary


# ── 10. provider router does not alter exec_gate behavior ────────────────────

def test_provider_router_does_not_alter_exec_gate():
    from app.core.exec_gate import ExecRequest, GateDenied, validate_exec_request

    from app.core.exec_gate import RiskClass
    ok = validate_exec_request(ExecRequest(
        argv=["nmap", "-sV", "127.0.0.1"], source="test", target="127.0.0.1"))
    assert ok.risk == RiskClass.NETWORK

    with pytest.raises(GateDenied) as ei:
        validate_exec_request(ExecRequest(
            argv=["python3", "-c", "import os; os.system('id')"], source="test"))
    assert "Interpreter" in str(ei.value)                 # interpreter ban intact


# ── 11. existing P4-C benchmark path remains unchanged ───────────────────────

def test_p4c_benchmark_path_unchanged():
    """The router only reorders the existing candidate list; it never drops,
    adds, or changes provider-gated eligibility."""
    from app.services.local_gemma_agent import get_candidate_models
    candidates = get_candidate_models()
    assert isinstance(candidates, list)
    r = get_router()
    ordered = _run(r.select_models(candidates))
    assert set(ordered) == set(candidates)                # same set, no drops
    assert len(ordered) == len(candidates)
    assert not r.in_cooldown(candidates[0]) if candidates else True


def test_p4c_run_mission_loop_still_works(monkeypatch):
    """A mocked P4-C-style mission still completes its loop with the router
    hooks in place (no crash, no contract break)."""
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep

    async def stub_gate(req, **kw):
        return {"returncode": 0, "stdout": "port 5000 open: running http server",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())
    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_gv(model, prompt, schema_cls, **kw):
        return None
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    # Suppress P47 bootstrap so only the queued nmap step executes.
    monkeypatch.setattr("app.nexus.planner.cheap_validation_probe",
                        lambda state: None)
    monkeypatch.setattr("app.nexus.attack_chain.chain_probe_step",
                        lambda state: None)

    st = _mission()
    st.steps = [MissionStep(id=1, description="scan", tool="nmap",
                            command="nmap -sV 127.0.0.1")]
    result = _run(run_mission("find the vulnerable component", "127.0.0.1:5000",
                              initial_state=st))
    assert result["status"] in ("incomplete", "complete")
    assert result["stopped_reason"] in ("plan_exhausted", "time_budget",
                                        "objective_achieved_by_reflection",
                                        "vulnerability_confirmed", "plateau")


# ── 12. model selection is recorded in mission state ─────────────────────────

def test_model_selection_recorded_in_mission_state(monkeypatch):
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models_validated import MissionStepModel
    from app.core import config as core_config

    # Candidate queue contains [slow, fast] (provider-gated, gemini key held
    # truthy so the seeded models pass _provider_ok) — other providers blanked
    for name in ("HEXSTRIKE_CLOUD_API_KEY", "DEEPSEEK_API_KEY", "XAI_API_KEY",
                 "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.setattr(core_config, name, "", raising=False)
    monkeypatch.setattr(core_config, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(core_config, "DISABLE_LOCAL_FALLBACK", True)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    monkeypatch.setattr(core_config, "HEXSTRIKE_PRIMARY_MODEL", "gemini/slow-model")
    monkeypatch.setattr(core_config, "HEXSTRIKE_FALLBACK_MODEL", "gemini/fast-model")

    # Router prefers the fast model
    r = get_router()
    _run(r.record_success("gemini/fast-model", 1.2))
    _run(r.record_success("gemini/slow-model", 40.0))

    async def fake_gv(model, prompt, schema_cls, **kw):
        captured["model"] = model
        return schema_cls(steps=[
            MissionStepModel(description="scan the target service", tool="nmap",
                             command="nmap -sV 127.0.0.1:5000"),
            MissionStepModel(description="fetch the web root", tool="local_http_fetch",
                             command="local_http_fetch http://127.0.0.1:5000"),
        ])
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    captured = {}

    planner = MissionPlanner()
    st = _run(planner.create_initial_plan(
        "Find and validate the intentionally vulnerable component",
        "127.0.0.1:5000"))
    assert captured["model"] == "gemini/fast-model"   # router chose the fastest
    assert st.model_selected == "gemini/fast-model"   # recorded in mission state
    assert st.plan_source == "ai"
    assert len(st.steps) >= 2
