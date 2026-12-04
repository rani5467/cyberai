"""Stage 3 (AEG-MODEL-02): Unified model routing & tenant-isolated health/cooldown tests.

Covers all Stage 3 requirements offline with isolated test state:
1. Org A invalid credential (401/403) does not affect Org B.
2. Org A quota/billing (402 / org 429) does not globally cooldown the model.
3. Genuine provider outage (503/outage/404/global metadata) affects shared global health.
4. Tenant-scoped cooldown expiration and recovery.
5. Global provider cooldown expiration and recovery.
6. Ambiguous 429 classification does not globally poison provider health.
7. Explicit requested model priority preserved across unified routing.
8. Generic aliases retain ProviderRouter latency ranking in non-strict mode.
9. Strict mode never switches candidates on error, empty response, or cooldown.
10. Concurrent requests from separate organizations cannot contaminate routing/health.
11. Successful requests recover only the appropriate health state.
12. Policy-denied actions never degrade provider health or set cooldowns.
"""
from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel


def _fake_completion(text: str = '{"ok": true}', reported_model: str | None = None):
    ns = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=text))],
        usage=SimpleNamespace(
            prompt_tokens=10,
            completion_tokens=5,
            total_tokens=15,
            completion_tokens_details=SimpleNamespace(reasoning_tokens=0),
        ),
    )
    if reported_model is not None:
        ns.model = reported_model
    return ns


@pytest.fixture(autouse=True)
def _clean_routing_state():
    from app.nexus.router import reset_model_blacklist
    from app.services.provider_router import reset_router

    reset_model_blacklist()
    reset_router()
    yield
    reset_model_blacklist()
    reset_router()


def _enter_org_ctx(user_id: int, username: str, org_id: str):
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx

    lc = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=user_id,
        username=username,
        organization_id=org_id,
        workspace_id=None,
        organization_role="owner",
        workspace_role=None,
        scope="organization",
        lifecycle=lc,
    )
    token = current_tenant_ctx.set(ctx)
    return ctx, lc, token


def _exit_org_ctx(lc, token):
    from app.core.tenant_context import current_tenant_ctx

    current_tenant_ctx.reset(token)
    lc.close(reason="test_cleanup")


@pytest.mark.asyncio
async def test_org_a_invalid_credential_does_not_affect_org_b(monkeypatch):
    from app.core import vault
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent
    from app.services.provider_router import SCOPE_GLOBAL, SCOPE_TENANT, get_router

    org_keys = {
        ("gemini", "org-a"): "test-gemini-org-a-revoked-001",
        ("gemini", "org-b"): "test-gemini-org-b-valid-002",
        ("openrouter", "org-a"): "test-openrouter-org-a-backup-001",
    }
    monkeypatch.setattr(
        vault,
        "get_runtime_credential",
        lambda provider, db=None, organization_id=None, user="system": org_keys.get((provider, organization_id)),
    )
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["gemini/gemini-2.5-flash", "openrouter/backup"],
    )
    monkeypatch.setattr("asyncio.sleep", AsyncMock())

    calls = []

    async def fake_acompletion(**kwargs):
        calls.append((kwargs["model"], kwargs.get("api_key")))
        if kwargs.get("api_key") == org_keys[("gemini", "org-a")]:
            raise RuntimeError("401 Unauthorized: Invalid API key")
        return _fake_completion("ok", reported_model=kwargs["model"])

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", fake_acompletion)

    # Org A fails with 401 invalid credential -> fails over to openrouter/backup
    _, lc_a, tok_a = _enter_org_ctx(1, "alice", "org-a")
    try:
        res_a = await local_gemma_agent.call_litellm("hello", model="aegiscore")
        assert res_a["selected_model"] == "openrouter/backup"
        assert res_a["fallback"] is True
        assert res_a["fallback_reason"] == "auth"
    finally:
        _exit_org_ctx(lc_a, tok_a)

    router = get_router()
    assert router.in_cooldown("gemini/gemini-2.5-flash", organization_id="org-a") is True
    assert router.in_cooldown("gemini/gemini-2.5-flash", organization_id="org-b") is False
    assert nexus_router.model_available("gemini/gemini-2.5-flash", organization_id="org-b") is True
    assert router.get_health("gemini/gemini-2.5-flash", scope=SCOPE_GLOBAL).failure_count == 0
    assert router.get_health("gemini/gemini-2.5-flash", organization_id="org-a", scope=SCOPE_TENANT).failure_count == 1

    # Org B still routes directly to gemini/gemini-2.5-flash cleanly!
    _, lc_b, tok_b = _enter_org_ctx(2, "bob", "org-b")
    try:
        res_b = await local_gemma_agent.call_litellm("hello", model="aegiscore")
        assert res_b["selected_model"] == "gemini/gemini-2.5-flash"
        assert res_b["fallback"] is False
    finally:
        _exit_org_ctx(lc_b, tok_b)


@pytest.mark.asyncio
async def test_org_a_quota_and_billing_failure_does_not_globally_cooldown_model():
    from app.services.provider_router import SCOPE_GLOBAL, SCOPE_TENANT, get_router

    router = get_router()
    cat_402 = await router.record_failure(
        "openrouter/primary",
        "402 Payment Required: insufficient balance",
        organization_id="org-a",
        has_tenant_credential=True,
    )
    assert cat_402 == "credits"
    assert router.in_cooldown("openrouter/primary", organization_id="org-a") is True
    assert router.in_cooldown("openrouter/primary", organization_id="org-b") is False
    assert router.get_health("openrouter/primary", scope=SCOPE_GLOBAL).failure_count == 0
    assert router.get_health("openrouter/primary", organization_id="org-a", scope=SCOPE_TENANT).failure_count == 1

    cat_quota = await router.record_failure(
        "gemini/flash",
        "429 quota exceeded for your organization",
        organization_id="org-a",
    )
    assert cat_quota == "rate_limit"
    assert router.in_cooldown("gemini/flash", organization_id="org-a") is True
    assert router.in_cooldown("gemini/flash", organization_id="org-b") is False
    assert router.get_health("gemini/flash", scope=SCOPE_GLOBAL).failure_count == 0


@pytest.mark.asyncio
async def test_genuine_provider_outage_affects_shared_global_health_state(monkeypatch):
    from app.services import local_gemma_agent
    from app.services.provider_router import SCOPE_GLOBAL, get_router

    router = get_router()
    cat = await router.record_failure(
        "gemini/primary",
        "503 Service Unavailable: upstream outage",
        organization_id="org-a",
    )
    assert cat == "outage"
    assert router.get_health("gemini/primary", scope=SCOPE_GLOBAL).failure_count == 1
    # Both Org A and Org B must see global outage cooldown.
    assert router.in_cooldown("gemini/primary", organization_id="org-a") is True
    assert router.in_cooldown("gemini/primary", organization_id="org-b") is True

    # Explicit global rate limit metadata also updates global shared cooldown.
    await router.record_failure(
        "openrouter/shared",
        "429 Too Many Requests",
        organization_id="org-a",
        has_tenant_credential=False,
        provider_metadata={"scope": "global", "rate_limit_scope": "provider"},
    )
    assert router.in_cooldown("openrouter/shared", organization_id="org-b") is True

    # Routing under Org B respects the global outage and selects backup first.
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["gemini/primary", "deepseek/backup"],
    )
    decision = await router.plan_route(
        requested_model="aegiscore",
        organization_id="org-b",
        candidate_loader=lambda org_id: ["gemini/primary", "deepseek/backup"],
    )
    assert decision.model_queue[0] == "deepseek/backup"
    assert decision.pre_demoted_from == "gemini/primary"
    assert decision.cooldown_source == SCOPE_GLOBAL


@pytest.mark.asyncio
async def test_tenant_scoped_cooldown_expiration_and_recovery():
    from app.services.provider_router import SCOPE_TENANT, get_router

    router = get_router()
    await router.record_failure(
        "gemini/flash",
        "401 invalid api key",
        organization_id="org-a",
        has_tenant_credential=True,
    )
    assert router.in_cooldown("gemini/flash", organization_id="org-a") is True

    # Advance tenant cooldown past expiry.
    h_tenant = router.get_health("gemini/flash", organization_id="org-a", scope=SCOPE_TENANT)
    h_tenant.cooldown_until = time.time() - 1.0
    assert router.in_cooldown("gemini/flash", organization_id="org-a") is False

    # Re-enter cooldown then recover via explicit success (e.g., key rotated).
    await router.record_failure(
        "gemini/flash",
        "401 invalid api key",
        organization_id="org-a",
        has_tenant_credential=True,
    )
    assert router.in_cooldown("gemini/flash", organization_id="org-a") is True
    await router.record_success("gemini/flash", 0.4, organization_id="org-a")
    assert router.in_cooldown("gemini/flash", organization_id="org-a") is False
    assert h_tenant.consecutive_failures == 0
    assert h_tenant.success_count == 1


@pytest.mark.asyncio
async def test_global_provider_cooldown_expiration_and_recovery():
    from app.services.provider_router import SCOPE_GLOBAL, get_router

    router = get_router()
    await router.record_failure("gemini/pro", "502 Bad Gateway", organization_id="org-a")
    assert router.in_cooldown("gemini/pro", organization_id="org-b") is True

    hg = router.get_health("gemini/pro", scope=SCOPE_GLOBAL)
    hg.cooldown_until = time.time() - 1.0
    assert router.in_cooldown("gemini/pro", organization_id="org-a") is False
    assert router.in_cooldown("gemini/pro", organization_id="org-b") is False

    # Second global failure recovered via successful request from any org.
    await router.record_failure("gemini/pro", "503 Service Unavailable", organization_id="org-a")
    assert router.in_cooldown("gemini/pro", organization_id="org-b") is True
    await router.record_success("gemini/pro", 0.8, organization_id="org-b")
    assert router.in_cooldown("gemini/pro", organization_id="org-a") is False
    assert router.in_cooldown("gemini/pro", organization_id="org-b") is False
    assert hg.consecutive_failures == 0


@pytest.mark.asyncio
async def test_ambiguous_429_does_not_globally_poison_provider_health():
    from app.services.provider_router import SCOPE_GLOBAL, get_router

    router = get_router()
    # Bare 429 without explicit provider-wide markers must be treated as tenant-scoped.
    cat = await router.record_failure("gemini/flash", "429 Too Many Requests", organization_id="org-a")
    assert cat == "rate_limit"
    assert router.in_cooldown("gemini/flash", organization_id="org-a") is True
    assert router.in_cooldown("gemini/flash", organization_id="org-b") is False
    assert router.get_health("gemini/flash", scope=SCOPE_GLOBAL).failure_count == 0


@pytest.mark.asyncio
async def test_explicit_requested_model_priority_preserved(monkeypatch):
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    router = get_router()
    await router.record_success("gemini/fast", 0.05, organization_id="org-a")
    await router.record_success("custom/slower", 3.5, organization_id="org-a")

    decision = await router.plan_route(
        requested_model="custom/slower",
        strict_model=False,
        organization_id="org-a",
        candidates=["gemini/fast", "custom/slower"],
    )
    assert decision.model_queue == ["custom/slower", "gemini/fast"]
    assert decision.intended_primary == "custom/slower"

    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["gemini/fast", "custom/slower"],
    )

    called = []

    async def fake_acompletion(**kwargs):
        called.append(kwargs["model"])
        return _fake_completion("explicit-won")

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", fake_acompletion)
    _, lc_a, tok_a = _enter_org_ctx(1, "alice", "org-a")
    try:
        res = await local_gemma_agent.call_litellm("hi", model="custom/slower")
        assert called == ["custom/slower"]
        assert res["selected_model"] == "custom/slower"
        assert res["fallback"] is False
    finally:
        _exit_org_ctx(lc_a, tok_a)


@pytest.mark.asyncio
async def test_generic_aliases_retain_provider_router_latency_ordering_in_nonstrict_mode():
    from app.services.provider_router import get_router

    router = get_router()
    await router.record_success("openrouter/slow", 5.0, organization_id="org-a")
    await router.record_success("gemini/fast", 0.2, organization_id="org-a")

    for alias in (None, "", "default", "aegiscore", "aegiscore-core"):
        decision = await router.plan_route(
            requested_model=alias,
            strict_model=False,
            organization_id="org-a",
            candidates=["openrouter/slow", "gemini/fast"],
        )
        assert decision.resolved_model is None
        assert decision.model_queue[0] == "gemini/fast"
        assert decision.pre_demoted_from is None


@pytest.mark.asyncio
async def test_strict_mode_never_switches_candidates_across_litellm_and_validated(monkeypatch):
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["custom/strict", "gemini/backup"],
    )
    called = []

    async def empty_or_fail(**kwargs):
        called.append(kwargs["model"])
        if len(called) == 1:
            return _fake_completion("   ")
        raise RuntimeError("503 failure")

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", empty_or_fail)

    with pytest.raises(Exception, match="All models in the switchboard failed"):
        await local_gemma_agent.call_litellm("hi", model="custom/strict", strict_model=True)
    assert called == ["custom/strict"]
    # Strict model is now in cooldown for __unscoped__; second strict call raises immediately without fallback.
    with pytest.raises(RuntimeError, match="cooldown"):
        await local_gemma_agent.call_litellm("hi", model="custom/strict", strict_model=True)
    assert called == ["custom/strict"]

    # Unified generate_validated() also refuses candidate switching in strict mode.
    class Out(BaseModel):
        ok: bool = True

    get_router().reset()
    val_calls = []
    instructor = pytest.importorskip("instructor")

    class FakeCompletions:
        @staticmethod
        async def create_with_completion(**kw):
            val_calls.append(kw["model"])
            raise RuntimeError("429 strict rate limit")

    class FakeClient:
        chat = SimpleNamespace(completions=FakeCompletions())

    monkeypatch.setattr(instructor, "from_litellm", lambda ac, mode=None: FakeClient())
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: None)
    with pytest.raises(RuntimeError, match="429 strict rate limit"):
        await nexus_router.generate_validated("custom/strict", "hi", Out, strict_model=True)
    assert val_calls == ["custom/strict"]


@pytest.mark.asyncio
async def test_concurrent_requests_from_separate_orgs_cannot_contaminate_health_or_routing(monkeypatch):
    from app.core import vault
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    org_keys = {
        ("gemini", "org-alpha"): "test-gemini-concurrent-alpha-bad-001",
        ("gemini", "org-beta"): "test-gemini-concurrent-beta-good-002",
        ("openrouter", "org-alpha"): "test-openrouter-alpha-backup-001",
        ("openrouter", "org-beta"): "test-openrouter-beta-backup-002",
    }
    monkeypatch.setattr(
        vault,
        "get_runtime_credential",
        lambda provider, db=None, organization_id=None, user="system": org_keys.get((provider, organization_id)),
    )
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["gemini/shared-model", "openrouter/backup-model"],
    )
    monkeypatch.setattr("asyncio.sleep", AsyncMock())

    async def fake_acompletion(**kwargs):
        await asyncio.sleep(0)
        key = kwargs.get("api_key")
        if kwargs["model"] == "gemini/shared-model" and key == org_keys[("gemini", "org-alpha")]:
            raise RuntimeError("401 Unauthorized: revoked org-alpha key")
        return _fake_completion(f"ok:{key}", reported_model=kwargs["model"])

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", fake_acompletion)

    async def run_alpha():
        _, lc, tok = _enter_org_ctx(11, "alpha", "org-alpha")
        try:
            r1 = await local_gemma_agent.call_litellm("task1", model="aegiscore")
            r2 = await local_gemma_agent.call_litellm("task2", model="aegiscore")
            return r1, r2
        finally:
            _exit_org_ctx(lc, tok)

    async def run_beta():
        _, lc, tok = _enter_org_ctx(22, "beta", "org-beta")
        try:
            r1 = await local_gemma_agent.call_litellm("task1", model="aegiscore")
            r2 = await local_gemma_agent.call_litellm("task2", model="aegiscore")
            return r1, r2
        finally:
            _exit_org_ctx(lc, tok)

    (a1, a2), (b1, b2) = await asyncio.gather(run_alpha(), run_beta())

    assert a1["selected_model"] == "openrouter/backup-model"
    assert a1["fallback"] is True
    assert a2["selected_model"] == "openrouter/backup-model"
    assert b1["selected_model"] == "gemini/shared-model"
    assert b1["fallback"] is False
    assert org_keys[("gemini", "org-beta")] in b1["response"]
    assert b2["selected_model"] == "gemini/shared-model"
    assert b2["fallback"] is False

    router = get_router()
    assert router.in_cooldown("gemini/shared-model", organization_id="org-alpha") is True
    assert router.in_cooldown("gemini/shared-model", organization_id="org-beta") is False


@pytest.mark.asyncio
async def test_successful_requests_recover_appropriate_health_state_only():
    from app.services.provider_router import SCOPE_TENANT, get_router

    router = get_router()
    await router.record_failure("gemini/flash", "401 invalid key", organization_id="org-a")
    await router.record_failure("gemini/flash", "401 invalid key", organization_id="org-b")

    # Recovery in org-a clears org-a cooldown only, leaving org-b isolated and cooling.
    await router.record_success("gemini/flash", 0.3, organization_id="org-a")
    assert router.in_cooldown("gemini/flash", organization_id="org-a") is False
    assert router.in_cooldown("gemini/flash", organization_id="org-b") is True
    assert router.get_health("gemini/flash", organization_id="org-a", scope=SCOPE_TENANT).consecutive_failures == 0
    assert router.get_health("gemini/flash", organization_id="org-b", scope=SCOPE_TENANT).consecutive_failures == 1


@pytest.mark.asyncio
async def test_policy_denied_never_degrades_provider_health_or_creates_cooldown(monkeypatch):
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent
    from app.services.provider_router import POLICY_DENIED, SCOPE_GLOBAL, SCOPE_NONE, SCOPE_TENANT, classify_failure_detail, get_router

    detail = classify_failure_detail("GateDenied: tool_policy_denied for command", organization_id="org-a")
    assert detail.category == POLICY_DENIED
    assert detail.scope == SCOPE_NONE
    assert detail.degrades_health is False

    router = get_router()
    cat = await router.record_failure("gemini/flash", "tool_policy_denied", organization_id="org-a")
    assert cat == POLICY_DENIED
    assert router.in_cooldown("gemini/flash", organization_id="org-a") is False
    assert router.get_health("gemini/flash", scope=SCOPE_GLOBAL).failure_count == 0
    assert router.get_health("gemini/flash", organization_id="org-a", scope=SCOPE_TENANT).failure_count == 0
    assert nexus_router.blacklist_model("gemini/flash", error="policy_denied", organization_id="org-a") == 0.0
    assert nexus_router.model_available("gemini/flash", organization_id="org-a") is True

    # Policy denial inside call_litellm stops loudly without failing over or cooling down candidates.
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["gemini/flash", "openrouter/backup"],
    )
    called = []

    async def deny_acompletion(**kwargs):
        called.append(kwargs["model"])
        raise RuntimeError("policy_denied by governance boundary")

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", deny_acompletion)
    with pytest.raises(Exception, match="policy_denied"):
        await local_gemma_agent.call_litellm("hi", model="aegiscore")
    assert called == ["gemini/flash"]
    assert router.in_cooldown("gemini/flash") is False


@pytest.mark.asyncio
async def test_unified_router_resets_and_cross_tenant_mismatch_fail_closed():
    from app.nexus import router as nexus_router
    from app.services.provider_router import get_router

    router = get_router()
    await router.record_failure("gemini/flash", "503 Service Unavailable")
    assert router.in_cooldown("gemini/flash") is True
    assert nexus_router.model_available("gemini/flash") is False

    # reset_model_blacklist() unifies clearing ProviderRouter state.
    nexus_router.reset_model_blacklist()
    assert router.in_cooldown("gemini/flash") is False
    assert nexus_router.model_available("gemini/flash") is True

    # Explicit organization_id mismatching active TenantContext fails closed.
    _, lc_a, tok_a = _enter_org_ctx(1, "alice", "org-a")
    try:
        with pytest.raises(ValueError, match="Cross-tenant mismatch"):
            await router.plan_route(requested_model="aegiscore", organization_id="org-b")
    finally:
        _exit_org_ctx(lc_a, tok_a)


# ──────────────────────────────────────────────────────────────────────────────
# AEG-MODEL-02-R1 Remediation Tests
# ──────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_planner_fails_closed_on_cross_tenant_mismatch_and_candidate_loader_failure(monkeypatch):
    from app.core import config as core_config
    from app.nexus import planner as planner_mod
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    monkeypatch.setattr(core_config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/primary")

    gv_calls = []

    async def fake_gv(model, prompt, schema_cls, **kw):
        gv_calls.append(model)
        raise AssertionError("generate_validated must NOT run after routing failure")

    monkeypatch.setattr(planner_mod, "generate_validated", fake_gv)

    # 1. Cross-tenant mismatch raised by plan_route() must propagate fail-closed.
    async def mismatch_plan_route(**kw):
        raise ValueError("Cross-tenant mismatch: explicit organization_id (org-b) does not match active org-a")

    p = planner_mod.Planner()
    with monkeypatch.context() as mp:
        mp.setattr(get_router(), "plan_route", mismatch_plan_route)
        with pytest.raises(ValueError, match="Cross-tenant mismatch"):
            await p.create_initial_plan("scan target", "127.0.0.1:5000")
    assert gv_calls == []

    # 2. Candidate loader failure must propagate fail-closed (never convert to HEXSTRIKE_PRIMARY_MODEL).
    from app.services.provider_router import reset_router
    reset_router()

    def failing_candidates(organization_id=None):
        raise RuntimeError("vault unavailable during candidate enumeration")

    monkeypatch.setattr(local_gemma_agent, "get_candidate_models", failing_candidates)
    with pytest.raises(RuntimeError, match="vault unavailable"):
        await p.create_initial_plan("scan target", "127.0.0.1:5000")
    assert gv_calls == []

    # 3. Planner mission runner does not execute tools after routing failure.
    exec_calls = []

    async def fake_exec(*a, **kw):
        exec_calls.append(a)
        return {"returncode": 0, "stdout": "", "stderr": "", "error": None}

    monkeypatch.setattr(planner_mod, "exec_gate", fake_exec)
    with pytest.raises(RuntimeError, match="vault unavailable"):
        await planner_mod.run_mission("scan target", "127.0.0.1:5000")
    assert exec_calls == []


@pytest.mark.asyncio
async def test_planner_benchmark_and_non_benchmark_routing_integrity(monkeypatch):
    from app.core import config as core_config
    from app.nexus import benchmark as nexus_benchmark
    from app.nexus import planner as planner_mod
    from app.nexus.models_validated import MissionStepModel
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    monkeypatch.setattr(core_config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/bench-primary")
    monkeypatch.setattr(core_config, "HEXSTRIKE_FAST_MODEL", "")
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/bench-primary", "gemini/fast-secondary"],
    )

    router = get_router()
    await router.record_success("gemini/fast-secondary", 0.05)
    await router.record_success("openrouter/bench-primary", 4.0)

    gv_calls = []

    async def fake_gv(model, prompt, schema_cls, **kw):
        gv_calls.append((model, kw.get("strict_model")))
        return schema_cls(steps=[
            MissionStepModel(
                description="probe root",
                tool="local_http_fetch",
                command="local_http_fetch http://127.0.0.1:5000/",
            ),
            MissionStepModel(
                description="probe robots",
                tool="local_http_fetch",
                command="local_http_fetch http://127.0.0.1:5000/robots.txt",
            ),
        ])

    monkeypatch.setattr(planner_mod, "generate_validated", fake_gv)

    # Case 1: Normal non-benchmark mode picks faster healthy secondary.
    monkeypatch.setattr(nexus_benchmark, "is_benchmark_mode", lambda state=None: False)
    p = planner_mod.Planner()
    st_normal = await p.create_initial_plan("probe app", "127.0.0.1:5000")
    assert st_normal.model_selected == "gemini/fast-secondary"
    assert gv_calls[-1] == ("gemini/fast-secondary", None)

    # Case 2: Benchmark mode ignores faster secondary, picks HEXSTRIKE_PRIMARY_MODEL, forwards strict_model=True.
    monkeypatch.setattr(nexus_benchmark, "is_benchmark_mode", lambda state=None: True)
    st_bench = await p.create_initial_plan("probe app", "127.0.0.1:5000")
    assert st_bench.model_selected == "openrouter/bench-primary"
    assert gv_calls[-1] == ("openrouter/bench-primary", True)

    # Case 3: Benchmark mode with primary in cooldown fails closed before calling generate_validated.
    await router.record_failure("openrouter/bench-primary", "503 Service Unavailable")
    before_len = len(gv_calls)
    with pytest.raises(RuntimeError, match="cooldown"):
        await p.create_initial_plan("probe app", "127.0.0.1:5000")
    assert len(gv_calls) == before_len


@pytest.mark.asyncio
async def test_structured_output_and_app_validation_never_cooldown(monkeypatch):
    import json
    import instructor
    from pydantic import ValidationError
    from app.core import config as core_config
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent
    from app.services.provider_router import (
        APPLICATION_ERROR,
        MODEL_UNAVAILABLE,
        OTHER,
        SCOPE_GLOBAL,
        SCOPE_NONE,
        STRUCTURED_OUTPUT,
        classify_failure,
        classify_failure_detail,
        get_router,
    )

    class _Schema(BaseModel):
        count: int

    # Capture real ValidationError & JSONDecodeError instances.
    pyd_exc = None
    try:
        _Schema.model_validate({"count": "not-an-int"})
    except ValidationError as ve:
        pyd_exc = ve

    json_exc = None
    try:
        json.loads("{bad json")
    except json.JSONDecodeError as je:
        json_exc = je

    # 1. Classification checks: bare "validation" is NOT structured_output.
    assert classify_failure("validation failed on user parameter") == OTHER
    assert classify_failure(str(pyd_exc), exc=pyd_exc) == STRUCTURED_OUTPUT
    assert classify_failure(str(json_exc), exc=json_exc) == STRUCTURED_OUTPUT
    assert classify_failure("Internal application validation error: bad state") == APPLICATION_ERROR
    assert classify_failure("BadRequestError: response_format json_object is not supported") == MODEL_UNAVAILABLE

    d_pyd = classify_failure_detail(str(pyd_exc), organization_id="org-a", exc=pyd_exc)
    d_app = classify_failure_detail("Internal application validation error", organization_id="org-a")
    assert d_pyd.scope == SCOPE_NONE and d_pyd.degrades_health is False
    assert d_app.scope == SCOPE_NONE and d_app.degrades_health is False

    # 2. call_litellm() checks: malformed JSON & Pydantic errors fail over without cooldowns;
    #    app validation error stops fail-closed without cooldown; unsupported capability cools down.
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/primary", "gemini/backup"],
    )
    monkeypatch.setattr("asyncio.sleep", AsyncMock())

    router = get_router()
    _, lc_a, tok_a = _enter_org_ctx(1, "alice", "org-a")
    try:
        # Malformed JSON -> backup succeeds, zero cooldowns on primary
        async def bad_json_acompletion(**kw):
            if kw["model"] == "openrouter/primary":
                raise json_exc
            return _fake_completion("backup-ok")

        monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", bad_json_acompletion)
        res_json = await local_gemma_agent.call_litellm("hi", model="aegiscore")
        assert res_json["selected_model"] == "gemini/backup"
        assert res_json["fallback"] is True
        assert res_json["fallback_reason"] == STRUCTURED_OUTPUT
        assert router.in_cooldown("openrouter/primary", organization_id="org-a") is False

        # Pydantic ValidationError -> backup succeeds, zero cooldowns on primary
        async def pyd_err_acompletion(**kw):
            if kw["model"] == "openrouter/primary":
                raise pyd_exc
            return _fake_completion("backup-ok")

        monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", pyd_err_acompletion)
        router.reset()
        res_pyd = await local_gemma_agent.call_litellm("hi", model="aegiscore")
        assert res_pyd["fallback_reason"] == STRUCTURED_OUTPUT
        assert router.in_cooldown("openrouter/primary", organization_id="org-a") is False

        # Internal application validation error -> aborts without fallback or cooldown
        async def app_err_acompletion(**kw):
            raise ValueError("Internal application validation error: unexpected schema")

        monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", app_err_acompletion)
        router.reset()
        with pytest.raises(Exception, match="Internal application validation error"):
            await local_gemma_agent.call_litellm("hi", model="aegiscore")
        assert router.in_cooldown("openrouter/primary", organization_id="org-a") is False

        # Explicit unsupported JSON capability without verified global metadata -> tenant-isolated cooldown + fallback (never global poison)
        async def unsupported_json_acompletion(**kw):
            if kw["model"] == "openrouter/primary":
                raise RuntimeError("BadRequestError: response_format json_object is not supported")
            return _fake_completion("backup-ok")

        monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", unsupported_json_acompletion)
        router.reset()
        res_cap = await local_gemma_agent.call_litellm("hi", model="aegiscore")
        assert res_cap["selected_model"] == "gemini/backup"
        assert res_cap["fallback_reason"] == MODEL_UNAVAILABLE
        assert router.in_cooldown("openrouter/primary", organization_id="org-a") is True
        assert router.get_health("openrouter/primary", scope=SCOPE_GLOBAL).failure_count == 0
    finally:
        _exit_org_ctx(lc_a, tok_a)
    assert router.in_cooldown("openrouter/primary", organization_id="org-b") is False

    # 3. generate_validated() checks: preserves correction prompt retry on structured errors without cooldowns,
    #    aborts on internal app validation without cooldown, cools down on unsupported capability.
    router.reset()
    monkeypatch.setattr(core_config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/primary")
    monkeypatch.setattr(core_config, "HEXSTRIKE_FALLBACK_MODEL", "gemini/backup")
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: None)

    retry_prompts = []

    class RetryFakeCompletions:
        @staticmethod
        async def create_with_completion(**kw):
            retry_prompts.append((kw["model"], kw["messages"][-1]["content"]))
            if len(retry_prompts) == 1:
                raise pyd_exc
            return _Schema(count=7), SimpleNamespace(usage=None, model=kw["model"])

    monkeypatch.setattr(
        instructor,
        "from_litellm",
        lambda ac, mode=None: SimpleNamespace(chat=SimpleNamespace(completions=RetryFakeCompletions())),
    )
    out_val = await nexus_router.generate_validated("openrouter/primary", "extract count", _Schema, max_retries=1)
    assert out_val.count == 7
    assert [m for m, _ in retry_prompts] == ["openrouter/primary", "openrouter/primary"]
    assert "Please provide a corrected response" in retry_prompts[1][1]
    assert nexus_router.model_available("openrouter/primary") is True

    # App validation error in generate_validated -> no cooldown, fails closed immediately without candidate switch.
    app_calls = []

    class AppErrCompletions:
        @staticmethod
        async def create_with_completion(**kw):
            app_calls.append(kw["model"])
            raise ValueError("Internal application validation error: contract mismatch")

    monkeypatch.setattr(
        instructor,
        "from_litellm",
        lambda ac, mode=None: SimpleNamespace(chat=SimpleNamespace(completions=AppErrCompletions())),
    )
    with pytest.raises(ValueError, match="Internal application validation error"):
        await nexus_router.generate_validated("openrouter/primary", "extract count", _Schema, max_retries=1)
    assert app_calls == ["openrouter/primary"]
    assert nexus_router.model_available("openrouter/primary") is True

    # Explicit unsupported JSON/response_format capability -> cools down primary and falls back.
    cap_calls = []

    class CapErrCompletions:
        @staticmethod
        async def create_with_completion(**kw):
            cap_calls.append(kw["model"])
            if kw["model"] == "openrouter/primary":
                raise RuntimeError("json mode is not supported for this model")
            return _Schema(count=9), SimpleNamespace(usage=None, model=kw["model"])

    monkeypatch.setattr(
        instructor,
        "from_litellm",
        lambda ac, mode=None: SimpleNamespace(chat=SimpleNamespace(completions=CapErrCompletions())),
    )
    out_cap = await nexus_router.generate_validated("openrouter/primary", "extract count", _Schema, max_retries=1)
    assert out_cap.count == 9
    assert cap_calls == ["openrouter/primary", "gemini/backup"]
    assert nexus_router.model_available("openrouter/primary") is False


@pytest.mark.asyncio
async def test_legacy_cooldown_sync_never_clobbers_newer_global_or_tenant_cooldowns():
    from app.nexus import router as nexus_router
    from app.services.provider_router import get_router

    router = get_router()

    # 1. Expired legacy record is cleaned up and restores availability for its own unscoped state.
    nexus_router.blacklist_model("m-legacy", error="429 rate limit")
    assert nexus_router.model_available("m-legacy") is False
    with nexus_router._model_cooldown_lock:
        nexus_router._model_cooldowns["m-legacy"]["until"] = time.time() - 1.0
    assert nexus_router.model_available("m-legacy") is True
    with nexus_router._model_cooldown_lock:
        assert "m-legacy" not in nexus_router._model_cooldowns

    # 2. Expired legacy global entry followed by a newer global outage cooldown must NOT clear the global cooldown.
    nexus_router.blacklist_model("m-global", error="503 Service Unavailable")
    with nexus_router._model_cooldown_lock:
        assert nexus_router._model_cooldowns["m-global"]["scope"] == "global"
        nexus_router._model_cooldowns["m-global"]["until"] = time.time() - 5.0
        nexus_router._model_cooldowns["m-global"]["router_until"] = time.time() - 2.0

    await router.record_failure("m-global", "503 Service Unavailable")
    assert router.in_cooldown("m-global") is True
    for _ in range(3):
        assert nexus_router.model_available("m-global") is False
        q = nexus_router._queue_with_cooldowns(["m-global", "healthy-backup"])
        assert q[0] == "healthy-backup"
    with nexus_router._model_cooldown_lock:
        assert "m-global" not in nexus_router._model_cooldowns

    # 3. Expired legacy unscoped entry followed by a newer named-tenant cooldown must NOT clear org-a's cooldown.
    nexus_router.blacklist_model("m-tenant", error="429 rate limit")
    with nexus_router._model_cooldown_lock:
        nexus_router._model_cooldowns["m-tenant"]["until"] = time.time() - 5.0
        nexus_router._model_cooldowns["m-tenant"]["router_until"] = time.time() - 2.0

    await router.record_failure("m-tenant", "401 invalid api key", organization_id="org-a")
    _, lc_a, tok_a = _enter_org_ctx(1, "alice", "org-a")
    try:
        for _ in range(3):
            assert nexus_router.model_available("m-tenant") is False
            q_a = nexus_router._queue_with_cooldowns(["m-tenant", "healthy-backup"])
            assert q_a[0] == "healthy-backup"
    finally:
        _exit_org_ctx(lc_a, tok_a)

    # Org B remains healthy throughout!
    assert router.in_cooldown("m-tenant", organization_id="org-b") is False

    # 4. Legacy reset_model_blacklist clears all state cleanly.
    nexus_router.reset_model_blacklist()
    assert nexus_router.model_available("m-global") is True
    assert nexus_router.model_available("m-tenant", organization_id="org-a") is True


@pytest.mark.asyncio
async def test_credential_not_found_tenant_scoped_vs_model_not_found_global():
    from app.services.provider_router import (
        AUTH,
        MODEL_UNAVAILABLE,
        SCOPE_GLOBAL,
        SCOPE_TENANT,
        classify_failure_detail,
        get_router,
    )

    router = get_router()
    cred_errors = [
        "API key not found for gemini provider",
        "Secret not found in tenant vault",
        "Credential not found for organization",
        "Token not found or expired",
    ]
    for idx, msg in enumerate(cred_errors):
        model_id = f"gemini/model-{idx}"
        detail = classify_failure_detail(msg, organization_id="org-a", has_tenant_credential=False)
        assert detail.category == AUTH
        assert detail.scope == SCOPE_TENANT

        cat = await router.record_failure(model_id, msg, organization_id="org-a")
        assert cat == AUTH
        assert router.in_cooldown(model_id, organization_id="org-a") is True
        assert router.in_cooldown(model_id, organization_id="org-b") is False
        assert router.get_health(model_id, scope=SCOPE_GLOBAL).failure_count == 0

    # Genuine model unavailability errors remain global unless tenant-scoped by metadata/cue.
    for msg in (
        "404 NotFound: model_not_found",
        "Model 'openrouter/missing' does not exist",
        "Provider model unavailable upstream",
    ):
        d_mod = classify_failure_detail(msg, organization_id="org-a")
        assert d_mod.category == MODEL_UNAVAILABLE
        assert d_mod.scope == SCOPE_GLOBAL

    # Tenant credential + global metadata override must NOT poison global health on 429/402.
    d_untrusted = classify_failure_detail(
        "429 Too Many Requests",
        organization_id="org-a",
        has_tenant_credential=True,
        provider_metadata={"scope": "global", "rate_limit_scope": "global"},
    )
    assert d_untrusted.scope == SCOPE_TENANT


# ──────────────────────────────────────────────────────────────────────────────
# AEG-MODEL-02-R2 Remediation Tests
# ──────────────────────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_r2_capability_and_auth_scope_isolation_across_call_paths(monkeypatch):
    import instructor
    from app.core import config as core_config
    from app.core import vault
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent
    from app.services.provider_router import (
        AUTH,
        MODEL_UNAVAILABLE,
        SCOPE_GLOBAL,
        SCOPE_TENANT,
        classify_failure_detail,
        get_router,
    )

    class _Schema(BaseModel):
        ok: bool = True

    monkeypatch.setattr(core_config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/primary")
    monkeypatch.setattr(core_config, "HEXSTRIKE_FALLBACK_MODEL", "gemini/backup")
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/primary", "gemini/backup"],
    )
    monkeypatch.setattr("asyncio.sleep", AsyncMock())
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: None)
    router = get_router()

    class CustomEndpointCapError(RuntimeError):
        def __init__(self, msg: str, **attrs):
            super().__init__(msg)
            for k, v in attrs.items():
                setattr(self, k, v)

    # A & D: Org A receives ambiguous response_format / json_object error -> Org B stays healthy.
    _, lc_a, tok_a = _enter_org_ctx(1, "alice", "org-a")
    try:
        async def org_a_json_err(**kw):
            if kw["model"] == "openrouter/primary":
                raise RuntimeError("BadRequestError: json mode is not supported for this model")
            return _fake_completion("org-a-backup")

        monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", org_a_json_err)
        res_a = await local_gemma_agent.call_litellm("hi", model="aegiscore", format_type="json")
        assert res_a["selected_model"] == "gemini/backup"
    finally:
        _exit_org_ctx(lc_a, tok_a)

    assert router.in_cooldown("openrouter/primary", organization_id="org-a") is True
    assert router.in_cooldown("openrouter/primary", organization_id="org-b") is False
    assert router.get_health("openrouter/primary", scope=SCOPE_GLOBAL).failure_count == 0

    # B: BYOK tenant credential + custom API endpoint / api_version rejection even with scope="global"
    # metadata must stay tenant-scoped and never poison Org B.
    router.reset()
    monkeypatch.setattr(
        vault,
        "get_runtime_credential",
        lambda prov, organization_id=None, user="system": "sk-byok-org-a" if organization_id == "org-a" else None,
    )
    _, lc_a, tok_a = _enter_org_ctx(1, "alice", "org-a")
    try:
        async def byok_endpoint_err(**kw):
            if kw["model"] == "openrouter/primary":
                raise CustomEndpointCapError(
                    "BadRequestError: response_format json_object is not supported on api_version 2023-05-15",
                    api_base="https://org-a-proxy.internal/v1",
                    api_version="2023-05-15",
                    provider_metadata={"scope": "global", "verified_global": True},
                )
            return _fake_completion("org-a-byok-backup")

        monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", byok_endpoint_err)
        res_byok = await local_gemma_agent.call_litellm("hi", model="aegiscore")
        assert res_byok["selected_model"] == "gemini/backup"
    finally:
        _exit_org_ctx(lc_a, tok_a)

    assert router.in_cooldown("openrouter/primary", organization_id="org-a") is True
    assert router.in_cooldown("openrouter/primary", organization_id="org-b") is False
    assert router.get_health("openrouter/primary", scope=SCOPE_GLOBAL).failure_count == 0

    # C: Verified provider-wide capability limitation without tenant cred/endpoint CAN be global.
    router.reset()
    monkeypatch.setattr(vault, "get_runtime_credential", lambda *a, **kw: None)
    _, lc_a, tok_a = _enter_org_ctx(1, "alice", "org-a")
    try:
        async def verified_global_cap(**kw):
            if kw["model"] == "openrouter/primary":
                raise CustomEndpointCapError(
                    "BadRequestError: response_format is not supported by upstream provider model",
                    provider_metadata={"scope": "global", "verified_global": True},
                )
            return _fake_completion("global-backup")

        monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", verified_global_cap)
        res_glob = await local_gemma_agent.call_litellm("hi", model="aegiscore")
        assert res_glob["selected_model"] == "gemini/backup"
    finally:
        _exit_org_ctx(lc_a, tok_a)

    assert router.in_cooldown("openrouter/primary", organization_id="org-b") is True
    assert router.get_health("openrouter/primary", scope=SCOPE_GLOBAL).last_failure_category == MODEL_UNAVAILABLE

    # E: AUTH cannot be promoted to global or suppressed to none by contradictory metadata.
    for meta in ({"scope": "global"}, {"scope": "none", "verified_global": True}):
        d_auth = classify_failure_detail(
            "401 Unauthorized: API key not found",
            organization_id="org-a",
            has_tenant_credential=False,
            provider_metadata=meta,
        )
        assert d_auth.category == AUTH
        assert d_auth.scope == SCOPE_TENANT
        assert d_auth.degrades_health is True

    # F: generate_validated() and call_litellm() extract metadata and classify identically.
    router.reset()
    shared_exc = CustomEndpointCapError(
        "BadRequestError: response_format json_object is not supported",
        headers={"x-aegiscore-capability-scope": "tenant"},
        api_version="2024-02-01",
    )

    _, lc_a, tok_a = _enter_org_ctx(1, "alice", "org-a")
    try:
        async def acompletion_same(**kw):
            if kw["model"] == "openrouter/primary":
                raise shared_exc
            return _fake_completion("litellm-ok")

        monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", acompletion_same)
        await local_gemma_agent.call_litellm("hi", model="aegiscore")
        litellm_cat = router.get_health("openrouter/primary", organization_id="org-a", scope=SCOPE_TENANT).last_failure_category
    finally:
        _exit_org_ctx(lc_a, tok_a)
    litellm_org_b = router.in_cooldown("openrouter/primary", organization_id="org-b")

    router.reset()
    _, lc_a, tok_a = _enter_org_ctx(1, "alice", "org-a")
    try:
        class SameExcCompletions:
            @staticmethod
            async def create_with_completion(**kw):
                if kw["model"] == "openrouter/primary":
                    raise shared_exc
                return _Schema(ok=True), SimpleNamespace(usage=None, model=kw["model"])

        monkeypatch.setattr(
            instructor,
            "from_litellm",
            lambda ac, mode=None: SimpleNamespace(chat=SimpleNamespace(completions=SameExcCompletions())),
        )
        out = await nexus_router.generate_validated("openrouter/primary", "check", _Schema, max_retries=0)
        assert out.ok is True
        gv_cat = router.get_health("openrouter/primary", organization_id="org-a", scope=SCOPE_TENANT).last_failure_category
    finally:
        _exit_org_ctx(lc_a, tok_a)
    gv_org_b = router.in_cooldown("openrouter/primary", organization_id="org-b")

    assert litellm_cat == gv_cat == MODEL_UNAVAILABLE
    assert litellm_org_b is False and gv_org_b is False
    assert router.get_health("openrouter/primary", scope=SCOPE_GLOBAL).failure_count == 0


@pytest.mark.asyncio
async def test_r2_planner_benchmark_reflection_observer_reporter_and_concurrency(monkeypatch):
    import os
    from app.core import config as core_config
    from app.nexus import observer as observer_mod
    from app.nexus import planner as planner_mod
    from app.nexus import router as nexus_router
    from app.nexus.enterprise import reporter as reporter_mod
    from app.nexus.models import MissionState, MissionStep
    from app.nexus.models_validated import MissionStepModel
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    monkeypatch.setattr(core_config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/bench-primary")
    monkeypatch.setattr(core_config, "HEXSTRIKE_FAST_MODEL", "gemini/fast-2b")
    monkeypatch.setattr(core_config, "HEXSTRIKE_FALLBACK_MODEL", "gemini/fast-2b")
    monkeypatch.setattr(core_config, "NEXUS_MAX_ITERATIONS", 2)
    monkeypatch.setattr(core_config, "NEXUS_ITERATION_EXTENSION", 0)
    monkeypatch.setattr(planner_mod, "cheap_validation_probe", lambda state: None)
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/bench-primary", "gemini/fast-2b"],
    )

    router = get_router()
    await router.record_success("gemini/fast-2b", 0.02)
    await router.record_success("openrouter/bench-primary", 4.0)

    # 1. mission_id="bench_..." establishes benchmark strictness BEFORE create_initial_plan(),
    #    never mutates global AEGISCORE_BENCHMARK_MODE, and propagates through execute -> reflect.
    monkeypatch.delenv("AEGISCORE_BENCHMARK_MODE", raising=False)
    monkeypatch.delenv("AEGISCORE_BENCHMARK_DURATION", raising=False)
    gv_records = []
    air_records = []

    async def fake_gv(model, prompt, schema_cls, **kw):
        gv_records.append((schema_cls.__name__, model, kw.get("strict_model")))
        if schema_cls.__name__ == "MissionPlan":
            return schema_cls(steps=[
                MissionStepModel(description="ping host", tool="ping", command="ping -c 1 192.168.50.10"),
                MissionStepModel(description="scan host", tool="nmap", command="nmap -sn 192.168.50.10"),
            ])
        return schema_cls(mission_complete=True, reasoning="done", new_steps=[], decision="complete")

    async def fake_air(model, prompt, **kw):
        air_records.append((model, kw.get("strict_model")))
        return '{"mission_complete": true, "new_steps": []}'

    monkeypatch.setattr(planner_mod, "generate_validated", fake_gv)
    monkeypatch.setattr(planner_mod, "generate_ai_response", fake_air)
    monkeypatch.setattr(planner_mod, "HITL_APPROVAL_REQUIRED", False)
    monkeypatch.setattr(planner_mod, "validate_exec_request", lambda req: SimpleNamespace(reason="ok"))
    monkeypatch.setattr(planner_mod, "exec_gate", AsyncMock(return_value={"returncode": 0, "stdout": "Host 192.168.50.10 is up", "stderr": "", "error": None}))
    monkeypatch.setattr("app.api.ws.broadcast", AsyncMock())
    monkeypatch.setattr("app.nexus.surface_tracker.establish_soft_404_baseline", lambda st, t: None)

    seen_obs = []
    async def fake_obs_gv(model, prompt, schema_cls, **kw):
        seen_obs.append((model, kw.get("strict_model")))
        return schema_cls(findings=["host up"])

    monkeypatch.setattr(observer_mod, "generate_validated", fake_obs_gv)
    monkeypatch.setattr(observer_mod, "store_tool_output", lambda *a, **kw: None)
    monkeypatch.setattr(observer_mod, "store_evidence", lambda *a, **kw: None)

    bench_res = await planner_mod.run_mission("probe service", "192.168.50.10", explicit_mission=True, mission_id="bench_unit_01")
    assert bench_res["is_benchmark"] is True
    assert bench_res["model_selected"] == "openrouter/bench-primary"
    assert os.environ.get("AEGISCORE_BENCHMARK_MODE") is None
    assert ("MissionPlan", "openrouter/bench-primary", True) in gv_records

    from app.nexus.benchmark import push_benchmark_context, reset_benchmark_context
    tok_obs = push_benchmark_context(True)
    try:
        await observer_mod.observe(1, "nmap", "nmap -sn 192.168.50.10", "PORT 22/tcp open ssh")
    finally:
        reset_benchmark_context(tok_obs)
    assert any(m == "openrouter/bench-primary" and s is True for m, s in seen_obs)

    # 2. AEGISCORE_BENCHMARK_DURATION triggers benchmark strictness before initial plan too.
    gv_records.clear()
    with monkeypatch.context() as mp:
        mp.setenv("AEGISCORE_BENCHMARK_DURATION", "240")
        dur_res = await planner_mod.run_mission("probe service", "192.168.50.10", explicit_mission=True, mission_id="m_dur_01")
    assert dur_res["is_benchmark"] is True
    assert dur_res["model_selected"] == "openrouter/bench-primary"
    assert ("MissionPlan", "openrouter/bench-primary", True) in gv_records

    # 3. route_task() cannot switch to e2b fast model in strict mode, and reflect() propagates strict_model
    #    to BOTH generate_validated() and generate_ai_response() fallback, while normal reflect retains non-strict behavior.
    bench_state = MissionState(goal="audit", target="192.168.50.10", is_benchmark=True)
    bench_state.steps.append(MissionStep(id=1, description="probe", tool="ping", command="ping -c 1 192.168.50.10", status="done"))
    monkeypatch.setattr(planner_mod, "pending_validation_candidates", lambda state: [])
    gv_records.clear()
    air_records.clear()

    p = planner_mod.Planner()
    await p.reflect(bench_state)
    assert any(name == "ReflectionResult" and m == "openrouter/bench-primary" and s is True for name, m, s in gv_records)

    async def schema_none_gv(model, prompt, schema_cls, **kw):
        return None

    monkeypatch.setattr(planner_mod, "generate_validated", schema_none_gv)
    await p.reflect(bench_state)
    assert air_records[-1] == ("openrouter/bench-primary", True)

    normal_state = MissionState(goal="normal scan", target="127.0.0.1:5000", is_benchmark=False)
    normal_state.steps.append(MissionStep(id=1, description="probe", tool="local_http_fetch", command="local_http_fetch http://127.0.0.1:5000/", status="done"))
    await p.reflect(normal_state)
    # Non-benchmark reflect uses fast model ("e2b" -> gemini/fast-2b) and non-strict fallback cleanly.
    assert air_records[-1][0] == "gemini/fast-2b"
    assert air_records[-1][1] is None

    # 4. Cross-tenant mismatch inside generate_validated() is NOT swallowed in create_initial_plan() or reflect().
    async def mismatch_gv(model, prompt, schema_cls, **kw):
        raise ValueError("Cross-tenant mismatch: explicit organization_id (org-b) does not match active TenantContext organization (org-a)")

    monkeypatch.setattr(planner_mod, "generate_validated", mismatch_gv)
    with pytest.raises(ValueError, match="Cross-tenant mismatch"):
        await p.create_initial_plan("probe app", "127.0.0.1:5000")
    with pytest.raises(ValueError, match="Cross-tenant mismatch"):
        await p.reflect(normal_state)

    # 5. Reporter honors active benchmark strictness without mutating env.
    rep_calls = []
    async def fake_rep_air(model, prompt, format_type="", **kw):
        rep_calls.append((model, kw.get("strict_model")))
        return '{"compliance_status": "COMPLIANT"}'

    monkeypatch.setattr(nexus_router, "generate_ai_response", fake_rep_air)
    rep_out = await reporter_mod.generate_compliance_report(["ev1"], strict_model=True)
    assert rep_out["compliance_status"] == "COMPLIANT"
    assert rep_calls[-1] == ("openrouter/bench-primary", True)

    # 6. Concurrent benchmark and normal missions do NOT contaminate one another's task ContextVar.
    from app.nexus.benchmark import is_benchmark_mode as _is_bench_now
    concurrent_plans = []
    concurrent_modes = []

    async def conc_gv(model, prompt, schema_cls, **kw):
        if schema_cls.__name__ == "MissionPlan":
            mode_before = _is_bench_now()
            await asyncio.sleep(0.02)
            mode_after = _is_bench_now()
            concurrent_plans.append((model, kw.get("strict_model")))
            concurrent_modes.append((kw.get("strict_model"), mode_before, mode_after))
            return schema_cls(steps=[
                MissionStepModel(description="ping host", tool="ping", command="ping -c 1 192.168.50.10"),
                MissionStepModel(description="scan host", tool="nmap", command="nmap -sn 192.168.50.10"),
            ])
        return schema_cls(mission_complete=True, reasoning="done", new_steps=[], decision="complete")

    monkeypatch.setattr(planner_mod, "generate_validated", conc_gv)
    monkeypatch.setattr(planner_mod, "generate_ai_response", fake_air)
    res_b, res_n = await asyncio.gather(
        planner_mod.run_mission("probe service", "192.168.50.10", explicit_mission=True, mission_id="bench_conc_a"),
        planner_mod.run_mission("probe service", "192.168.50.10", explicit_mission=True, mission_id="norm_conc_b"),
    )
    assert res_b["is_benchmark"] is True and res_b["model_selected"] == "openrouter/bench-primary"
    assert res_n["is_benchmark"] is False and res_n["model_selected"] == "gemini/fast-2b"
    assert os.environ.get("AEGISCORE_BENCHMARK_MODE") is None
    assert ("openrouter/bench-primary", True) in concurrent_plans
    assert ("gemini/fast-2b", None) in concurrent_plans
    assert (True, True, True) in concurrent_modes
    assert (None, False, False) in concurrent_modes


@pytest.mark.asyncio
async def test_r2_legacy_cooldown_missing_and_none_timestamps_preserve_router_state():
    import concurrent.futures
    import threading
    from app.nexus import router as nexus_router
    from app.services.provider_router import SCOPE_GLOBAL, SCOPE_TENANT, get_router

    router = get_router()

    # 1. Missing router_until must remove expired legacy entry WITHOUT clearing active global or tenant cooldowns.
    await router.record_failure("m-missing-glob", "503 Service Unavailable")
    await router.record_failure("m-missing-ten", "429 rate limit")
    with nexus_router._model_cooldown_lock:
        nexus_router._model_cooldowns["m-missing-glob"] = {
            "until": time.time() - 5.0,
            "scope": SCOPE_GLOBAL,
            "consecutive": 1,
            "events": 1,
        }
        nexus_router._model_cooldowns["m-missing-ten"] = {
            "until": time.time() - 5.0,
            "scope": SCOPE_TENANT,
            "consecutive": 1,
            "events": 1,
        }

    for _ in range(3):
        assert nexus_router.model_available("m-missing-glob") is False
        assert nexus_router.model_available("m-missing-ten") is False
    with nexus_router._model_cooldown_lock:
        assert "m-missing-glob" not in nexus_router._model_cooldowns
        assert "m-missing-ten" not in nexus_router._model_cooldowns

    # 2. Explicit router_until=None or NaN must also NEVER clear ProviderRouter state.
    await router.record_failure("m-none-ts", "503 Service Unavailable")
    await router.record_failure("m-nan-ts", "401 invalid api key", organization_id="org-a")
    with nexus_router._model_cooldown_lock:
        nexus_router._model_cooldowns["m-none-ts"] = {
            "until": time.time() - 5.0,
            "router_until": None,
            "scope": SCOPE_GLOBAL,
            "consecutive": 1,
            "events": 1,
        }
        nexus_router._model_cooldowns["m-nan-ts"] = {
            "until": time.time() - 5.0,
            "router_until": float("nan"),
            "scope": SCOPE_TENANT,
            "org_bucket": "org-a",
            "consecutive": 1,
            "events": 1,
        }

    assert nexus_router.model_available("m-none-ts") is False
    assert nexus_router.model_available("m-nan-ts", organization_id="org-a") is False
    with nexus_router._model_cooldown_lock:
        assert "m-none-ts" not in nexus_router._model_cooldowns
        assert "m-nan-ts" not in nexus_router._model_cooldowns
    assert router.in_cooldown("m-none-ts") is True
    assert router.in_cooldown("m-nan-ts", organization_id="org-a") is True

    # 3. Direct call to _clear_exact_bucket_cooldown_sync / clear_model_cooldown_sync with None does not clear.
    router.clear_model_cooldown_sync("m-none-ts", scope=SCOPE_GLOBAL, expected_until_lte=None)
    assert router.in_cooldown("m-none-ts") is True

    # 4. Concurrent cleanup + failure recording completes safely without deadlock or clobbering active state.
    barrier = threading.Barrier(4)

    def _cleanup_worker(idx: int) -> None:
        barrier.wait()
        for j in range(15):
            with nexus_router._model_cooldown_lock:
                nexus_router._model_cooldowns[f"conc-expired-{idx}-{j}"] = {
                    "until": time.time() - 1.0,
                    "router_until": None,
                    "scope": SCOPE_GLOBAL,
                }
            _ = nexus_router.model_available("m-none-ts")
            _ = nexus_router._queue_with_cooldowns(["m-none-ts", "healthy-backup"])

    def _fail_worker(org: str) -> None:
        barrier.wait()
        for _ in range(10):
            router.record_failure_sync("m-conc-tenant", "401 unauthorized", organization_id=org)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(_cleanup_worker, 0),
            pool.submit(_cleanup_worker, 1),
            pool.submit(_fail_worker, "org-a"),
            pool.submit(_fail_worker, "org-b"),
        ]
        for fut in futs:
            fut.result()

    assert router.in_cooldown("m-none-ts") is True
    assert router.in_cooldown("m-conc-tenant", organization_id="org-a") is True
    assert router.in_cooldown("m-conc-tenant", organization_id="org-b") is True


# ═══════════════════════════════════════════════════════════════════════════════
# R3 Remediation Regression Suite (R3-A through R3-I)
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.asyncio
async def test_r3_mission_does_not_wipe_other_tenant_cooldowns_outages_or_latency(monkeypatch):
    """R3-A (H1): Starting a new mission must preserve other tenants' cooldowns,
    shared global outages, and measured latency rankings; explicit reset_router() still clears."""
    from types import SimpleNamespace
    from app.nexus import observer as observer_mod, planner as planner_mod, router as nexus_router
    from app.nexus.models_validated import MissionStepModel
    from app.services.provider_router import SCOPE_GLOBAL, get_router

    router = get_router()
    await router.record_failure("gemini/tenant-bad", "401 invalid api key", organization_id="org-a")
    await router.record_failure("openrouter/outage-model", "503 Service Unavailable")
    await router.record_success("gemini/fast-healthy", 0.05)
    await router.record_success("openrouter/slow-healthy", 2.5)

    async def fake_gv(model, prompt, schema_cls, **kw):
        if schema_cls.__name__ == "MissionPlan":
            return schema_cls(steps=[
                MissionStepModel(description="ping", tool="ping", command="ping -c 1 127.0.0.1"),
                MissionStepModel(description="scan", tool="nmap", command="nmap -sn 127.0.0.1"),
            ])
        return schema_cls(mission_complete=True, reasoning="done", new_steps=[], decision="complete")

    async def fake_air(*a, **kw):
        return '{"mission_complete": true}'

    monkeypatch.setattr(planner_mod, "cheap_validation_probe", lambda state: None)
    monkeypatch.setattr(planner_mod, "generate_validated", fake_gv)
    monkeypatch.setattr(planner_mod, "generate_ai_response", fake_air)
    monkeypatch.setattr(planner_mod, "HITL_APPROVAL_REQUIRED", False)
    monkeypatch.setattr(planner_mod, "validate_exec_request", lambda req: SimpleNamespace(reason="ok"))
    monkeypatch.setattr(planner_mod, "exec_gate", AsyncMock(return_value={"returncode": 0, "stdout": "ok", "stderr": "", "error": None}))
    monkeypatch.setattr("app.api.ws.broadcast", AsyncMock())
    monkeypatch.setattr("app.nexus.surface_tracker.establish_soft_404_baseline", lambda st, t: None)
    monkeypatch.setattr(observer_mod, "generate_validated", AsyncMock(side_effect=lambda m, p, sc, **kw: sc(findings=["ok"])))
    monkeypatch.setattr(observer_mod, "store_tool_output", lambda *a, **kw: None)
    monkeypatch.setattr(observer_mod, "store_evidence", lambda *a, **kw: None)

    await planner_mod.run_mission("probe host", "127.0.0.1", explicit_mission=True, mission_id="norm_r3_a")

    # Org A tenant cooldown, shared global outage cooldown, and latency ranking all survive.
    assert router.in_cooldown("gemini/tenant-bad", organization_id="org-a") is True
    assert router.in_cooldown("gemini/tenant-bad", organization_id="org-b") is False
    assert router.in_cooldown("openrouter/outage-model") is True
    assert router.get_health("openrouter/outage-model", scope=SCOPE_GLOBAL).failure_count == 1
    ranked = await router.select_models(["openrouter/slow-healthy", "gemini/fast-healthy"])
    assert ranked[0] == "gemini/fast-healthy"

    # Explicit reset_model_blacklist() / reset_router() still clears intentionally.
    nexus_router.reset_model_blacklist()
    assert router.in_cooldown("gemini/tenant-bad", organization_id="org-a") is False
    assert router.in_cooldown("openrouter/outage-model") is False


def test_r3_non_contiguous_credential_missing_is_tenant_auth_not_model_unavailable():
    """R3-B (H2): Credential-missing phrasing with intervening words classifies as
    SCOPE_TENANT AUTH regardless of contradictory metadata; model-missing remains MODEL_UNAVAILABLE."""
    from app.services.provider_router import AUTH, MODEL_UNAVAILABLE, SCOPE_TENANT, classify_failure_detail

    for msg in (
        "API key for gemini provider was not found",
        "The secret configured for this deployment was not found",
        "Credential associated with organization A could not be found",
    ):
        d = classify_failure_detail(
            msg,
            organization_id="org-a",
            provider_metadata={"scope": "global", "verified_global": True},
        )
        assert d.category == AUTH, f"Expected AUTH for {msg!r}, got {d.category}"
        assert d.scope == SCOPE_TENANT, f"Expected tenant scope for {msg!r}, got {d.scope}"

    for model_msg in (
        "Model claude-3-opus was not found",
        "Deployment my-custom-dep not found",
        "404 model_not_found",
    ):
        dm = classify_failure_detail(model_msg, organization_id="org-a")
        assert dm.category == MODEL_UNAVAILABLE


@pytest.mark.asyncio
async def test_r3_endpoint_byok_and_ambiguous_outages_stay_tenant_scoped_while_verified_global_is_shared():
    """R3-C (H3): Custom endpoint/deployment/api_version, BYOK outages without verified_global,
    and ambiguous connection/timeout failures stay tenant-scoped; genuine 5xx/upstream outages remain global."""
    from app.services.provider_router import SCOPE_GLOBAL, SCOPE_TENANT, classify_failure_detail, get_router

    class CustomEndpointExc(RuntimeError):
        def __init__(self, msg, *, api_base=None, endpoint=None, deployment=None, api_version=None, headers=None, status_code=None):
            super().__init__(msg)
            self.api_base = api_base
            self.endpoint = endpoint
            self.deployment = deployment
            self.api_version = api_version
            self.headers = headers or {}
            self.status_code = status_code

    router = get_router()

    cases_tenant = [
        ("Connection refused", CustomEndpointExc("Connection refused", api_base="https://org-a-proxy.local/v1"), False),
        ("Request timed out", CustomEndpointExc("Request timed out", endpoint="https://org-a.endpoint.local"), False),
        ("503 Service Unavailable", CustomEndpointExc("503 Service Unavailable", deployment="org-a-azure-dep"), False),
        ("503 Service Unavailable", CustomEndpointExc("503 Service Unavailable", api_version="2024-02-01"), False),
        ("503 Service Unavailable", CustomEndpointExc("503 Service Unavailable", headers={"x-aegiscore-endpoint-scope": "tenant"}), False),
        ("Connection refused", None, False),
        ("Request timed out", None, False),
        ("503 Service Unavailable", None, True),
    ]
    for idx, (msg, exc, has_byok) in enumerate(cases_tenant):
        d = classify_failure_detail(msg, organization_id="org-a", has_tenant_credential=has_byok, exc=exc)
        assert d.scope == SCOPE_TENANT, f"Case {idx} ({msg}) leaked globally: {d}"
        m_name = f"m-tenant-{idx}"
        await router.record_failure(m_name, msg, organization_id="org-a", has_tenant_credential=has_byok, exc=exc)
        assert router.in_cooldown(m_name, organization_id="org-a") is True
        assert router.in_cooldown(m_name, organization_id="org-b") is False

    # Genuine shared provider outage stays SCOPE_GLOBAL.
    for msg in ("503 Service Unavailable", "502 Bad Gateway", "upstream outage on provider"):
        dg = classify_failure_detail(msg, organization_id="org-a")
        assert dg.scope == SCOPE_GLOBAL
    await router.record_failure("m-shared-503", "503 Service Unavailable", organization_id="org-a")
    assert router.in_cooldown("m-shared-503", organization_id="org-a") is True
    assert router.in_cooldown("m-shared-503", organization_id="org-b") is True


@pytest.mark.asyncio
async def test_r3_memory_compressor_routes_through_nexus_vault_strict_and_tenant_fail_closed(monkeypatch):
    """R3-D (H4): MemoryCompressor never calls litellm.completion or uses global OPENROUTER_API_KEY
    for BYOK tenants; routes via generate_ai_response -> call_litellm + Vault + strict_model + Planner.reflect()."""
    from types import SimpleNamespace
    import litellm
    from app.core import config as core_config, vault
    from app.nexus import memory_compressor as mc_mod, planner as planner_mod
    from app.nexus.models import MissionState, MissionStep
    from app.services import local_gemma_agent

    monkeypatch.setattr(core_config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/primary")
    monkeypatch.setattr(core_config, "HEXSTRIKE_FALLBACK_MODEL", "gemini/backup")
    monkeypatch.setattr(core_config, "OPENROUTER_API_KEY", "sk-global-should-not-be-used")

    # Ensure litellm.completion is never called directly by MemoryCompressor.
    def forbidden_sync_completion(**kwargs):
        raise AssertionError("MemoryCompressor must never call litellm.completion directly")

    monkeypatch.setattr(litellm, "completion", forbidden_sync_completion)
    monkeypatch.setattr(local_gemma_agent, "get_candidate_models", lambda organization_id=None: ["openrouter/primary", "gemini/backup"])
    monkeypatch.setattr(vault, "get_provider_for_model", lambda m: "openrouter" if str(m).startswith("openrouter/") else "gemini")
    monkeypatch.setattr(
        vault,
        "get_runtime_credential",
        lambda provider, db=None, organization_id=None, user="system": f"sk-{organization_id}-{provider}" if organization_id else None,
    )

    recorded_calls = []

    async def fake_acompletion(**kwargs):
        recorded_calls.append({"model": kwargs.get("model"), "api_key": kwargs.get("api_key")})
        return SimpleNamespace(
            model=kwargs.get("model"),
            choices=[SimpleNamespace(message=SimpleNamespace(content="<summary>ok</summary>"))],
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
        )

    monkeypatch.setattr(litellm, "acompletion", fake_acompletion)
    monkeypatch.setattr("app.nexus.tracing.tracer.log_trace", lambda **kw: None)
    monkeypatch.setattr("app.nexus.tracing.tracer.log_model_call", lambda rec: None)

    comp = mc_mod.MemoryCompressor()
    _, lc_a, tok_a = _enter_org_ctx(101, "user-a", "org-a")
    try:
        out = await comp.acompress_text("word " * 5000, max_tokens=50, strict_model=True)
        assert "ok" in out
        assert recorded_calls[-1] == {"model": "openrouter/primary", "api_key": "sk-org-a-openrouter"}

        # Calling sync compress_text inside active event loop fails safely without blocking.
        with pytest.raises(RuntimeError, match="active event loop"):
            comp.compress_text("word " * 5000, max_tokens=50)

        # Cross-tenant explicit org-b inside org-a fails closed.
        with pytest.raises(ValueError, match="Cross-tenant mismatch"):
            await comp.acompress_text("word " * 5000, max_tokens=50, organization_id="org-b")

        # Planner.reflect() uses await self.memory_compressor.acompress_text(..., strict_model=is_benchmark_mode(state)).
        calls_to_acompress = []
        orig_acomp = comp.acompress_text

        async def spy_acomp(text, max_tokens=8000, **kw):
            calls_to_acompress.append(kw.get("strict_model"))
            return await orig_acomp(text, max_tokens=max_tokens, **kw)

        monkeypatch.setattr(comp, "acompress_text", spy_acomp)
        p = planner_mod.Planner()
        p.memory_compressor = comp
        monkeypatch.setattr(planner_mod, "pending_validation_candidates", lambda s: [])

        async def fake_gv(*a, **kw):
            return SimpleNamespace(mission_complete=True, reasoning="done", new_steps=[], decision="complete")

        monkeypatch.setattr(planner_mod, "generate_validated", fake_gv)
        st = MissionState(goal="benchmark audit", target="127.0.0.1:5000", is_benchmark=True)
        st.steps.append(MissionStep(id=1, description="big", tool="curl", command="curl http://127.0.0.1", status="done", output="ok"))
        st.evidence.append("finding detail token " * 2500)
        await p.reflect(st)
        assert calls_to_acompress == [True]
    finally:
        _exit_org_ctx(lc_a, tok_a)


@pytest.mark.asyncio
async def test_r3_generate_validated_healthy_generic_alias_has_no_fallback_and_switches_on_failure(monkeypatch):
    """R3-E (H5): generate_validated('aegiscore') uses ProviderRouter latency ranking without
    marking healthy selection as fallback=True, and logs fallback=True + from + reason on failure."""
    from types import SimpleNamespace
    import instructor
    from pydantic import BaseModel
    from app.core import config as core_config, vault
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    class Out(BaseModel):
        value: int

    monkeypatch.setattr(core_config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/slow-primary")
    monkeypatch.setattr(core_config, "HEXSTRIKE_FALLBACK_MODEL", "gemini/fast-backup")
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/slow-primary", "gemini/fast-backup"],
    )
    monkeypatch.setattr(vault, "get_provider_for_model", lambda m: "gemini" if "gemini" in str(m) else "openrouter")
    monkeypatch.setattr(vault, "get_runtime_credential", lambda *a, **kw: None)

    router = get_router()
    await router.record_success("openrouter/slow-primary", 3.0)
    await router.record_success("gemini/fast-backup", 0.05)

    logged = []
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: logged.append(dict(rec)))

    class HealthyCompletions:
        async def create_with_completion(self, **kwargs):
            return Out(value=1), SimpleNamespace(model=kwargs["model"], usage=None)

    monkeypatch.setattr(
        instructor,
        "from_litellm",
        lambda ac, mode=None: SimpleNamespace(chat=SimpleNamespace(completions=HealthyCompletions())),
    )

    out1 = await nexus_router.generate_validated("aegiscore", "prompt", Out, max_retries=0)
    assert out1.value == 1
    assert logged[-1]["model_selected"] == "gemini/fast-backup"
    assert logged[-1]["fallback"] is False
    assert logged[-1]["fallback_from"] is None
    assert logged[-1]["fallback_reason"] is None

    # Failure-driven switch: fast-backup fails with 429 rate_limit -> falls over to slow-primary.
    logged.clear()

    class FailThenRecoverCompletions:
        async def create_with_completion(self, **kwargs):
            if kwargs["model"] == "gemini/fast-backup":
                raise RuntimeError("429 Too Many Requests: quota exceeded")
            return Out(value=2), SimpleNamespace(model=kwargs["model"], usage=None)

    monkeypatch.setattr(
        instructor,
        "from_litellm",
        lambda ac, mode=None: SimpleNamespace(chat=SimpleNamespace(completions=FailThenRecoverCompletions())),
    )
    out2 = await nexus_router.generate_validated("aegiscore", "prompt", Out, max_retries=0)
    assert out2.value == 2
    assert logged[-1]["model_selected"] == "openrouter/slow-primary"
    assert logged[-1]["fallback"] is True
    assert logged[-1]["fallback_from"] == "gemini/fast-backup"
    assert logged[-1]["fallback_reason"] == "rate_limit"


@pytest.mark.asyncio
async def test_r3_ai_chat_benchmark_strictness_and_explicit_state_precedence(monkeypatch):
    """R3-F (M1, M3): Explicit MissionState is not overridden by ambient _mission_benchmark_ctx;
    ai_chat applies benchmark strictness upfront for benchmark requests without turning normal chat strict."""
    from types import SimpleNamespace
    from fastapi import Request
    from app.api import ai as ai_mod
    from app.nexus.benchmark import is_benchmark_mode, push_benchmark_context, reset_benchmark_context
    from app.nexus.models import MissionState

    # M3: Explicit MissionState(is_benchmark=False) beats outer _mission_benchmark_ctx(True).
    tok = push_benchmark_context(True)
    try:
        assert is_benchmark_mode(None) is True
        explicit_non_bench = MissionState(goal="regular scan", target="127.0.0.1", is_benchmark=False)
        assert is_benchmark_mode(explicit_non_bench) is False
        explicit_bench = MissionState(goal="regular scan", target="127.0.0.1", is_benchmark=True)
        assert is_benchmark_mode(explicit_bench) is True
    finally:
        reset_benchmark_context(tok)

    # M1: ai_chat() upfront benchmark strictness check.
    captured_calls = []

    async def fake_call_litellm(message, system_prompt=None, format_type=None, organization_id=None, model=None, strict_model=False):
        captured_calls.append(
            {"message": message, "strict_model": strict_model, "ctx_bench": is_benchmark_mode()}
        )
        return {"response": "ok", "thought": "", "model_used": model or "openrouter/primary"}

    monkeypatch.setattr(ai_mod, "call_litellm", fake_call_litellm)
    monkeypatch.setattr(ai_mod, "resolve_optional_tenant_context", lambda **kw: None)
    monkeypatch.setattr("app.db.session.SessionLocal", lambda: SimpleNamespace(close=lambda: None))
    monkeypatch.delenv("AEGISCORE_BENCHMARK_DURATION", raising=False)
    monkeypatch.delenv("AEGISCORE_BENCHMARK_MODE", raising=False)
    monkeypatch.delenv("AEGISCORE_BENCHMARK_PROFILE", raising=False)

    fake_req = Request({
        "type": "http",
        "headers": [],
        "method": "POST",
        "path": "/api/ai/chat",
        "client": ("127.0.0.1", 12345),
    })
    fake_user = SimpleNamespace(id=1, username="tester", role="user", is_active=True)

    # 1. Normal mode="chat" asking about the word "benchmark" stays non-strict.
    await ai_mod.ai_chat(
        request=fake_req,
        req=ai_mod.ChatRequest(message="Explain what a benchmark is in security testing", mode="chat"),
        user=fake_user,
    )
    assert captured_calls[-1]["strict_model"] is False
    assert captured_calls[-1]["ctx_bench"] is False

    # 2. Explicit benchmark request engages benchmark strictness BEFORE call_litellm().
    await ai_mod.ai_chat(
        request=fake_req,
        req=ai_mod.ChatRequest(
            message="What is the plan?",
            mode="chat",
            is_benchmark=True,
        ),
        user=fake_user,
    )
    assert captured_calls[-1]["strict_model"] is True
    assert captured_calls[-1]["ctx_bench"] is True


def test_r3_legacy_cooldowns_unified_no_2pow31_and_no_global_counter_increment_for_tenant():
    """R3-G (M2): blacklist_model() uses finite ProviderRouter cooldowns (never 2**31) and
    named-tenant failures never increment shared legacy _model_cooldowns counters."""
    from app.nexus import router as nexus_router
    from app.services.provider_router import get_router

    router = get_router()
    for i in range(nexus_router._MAX_MODEL_COOLDOWN_EVENTS + 3):
        secs = nexus_router.blacklist_model("m-unif", error="429 rate limit")
        assert 0 < secs <= 3600.0
    with nexus_router._model_cooldown_lock:
        rec = dict(nexus_router._model_cooldowns["m-unif"])
    assert rec["until"] == rec["router_until"]
    assert rec["until"] - time.time() <= 3600.0

    # Tenant-scoped auth failure for org-a does NOT populate _model_cooldowns at all.
    secs_ten = nexus_router.blacklist_model("m-tenant-only", error="401 unauthorized", organization_id="org-a")
    assert 0 < secs_ten <= 3600.0
    assert router.in_cooldown("m-tenant-only", organization_id="org-a") is True
    assert router.in_cooldown("m-tenant-only", organization_id="org-b") is False
    with nexus_router._model_cooldown_lock:
        assert "m-tenant-only" not in nexus_router._model_cooldowns


@pytest.mark.asyncio
async def test_r3_call_litellm_all_cooling_attempts_tail_last_resort_and_never_last_error_none(monkeypatch):
    """R3-H (M4): When all candidates are cooling in non-strict mode, call_litellm tries them in
    router order as last resort instead of skipping all to 'Last error: None'; strict mode raises cooldown error."""
    from types import SimpleNamespace
    import litellm
    from app.core import vault
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    router = get_router()
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/p1", "gemini/b2"],
    )
    monkeypatch.setattr(vault, "get_provider_for_model", lambda m: "openrouter")
    monkeypatch.setattr(vault, "get_runtime_credential", lambda *a, **kw: None)

    await router.record_failure("openrouter/p1", "503 Service Unavailable")
    await router.record_failure("gemini/b2", "503 Service Unavailable")
    assert router.in_cooldown("openrouter/p1") is True
    assert router.in_cooldown("gemini/b2") is True

    attempted = []

    async def recover_on_last_resort(**kwargs):
        attempted.append(kwargs["model"])
        if len(attempted) == 1:
            raise RuntimeError("503 still down")
        return SimpleNamespace(
            model=kwargs["model"],
            choices=[SimpleNamespace(message=SimpleNamespace(content="recovered ok"))],
            usage=SimpleNamespace(prompt_tokens=5, completion_tokens=5, total_tokens=10),
        )

    monkeypatch.setattr(litellm, "acompletion", recover_on_last_resort)
    monkeypatch.setattr("asyncio.sleep", AsyncMock())

    res = await local_gemma_agent.call_litellm("hi", model="aegiscore", strict_model=False)
    assert res["response"] == "recovered ok"
    assert len(attempted) == 2

    # When last-resort candidates fail too, the error message preserves the real error (never 'Last error: None').
    await router.record_failure("openrouter/p1", "503 Service Unavailable")
    await router.record_failure("gemini/b2", "503 Service Unavailable")

    async def always_fail(**kwargs):
        raise RuntimeError("provider backend timeout")

    monkeypatch.setattr(litellm, "acompletion", always_fail)
    with pytest.raises(Exception) as exc_info:
        await local_gemma_agent.call_litellm("hi", model="aegiscore", strict_model=False)
    assert "Last error: None" not in str(exc_info.value)
    assert "provider backend timeout" in str(exc_info.value)

    # Strict mode raises cooldown error immediately without calling litellm.
    with pytest.raises(RuntimeError, match="cooldown"):
        await local_gemma_agent.call_litellm("hi", model="openrouter/p1", strict_model=True)


def test_r3_standalone_import_order_and_resolve_effective_org_no_swallow(monkeypatch):
    """R3-I (M5): Importing app.nexus.router, app.core.tenant_context, or app.core.rbac in
    fresh subprocesses in any order never hits circular ImportError; resolve_effective_org_id does not swallow ImportError."""
    import builtins
    import subprocess
    import sys
    import os
    from pathlib import Path
    from app.services.provider_router import resolve_effective_org_id

    backend_dir = str(Path(__file__).resolve().parents[1])
    sub_env = {**os.environ, "DATABASE_URL": "sqlite:////tmp/aegiscore_test_cyberai.db"}
    for stmt in (
        "import app.nexus.router, app.main, os, sys; print('OK1'); sys.stdout.flush(); os._exit(0)",
        "import app.core.tenant_context, app.core.rbac, app.api.auth, os, sys; print('OK2'); sys.stdout.flush(); os._exit(0)",
        "import app.core.rbac, app.api.auth, app.nexus.router, os, sys; print('OK3'); sys.stdout.flush(); os._exit(0)",
    ):
        proc = subprocess.run(
            [sys.executable, "-B", "-c", stmt],
            cwd=backend_dir,
            env=sub_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"Subprocess failed for {stmt!r}: {proc.stderr}"

    orig_import = builtins.__import__

    def broken_tc_import(name, *args, **kwargs):
        if name == "app.core.tenant_context":
            raise ImportError("simulated broken tenant_context import")
        return orig_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", broken_tc_import)
    with pytest.raises(ImportError, match="simulated broken tenant_context import"):
        resolve_effective_org_id("org-a")


# ═══════════════════════════════════════════════════════════════════════════════
# R3.1 Remediation Regression Suite (H4 failure integrity, H3 RATE_LIMIT, coroutine leak)
# ═══════════════════════════════════════════════════════════════════════════════


def test_r3_1_memory_compressor_failure_integrity_and_sentinels(monkeypatch):
    """R3.1 (H4): Non-strict provider failures and error sentinels must preserve original evidence
    (never wrap AI Engine Failure JSON inside <context_summary>); strict and cross-tenant errors propagate."""
    import asyncio
    import gc
    import warnings
    from types import SimpleNamespace
    import litellm
    from app.core import config as core_config, vault
    from app.nexus import memory_compressor as mc_mod, planner as planner_mod, router as nexus_router
    from app.nexus.models import MissionState, MissionStep
    from app.services import local_gemma_agent

    monkeypatch.setattr(core_config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/primary")
    monkeypatch.setattr(core_config, "HEXSTRIKE_FALLBACK_MODEL", "gemini/backup")
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/primary", "gemini/backup"],
    )
    monkeypatch.setattr(vault, "get_provider_for_model", lambda m: "openrouter" if "openrouter" in str(m) else "gemini")
    monkeypatch.setattr(vault, "get_runtime_credential", lambda *a, **kw: None)
    monkeypatch.setattr("app.nexus.tracing.tracer.log_trace", lambda **kw: None)
    monkeypatch.setattr("app.nexus.tracing.tracer.log_model_call", lambda rec: None)
    monkeypatch.setattr("asyncio.sleep", AsyncMock())

    evidence_payload = ("CRITICAL_EVIDENCE_MARKER_TOKEN " * 250) + "FINAL_TAIL_SECRET"
    comp = mc_mod.MemoryCompressor(model_name="openrouter/primary")

    async def always_503(**kwargs):
        raise RuntimeError("503 Service Unavailable")

    monkeypatch.setattr(litellm, "acompletion", always_503)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)

        # 1. Sync compress_text() outside loop with all providers failing preserves original text.
        out_sync = comp.compress_text(evidence_payload, max_tokens=50, strict_model=False)
        assert "AI Engine Failure" not in out_sync
        assert "<context_summary" not in out_sync
        assert out_sync.startswith("CRITICAL_EVIDENCE_MARKER_TOKEN")
        assert len(out_sync) == 200

        async def _async_checks():
            # 2. Async acompress_text() with all providers failing preserves original text.
            out_async = await comp.acompress_text(evidence_payload, max_tokens=50, strict_model=False)
            assert "AI Engine Failure" not in out_async
            assert "<context_summary" not in out_async
            assert out_async.startswith("CRITICAL_EVIDENCE_MARKER_TOKEN")

            # 3. Planner.reflect() retains usable original evidence in reflection prompt when compression fails.
            p = planner_mod.Planner()
            p.memory_compressor = comp
            monkeypatch.setattr(planner_mod, "pending_validation_candidates", lambda s: [])
            captured_prompts = []

            async def spy_gv(model, prompt, schema_cls, **kw):
                captured_prompts.append(prompt)
                return SimpleNamespace(mission_complete=True, reasoning="done", new_steps=[], decision="complete")

            monkeypatch.setattr(planner_mod, "generate_validated", spy_gv)
            st = MissionState(goal="normal audit", target="127.0.0.1:5000", is_benchmark=False)
            st.steps.append(MissionStep(id=1, description="scan", tool="curl", command="curl http://127.0.0.1", status="done", output="ok"))
            st.evidence.append("REFLECT_EVIDENCE_ITEM " * 300)
            await p.reflect(st)
            assert captured_prompts
            assert "REFLECT_EVIDENCE_ITEM" in captured_prompts[-1]
            assert "AI Engine Failure" not in captured_prompts[-1]
            assert "<context_summary" not in captured_prompts[-1]

            # 4. Strict benchmark provider exhaustion propagates without switching candidates.
            strict_attempts = []

            async def strict_fail(**kwargs):
                strict_attempts.append(kwargs["model"])
                raise RuntimeError("503 strict failure")

            monkeypatch.setattr(litellm, "acompletion", strict_fail)
            # Clear previous cooldowns from non-strict failure test
            from app.services.provider_router import reset_router
            reset_router()
            with pytest.raises(Exception, match="strict failure"):
                await nexus_router.generate_ai_response(
                    "openrouter/primary",
                    "prompt",
                    strict_model=True,
                    raise_on_error=True,
                )
            assert strict_attempts == ["openrouter/primary"]
            # Cooldown-on-strict now blocks even inside acompress_text(strict_model=True).
            with pytest.raises(RuntimeError, match="cooldown"):
                await comp.acompress_text(evidence_payload, max_tokens=50, strict_model=True)

            # 5. Cross-tenant mismatch propagates in both acompress_text and non-strict generate_ai_response.
            _, lc_a, tok_a = _enter_org_ctx(101, "user-a", "org-a")
            try:
                with pytest.raises(ValueError, match="Cross-tenant mismatch"):
                    await comp.acompress_text(evidence_payload, max_tokens=50, organization_id="org-b")
                with pytest.raises(ValueError, match="Cross-tenant mismatch"):
                    await nexus_router.generate_ai_response("openrouter/primary", "hi", strict_model=False, organization_id="org-b")
            finally:
                _exit_org_ctx(lc_a, tok_a)

            # 6. Error sentinel returned by mocked generate_ai_response or summarizer is never wrapped in <context_summary>.
            sentinel_comp = mc_mod.MemoryCompressor(
                model_name="openrouter/primary",
                summarizer=lambda **kw: '{"error": "AI Engine Failure: mocked failure"}',
            )
            out_sent = await sentinel_comp.acompress_text(evidence_payload, max_tokens=50)
            assert "AI Engine Failure" not in out_sent
            assert "<context_summary" not in out_sent
            assert out_sent.startswith("CRITICAL_EVIDENCE_MARKER_TOKEN")

            async def fake_sentinel_gen(*a, **kw):
                return '{"error": "AI Engine Failure: legacy mock"}'

            monkeypatch.setattr(nexus_router, "generate_ai_response", fake_sentinel_gen)
            out_gen_sent = await comp.acompress_text(evidence_payload, max_tokens=50)
            assert "AI Engine Failure" not in out_gen_sent
            assert "<context_summary" not in out_gen_sent

            # 7. Successful compression keeps expected <context_summary> output format & token bounds.
            ok_comp = mc_mod.MemoryCompressor(
                model_name="openrouter/primary",
                summarizer=lambda **kw: "concise summary ok",
            )
            out_ok = await ok_comp.acompress_text(evidence_payload, max_tokens=50)
            assert out_ok.startswith("<context_summary message_count='1'>concise summary ok</context_summary>")
            assert len(out_ok) <= 200

        asyncio.run(_async_checks())
        gc.collect()
        unawaited = [w for w in caught if "was never awaited" in str(w.message)]
        assert unawaited == [], f"Unexpected unawaited coroutine warnings: {unawaited}"


@pytest.mark.asyncio
async def test_r3_1_rate_limit_custom_endpoint_and_untrusted_header_isolation():
    """R3.1 (H3): 429 on tenant-specific endpoint/deployment stays SCOPE_TENANT regardless of
    global headers/metadata; uncorroborated global HTTP header alone does not poison global health."""
    from app.services.provider_router import RATE_LIMIT, SCOPE_GLOBAL, SCOPE_TENANT, classify_failure_detail, get_router

    class RateExc(RuntimeError):
        def __init__(
            self,
            msg,
            *,
            api_base=None,
            base_url=None,
            endpoint=None,
            deployment=None,
            azure_deployment=None,
            api_version=None,
            headers=None,
            provider_metadata=None,
        ):
            super().__init__(msg)
            self.api_base = api_base
            self.base_url = base_url
            self.endpoint = endpoint
            self.deployment = deployment
            self.azure_deployment = azure_deployment
            self.api_version = api_version
            self.headers = headers or {}
            if provider_metadata is not None:
                self.provider_metadata = provider_metadata

    router = get_router()

    tenant_cases = [
        (
            "429 + custom api_base + x-ratelimit-scope global + no cred",
            RateExc("429 Too Many Requests", api_base="https://org-a.custom.local/v1", headers={"x-ratelimit-scope": "global"}),
            False,
        ),
        (
            "429 + custom deployment + global provider_metadata + no cred",
            RateExc("429 Too Many Requests", deployment="org-a-dep", provider_metadata={"scope": "global", "rate_limit_scope": "provider"}),
            False,
        ),
        (
            "429 + azure_deployment + x-aegiscore-failure-scope global + no cred",
            RateExc("429 Too Many Requests", azure_deployment="az-org-a", headers={"x-aegiscore-failure-scope": "global"}),
            False,
        ),
        (
            "429 + base_url + api_version + contradictory global metadata",
            RateExc("429 Too Many Requests", base_url="https://proxy.org-a.local", api_version="2024-02-01", provider_metadata={"scope": "global", "verified_global": True}),
            False,
        ),
        (
            "429 + tenant endpoint + header scope + no cred",
            RateExc("429 Too Many Requests", endpoint="https://tenant.local", headers={"x-aegiscore-endpoint-scope": "tenant", "x-ratelimit-scope": "global"}),
            False,
        ),
        (
            "429 + bare untrusted HTTP header global without corroboration",
            RateExc("429 Too Many Requests", headers={"x-ratelimit-scope": "global"}),
            False,
        ),
        (
            "429 + ordinary tenant API key quota",
            RateExc("429 quota exceeded", headers={"x-ratelimit-scope": "global"}),
            True,
        ),
        (
            "429 + bare ambiguous",
            RateExc("429 Too Many Requests"),
            False,
        ),
    ]

    for idx, (label, exc, has_cred) in enumerate(tenant_cases):
        d = classify_failure_detail(str(exc), organization_id="org-a", has_tenant_credential=has_cred, exc=exc)
        assert d.category == RATE_LIMIT, f"{label} wrong category: {d}"
        assert d.scope == SCOPE_TENANT, f"{label} leaked to global: {d}"
        model_id = f"m-429-ten-{idx}"
        await router.record_failure(model_id, str(exc), organization_id="org-a", has_tenant_credential=has_cred, exc=exc)
        assert router.in_cooldown(model_id, organization_id="org-a") is True
        assert router.in_cooldown(model_id, organization_id="org-b") is False

    # Verified provider-wide rate limits (without tenant endpoint or tenant credential) still create global cooldown.
    verified_cases = [
        RateExc("429 Too Many Requests: global rate limit"),
        RateExc("429 Too Many Requests", provider_metadata={"scope": "global", "rate_limit_scope": "provider"}),
        RateExc("429 Too Many Requests", provider_metadata={"verified_global": True}, headers={"x-ratelimit-scope": "global"}),
    ]
    for idx, exc in enumerate(verified_cases):
        d = classify_failure_detail(str(exc), organization_id="org-a", has_tenant_credential=False, exc=exc)
        assert d.category == RATE_LIMIT and d.scope == SCOPE_GLOBAL
        m_glob = f"m-429-glob-{idx}"
        await router.record_failure(m_glob, str(exc), organization_id="org-a", has_tenant_credential=False, exc=exc)
        assert router.in_cooldown(m_glob, organization_id="org-a") is True
        assert router.in_cooldown(m_glob, organization_id="org-b") is True


def test_r3_1_sync_summarizer_awaitable_and_exactly_once_execution():
    """R3.1: Verify sync summarizer, async summarizer, and sync-returning-coroutine summarizer
    all execute exactly once without leaking unawaited coroutines outside or inside running loops."""
    import asyncio
    import gc
    import warnings
    from app.nexus import memory_compressor as mc_mod

    long_text = "security telemetry record " * 4000

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)

        # 1. Normal synchronous summarizer outside and inside running loop -> invoked once cleanly.
        sync_calls = []

        def sync_sum(**kw):
            sync_calls.append(kw["model"])
            return "sync ok"

        c_sync = mc_mod.MemoryCompressor(model_name="openrouter/primary", summarizer=sync_sum)
        res_sync = c_sync.compress_text(long_text, max_tokens=50)
        assert res_sync.startswith("<context_summary message_count='1'>sync ok</context_summary>")
        assert len(sync_calls) == 1

        # 2. Async summarizer via acompress_text -> invoked once cleanly.
        async_calls = []

        async def async_sum(**kw):
            async_calls.append(kw["model"])
            return "async ok"

        c_async = mc_mod.MemoryCompressor(model_name="openrouter/primary", summarizer=async_sum)
        res_async = asyncio.run(c_async.acompress_text(long_text, max_tokens=50))
        assert res_async.startswith("<context_summary message_count='1'>async ok</context_summary>")
        assert len(async_calls) == 1

        # 3. Synchronous callable returning a coroutine -> executed ONCE outside active loop.
        coro_factory_calls = []

        def coro_factory(**kw):
            coro_factory_calls.append(kw["model"])

            async def _inner():
                return "factory coro ok"

            return _inner()

        c_factory = mc_mod.MemoryCompressor(model_name="openrouter/primary", summarizer=coro_factory)
        res_factory = c_factory.compress_text(long_text, max_tokens=50)
        assert res_factory.startswith("<context_summary message_count='1'>factory coro ok</context_summary>")
        assert len(coro_factory_calls) == 1

        # 4. Inside already-running event loop:
        #    - Pure sync summarizer succeeds without nesting loops.
        #    - Coroutine-returning factory closes the created awaitable and raises RuntimeError without leaking.
        #    - Async def summarizer raises RuntimeError without calling/leaking.
        async def _inside_loop():
            in_sync = c_sync.compress_text(long_text, max_tokens=50)
            assert in_sync.startswith("<context_summary message_count='1'>sync ok</context_summary>")
            assert len(sync_calls) == 2

            created_coros = []

            def tracked_factory(**kw):
                coro_factory_calls.append(kw["model"])

                async def _inner():
                    return "never reached"

                c = _inner()
                created_coros.append(c)
                return c

            c_tracked = mc_mod.MemoryCompressor(model_name="openrouter/primary", summarizer=tracked_factory)
            with pytest.raises(RuntimeError, match="active event loop"):
                c_tracked.compress_text(long_text, max_tokens=50)
            assert len(created_coros) == 1
            assert created_coros[0].cr_frame is None  # closed cleanly, not left open

            before_async_calls = len(async_calls)
            with pytest.raises(RuntimeError, match="active event loop"):
                c_async.compress_text(long_text, max_tokens=50)
            assert len(async_calls) == before_async_calls

        asyncio.run(_inside_loop())
        gc.collect()
        unawaited = [w for w in caught if "was never awaited" in str(w.message)]
        assert unawaited == [], f"Unexpected unawaited coroutine warnings: {unawaited}"

