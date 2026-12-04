"""Stage 2 (AEG-MODEL-01): Model parameter forwarding regression tests.

Verifies:
1. generate_ai_response() forwards the requested model through call_local_gemma()
   and call_litellm() to litellm.acompletion, even when ProviderRouter ranks
   another candidate model first.
2. Backward-compatible e2b / e4b / aegiscore default behavior (e2b uses
   HEXSTRIKE_PRIMARY_MODEL unless HEXSTRIKE_FAST_MODEL is explicitly set).
3. strict_model=True (and benchmark mode) fails loudly without silently
   substituting another model on failure, empty response, or cooldown.
4. Fallback mode (strict_model=False) distinguishes requested_model,
   resolved_model, and actual_model/model_used in return payloads and tracer
   telemetry.
5. /api/v1/ai/chat forwards explicit ChatRequest.model to call_litellm().

All tests run offline with mocked providers and isolated test state.
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest


def _fake_completion(
    text: str = '{"ok": true}',
    prompt_tokens: int = 12,
    completion_tokens: int = 4,
    reported_model: object = None,
):
    ns = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=text))],
        usage=SimpleNamespace(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens,
            completion_tokens_details=SimpleNamespace(reasoning_tokens=0),
        ),
    )
    if reported_model is not None:
        ns.model = reported_model
    return ns


@pytest.fixture(autouse=True)
def _reset_provider_router():
    from app.services.provider_router import reset_router
    reset_router()
    yield
    reset_router()


@pytest.mark.asyncio
async def test_generate_ai_response_forwards_requested_model_over_faster_candidate(monkeypatch):
    from app.core import config
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    monkeypatch.setattr(config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/default-primary")
    monkeypatch.setattr(config, "HEXSTRIKE_FALLBACK_MODEL", "gemini/gemini-3.8-flash")
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/default-primary", "gemini/gemini-3.8-flash"],
    )
    # Make default-primary appear fastest in ProviderRouter; requested model must still go first.
    await get_router().record_success("openrouter/default-primary", 0.05)
    await get_router().record_success("gemini/gemini-3.8-flash", 5.0)

    called_models = []

    async def fake_acompletion(**kwargs):
        called_models.append(kwargs["model"])
        return _fake_completion('{"status": "from_requested"}')

    trace_calls = []
    model_call_logs = []
    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", fake_acompletion)
    monkeypatch.setattr(nexus_router.tracer, "log_trace", lambda **kw: trace_calls.append(kw))
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: model_call_logs.append(rec))

    out = await nexus_router.generate_ai_response(
        "custom/requested-model",
        "Analyze target headers",
        format_type="json",
    )

    assert out == '{"status": "from_requested"}'
    assert called_models == ["custom/requested-model"]
    assert trace_calls[-1]["model"] == "custom/requested-model"
    assert trace_calls[-1]["model_requested"] == "custom/requested-model"
    assert trace_calls[-1]["model_resolved"] == "custom/requested-model"
    assert trace_calls[-1]["fallback"] is False
    assert model_call_logs[-1]["model_requested"] == "custom/requested-model"
    assert model_call_logs[-1]["model_resolved"] == "custom/requested-model"
    assert model_call_logs[-1]["model_used"] == "custom/requested-model"
    assert model_call_logs[-1]["fallback"] is False


def test_e2b_e4b_preserve_primary_by_default_and_use_fast_model_when_configured(monkeypatch):
    from app.core import config
    from app.nexus import router as nexus_router

    monkeypatch.setattr(config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/primary-4b")
    monkeypatch.setattr(config, "HEXSTRIKE_FAST_MODEL", "")

    assert nexus_router.get_model_name("e4b") == "openrouter/primary-4b"
    assert nexus_router.get_model_name("e2b") == "openrouter/primary-4b"
    assert nexus_router.resolve_model_name("aegiscore") is None
    assert nexus_router.resolve_model_name("") is None

    monkeypatch.setattr(config, "HEXSTRIKE_FAST_MODEL", "gemini/fast-2b")
    assert nexus_router.get_model_name("e2b") == "gemini/fast-2b"
    assert nexus_router.get_model_name("e4b") == "openrouter/primary-4b"


@pytest.mark.asyncio
async def test_default_generic_alias_preserves_provider_router_ordering(monkeypatch):
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/slow", "gemini/fast"],
    )
    await get_router().record_success("openrouter/slow", 4.0)
    await get_router().record_success("gemini/fast", 0.1)

    called_models = []

    async def fake_acompletion(**kwargs):
        called_models.append(kwargs["model"])
        return _fake_completion("ok")

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", fake_acompletion)

    res = await local_gemma_agent.call_litellm("hello", model="aegiscore")
    assert called_models == ["gemini/fast"]
    assert res["requested_model"] == "aegiscore"
    assert res["resolved_model"] is None
    assert res["selected_model"] == "gemini/fast"
    assert res["actual_model"] is None
    assert res["actual_model_verified"] is False
    assert res["model_used"] == "gemini/fast"
    assert res["fallback"] is False
    assert res["fallback_from"] is None
    assert res["fallback_reason"] is None


@pytest.mark.asyncio
async def test_strict_model_fails_loudly_without_silent_fallback(monkeypatch):
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["custom/strict-model", "gemini/backup-model"],
    )

    called_models = []

    async def failing_acompletion(**kwargs):
        called_models.append(kwargs["model"])
        raise RuntimeError("upstream 503 for strict model")

    model_call_logs = []
    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", failing_acompletion)
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: model_call_logs.append(rec))

    with pytest.raises(Exception, match="upstream 503"):
        await nexus_router.generate_ai_response(
            "custom/strict-model",
            "Analyze output",
            strict_model=True,
        )

    assert called_models == ["custom/strict-model"]
    assert model_call_logs[-1]["status"] == "error"
    assert model_call_logs[-1]["model_requested"] == "custom/strict-model"
    assert model_call_logs[-1]["model_used"] is None
    assert model_call_logs[-1]["strict_model"] is True

    # Also fail loudly when strict model is already in cooldown (never substitute backup).
    with pytest.raises(RuntimeError, match="cooldown"):
        await local_gemma_agent.call_litellm(
            "Analyze output",
            model="custom/strict-model",
            strict_model=True,
        )
    assert called_models == ["custom/strict-model"]
    assert get_router().in_cooldown("custom/strict-model")


@pytest.mark.asyncio
async def test_strict_model_generic_aliases_resolve_to_primary_model_and_preserve_requested_alias(monkeypatch):
    from app.core import config
    from app.nexus import benchmark as nexus_benchmark
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent

    monkeypatch.setattr(config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/configured-default")
    monkeypatch.setattr(config, "HEXSTRIKE_FAST_MODEL", "")
    monkeypatch.setattr(nexus_benchmark, "is_benchmark_mode", lambda state=None: True)
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["gemini/other-candidate", "openrouter/configured-default"],
    )

    called_models = []

    async def fake_acompletion(**kwargs):
        called_models.append(kwargs["model"])
        return _fake_completion('{"strict": "ok"}')

    trace_calls = []
    model_call_logs = []
    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", fake_acompletion)
    monkeypatch.setattr(nexus_router.tracer, "log_trace", lambda **kw: trace_calls.append(kw))
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: model_call_logs.append(rec))

    for alias in (None, "", "default", "aegiscore", "aegiscore-core"):
        res = await local_gemma_agent.call_litellm("ping", model=alias, strict_model=True)
        assert res["selected_model"] == "openrouter/configured-default"
        assert res["resolved_model"] == "openrouter/configured-default"
        assert res["fallback"] is False

        out = await nexus_router.generate_ai_response(alias or "", "bench prompt")
        assert out == '{"strict": "ok"}'
        expected_req = (alias or "").strip() or None
        assert trace_calls[-1]["model_requested"] == expected_req
        assert trace_calls[-1]["model_resolved"] == "openrouter/configured-default"
        assert trace_calls[-1]["model_selected"] == "openrouter/configured-default"
        assert model_call_logs[-1]["model_requested"] == expected_req
        assert model_call_logs[-1]["model_resolved"] == "openrouter/configured-default"
        assert model_call_logs[-1]["strict_model"] is True

    assert all(m == "openrouter/configured-default" for m in called_models)


@pytest.mark.asyncio
async def test_strict_model_raises_when_primary_model_unconfigured(monkeypatch):
    from app.core import config
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent

    monkeypatch.setattr(config, "HEXSTRIKE_PRIMARY_MODEL", "")
    monkeypatch.setattr(config, "HEXSTRIKE_FAST_MODEL", "")
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: None)

    for alias in (None, "", "default", "aegiscore", "aegiscore-core", "e2b", "e4b"):
        with pytest.raises(ValueError, match="HEXSTRIKE_PRIMARY_MODEL"):
            await local_gemma_agent.call_litellm("hi", model=alias, strict_model=True)


@pytest.mark.asyncio
async def test_benchmark_mode_enforces_strict_model_by_default(monkeypatch):
    from app.nexus import benchmark as nexus_benchmark
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent

    monkeypatch.setattr(nexus_benchmark, "is_benchmark_mode", lambda state=None: True)
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["custom/bench-model", "gemini/fallback-model"],
    )

    called_models = []

    async def failing_acompletion(**kwargs):
        called_models.append(kwargs["model"])
        raise RuntimeError("bench model error")

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", failing_acompletion)
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: None)

    with pytest.raises(Exception, match="bench model error"):
        await nexus_router.generate_ai_response("custom/bench-model", "test prompt")

    assert called_models == ["custom/bench-model"]


@pytest.mark.asyncio
async def test_fallback_distinguishes_requested_resolved_and_actual_model_in_telemetry(monkeypatch):
    from app.core import config
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent

    monkeypatch.setattr(config, "HEXSTRIKE_PRIMARY_MODEL", "openrouter/resolved-primary")
    monkeypatch.setattr(config, "HEXSTRIKE_FAST_MODEL", "")
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/resolved-primary", "gemini/backup-ok"],
    )
    # Speed up test backoff during failover.
    monkeypatch.setattr("asyncio.sleep", AsyncMock())

    called_models = []

    async def fake_acompletion(**kwargs):
        called_models.append(kwargs["model"])
        if kwargs["model"] == "openrouter/resolved-primary":
            raise RuntimeError("429 rate limit")
        return _fake_completion('{"recovered": true}', prompt_tokens=30, completion_tokens=10)

    trace_calls = []
    model_call_logs = []
    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", fake_acompletion)
    monkeypatch.setattr(nexus_router.tracer, "log_trace", lambda **kw: trace_calls.append(kw))
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: model_call_logs.append(rec))

    out = await nexus_router.generate_ai_response("e2b", "classify output", format_type="json")

    assert out == '{"recovered": true}'
    assert called_models == ["openrouter/resolved-primary", "gemini/backup-ok"]
    assert trace_calls[-1]["model"] == "gemini/backup-ok"
    assert trace_calls[-1]["model_requested"] == "e2b"
    assert trace_calls[-1]["model_resolved"] == "openrouter/resolved-primary"
    assert trace_calls[-1]["model_selected"] == "gemini/backup-ok"
    assert trace_calls[-1]["actual_model"] is None
    assert trace_calls[-1]["actual_model_verified"] is False
    assert trace_calls[-1]["fallback"] is True
    assert trace_calls[-1]["fallback_from"] == "openrouter/resolved-primary"
    assert trace_calls[-1]["fallback_reason"] == "rate_limit"
    assert trace_calls[-1]["prompt_tokens"] == 30
    assert trace_calls[-1]["completion_tokens"] == 10
    assert model_call_logs[-1]["model_requested"] == "e2b"
    assert model_call_logs[-1]["model_resolved"] == "openrouter/resolved-primary"
    assert model_call_logs[-1]["model_selected"] == "gemini/backup-ok"
    assert model_call_logs[-1]["actual_model"] is None
    assert model_call_logs[-1]["actual_model_verified"] is False
    assert model_call_logs[-1]["model_used"] == "gemini/backup-ok"
    assert model_call_logs[-1]["fallback"] is True
    assert model_call_logs[-1]["fallback_from"] == "openrouter/resolved-primary"
    assert model_call_logs[-1]["fallback_reason"] == "rate_limit"


@pytest.mark.asyncio
async def test_explicit_model_failure_permitted_nonstrict_fallback_and_classified_reason(monkeypatch):
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent

    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["gemini/backup-healthy"],
    )
    monkeypatch.setattr("asyncio.sleep", AsyncMock())

    secret_token = "test-rate-limit-token-001"
    called_models = []

    async def fake_acompletion(**kwargs):
        called_models.append(kwargs["model"])
        if kwargs["model"] == "custom/preferred-model":
            raise RuntimeError(f"429 rate limit exceeded for key {secret_token}")
        return _fake_completion('{"ok": "fallback"}')

    model_call_logs = []
    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", fake_acompletion)
    monkeypatch.setattr(nexus_router.tracer, "log_trace", lambda **kw: None)
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: model_call_logs.append(rec))

    out = await nexus_router.generate_ai_response(
        "custom/preferred-model",
        "analyze headers",
        strict_model=False,
    )

    assert out == '{"ok": "fallback"}'
    assert called_models == ["custom/preferred-model", "gemini/backup-healthy"]
    rec = model_call_logs[-1]
    assert rec["model_requested"] == "custom/preferred-model"
    assert rec["model_resolved"] == "custom/preferred-model"
    assert rec["model_selected"] == "gemini/backup-healthy"
    assert rec["fallback"] is True
    assert rec["fallback_from"] == "custom/preferred-model"
    assert rec["fallback_reason"] == "rate_limit"
    assert secret_token not in str(rec)


@pytest.mark.asyncio
async def test_generic_alias_failure_and_cooldown_fallback_tracked(monkeypatch):
    from app.services import local_gemma_agent
    from app.services.provider_router import get_router

    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/primary", "gemini/backup"],
    )
    monkeypatch.setattr("asyncio.sleep", AsyncMock())

    # Case A: primary fails with 429 during attempt -> backup succeeds; fallback must be True!
    async def fail_primary(**kwargs):
        if kwargs["model"] == "openrouter/primary":
            raise RuntimeError("429 too many requests")
        return _fake_completion("backup-answer")

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", fail_primary)
    res_err = await local_gemma_agent.call_litellm("hello", model="aegiscore")
    assert res_err["resolved_model"] is None
    assert res_err["selected_model"] == "gemini/backup"
    assert res_err["fallback"] is True
    assert res_err["fallback_from"] == "openrouter/primary"
    assert res_err["fallback_reason"] == "rate_limit"

    # Case B: openrouter/primary is now in cooldown (ProviderRouter demotes it) -> still tracked as cooldown fallback.
    res_cd = await local_gemma_agent.call_litellm("hello again", model="default")
    assert res_cd["selected_model"] == "gemini/backup"
    assert res_cd["fallback"] is True
    assert res_cd["fallback_from"] == "openrouter/primary"
    assert res_cd["fallback_reason"] == "cooldown"

    # Case C: reset cooldowns and check empty-content failover on generic None model.
    get_router().reset()

    async def empty_primary(**kwargs):
        if kwargs["model"] == "openrouter/primary":
            return _fake_completion("   ")
        return _fake_completion("non-empty-backup")

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", empty_primary)
    res_empty = await local_gemma_agent.call_litellm("hello empty", model=None)
    assert res_empty["selected_model"] == "gemini/backup"
    assert res_empty["fallback"] is True
    assert res_empty["fallback_from"] == "openrouter/primary"
    assert res_empty["fallback_reason"] == "empty_content"


@pytest.mark.asyncio
async def test_provider_reported_actual_model_and_missing_model_attribution(monkeypatch):
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent

    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/auto"],
    )

    trace_calls = []
    model_call_logs = []
    monkeypatch.setattr(nexus_router.tracer, "log_trace", lambda **kw: trace_calls.append(kw))
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: model_call_logs.append(rec))

    # Provider reports an actual served model distinct from candidate "openrouter/auto".
    async def reported_acompletion(**kwargs):
        return _fake_completion('{"routed": true}', reported_model="google/gemini-2.5-flash")

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", reported_acompletion)
    res_reported = await local_gemma_agent.call_litellm("hi", model="openrouter/auto")
    assert res_reported["requested_model"] == "openrouter/auto"
    assert res_reported["resolved_model"] == "openrouter/auto"
    assert res_reported["selected_model"] == "openrouter/auto"
    assert res_reported["actual_model"] == "google/gemini-2.5-flash"
    assert res_reported["actual_model_verified"] is True
    assert res_reported["model_used"] == "google/gemini-2.5-flash"
    assert res_reported["fallback"] is False

    out = await nexus_router.generate_ai_response("e2b", "hi", format_type="json")
    assert out == '{"routed": true}'
    assert trace_calls[-1]["model_requested"] == "e2b"
    assert trace_calls[-1]["actual_model"] == "google/gemini-2.5-flash"
    assert trace_calls[-1]["actual_model_verified"] is True
    assert model_call_logs[-1]["actual_model"] == "google/gemini-2.5-flash"
    assert model_call_logs[-1]["actual_model_verified"] is True
    assert model_call_logs[-1]["model_used"] == "google/gemini-2.5-flash"

    # Missing provider-reported model must NOT claim actual_model_verified=True.
    async def unreported_acompletion(**kwargs):
        return _fake_completion('{"routed": false}', reported_model=None)

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", unreported_acompletion)
    res_unreported = await local_gemma_agent.call_litellm("hi", model="custom/unreported")
    assert res_unreported["selected_model"] == "custom/unreported"
    assert res_unreported["actual_model"] is None
    assert res_unreported["actual_model_verified"] is False
    assert res_unreported["model_used"] == "custom/unreported"


@pytest.mark.asyncio
async def test_direct_call_local_gemma_forwarding(monkeypatch):
    from app.services import local_gemma_agent

    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["openrouter/default", "gemini/backup"],
    )

    called_models = []

    async def fake_acompletion(**kwargs):
        called_models.append(kwargs["model"])
        return _fake_completion("direct-local-gemma-ok", reported_model="custom/direct-actual")

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", fake_acompletion)
    res = await local_gemma_agent.call_local_gemma(
        "analyze payload",
        model="custom/direct-model",
        strict_model=True,
    )
    assert called_models == ["custom/direct-model"]
    assert res["requested_model"] == "custom/direct-model"
    assert res["selected_model"] == "custom/direct-model"
    assert res["actual_model"] == "custom/direct-actual"
    assert res["actual_model_verified"] is True
    assert res["model_used"] == "custom/direct-actual"


@pytest.mark.asyncio
async def test_tenant_credential_isolation_with_explicit_model_forwarding(monkeypatch):
    from app.core import vault
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent

    org_secrets = {
        ("gemini", "org-alpha"): "test-gemini-org-alpha-cred-001",
        ("gemini", "org-beta"): "test-gemini-org-beta-cred-002",
    }

    def fake_get_runtime_credential(provider, db=None, organization_id=None, user="system"):
        # Enforce the active-tenant contract just like real vault.get_runtime_credential.
        ctx = current_tenant_ctx.get()
        if ctx is None or not ctx.is_valid or organization_id != ctx.organization_id:
            raise ValueError("Cross-tenant mismatch")
        return org_secrets.get((provider, organization_id))

    monkeypatch.setattr(vault, "get_runtime_credential", fake_get_runtime_credential)
    monkeypatch.setattr(nexus_router.tracer, "log_trace", lambda **kw: None)
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: None)
    monkeypatch.setattr(
        local_gemma_agent,
        "get_candidate_models",
        lambda organization_id=None: ["gemini/gemini-2.5-flash"],
    )

    seen_calls = []

    async def fake_acompletion(**kwargs):
        seen_calls.append((kwargs["model"], kwargs.get("api_key")))
        return _fake_completion("tenant-ok")

    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", fake_acompletion)

    # Unscoped context -> no tenant key retrieved.
    await nexus_router.generate_ai_response("gemini/explicit-tenant-test", "hi")
    assert seen_calls[-1] == ("gemini/explicit-tenant-test", None)

    # Org Alpha context -> strictly Org Alpha's key.
    lc_a = ContextLifecycle(context_type="test")
    ctx_a = TenantContext(
        user_id=101,
        username="alpha-user",
        organization_id="org-alpha",
        workspace_id=None,
        organization_role="owner",
        workspace_role=None,
        scope="organization",
        lifecycle=lc_a,
    )
    tok_a = current_tenant_ctx.set(ctx_a)
    try:
        await nexus_router.generate_ai_response("gemini/explicit-tenant-test", "hi")
        assert seen_calls[-1] == ("gemini/explicit-tenant-test", org_secrets[("gemini", "org-alpha")])
        with pytest.raises(ValueError, match="Cross-tenant mismatch"):
            await local_gemma_agent.call_litellm(
                "hi",
                organization_id="org-beta",
                model="gemini/explicit-tenant-test",
                strict_model=True,
            )
    finally:
        current_tenant_ctx.reset(tok_a)
        lc_a.close(reason="test_cleanup")

    # Org Beta context -> strictly Org Beta's key.
    lc_b = ContextLifecycle(context_type="test")
    ctx_b = TenantContext(
        user_id=202,
        username="beta-user",
        organization_id="org-beta",
        workspace_id=None,
        organization_role="owner",
        workspace_role=None,
        scope="organization",
        lifecycle=lc_b,
    )
    tok_b = current_tenant_ctx.set(ctx_b)
    try:
        await local_gemma_agent.call_litellm(
            "hi",
            model="gemini/explicit-tenant-test",
            strict_model=True,
        )
        assert seen_calls[-1] == ("gemini/explicit-tenant-test", org_secrets[("gemini", "org-beta")])
    finally:
        current_tenant_ctx.reset(tok_b)
        lc_b.close(reason="test_cleanup")


@pytest.mark.asyncio
async def test_generate_ai_response_redacts_secrets_in_logs_telemetry_and_errors(monkeypatch, caplog):
    from app.nexus import router as nexus_router
    from app.services import local_gemma_agent

    leaked_key = "AIza" + "SyTestOnlyRedactionFixture1234567890123"

    async def boom_call_local_gemma(**kwargs):
        raise RuntimeError(f"upstream rejected key={leaked_key}")

    model_call_logs = []
    monkeypatch.setattr(local_gemma_agent, "call_local_gemma", boom_call_local_gemma)
    monkeypatch.setattr(nexus_router.tracer, "log_model_call", lambda rec: model_call_logs.append(rec))

    with caplog.at_level("ERROR"):
        out = await nexus_router.generate_ai_response(
            "custom/broken-model",
            "test redaction",
            strict_model=False,
        )

    assert "[REDACTED_API_KEY]" in out
    assert leaked_key not in out
    assert leaked_key not in model_call_logs[-1]["provider_error"]
    assert "[REDACTED_API_KEY]" in model_call_logs[-1]["provider_error"]
    assert leaked_key not in caplog.text


def test_ai_chat_endpoint_forwards_explicit_model_to_call_litellm(monkeypatch, client):
    from app.api import ai as ai_api
    from app.api.auth import get_current_user
    from app.core.tenant_context import TenantContext, ContextLifecycle, get_tenant_context
    from app.db import models
    from app.main import app

    captured = {}

    async def fake_call_litellm(**kwargs):
        captured.update(kwargs)
        return {
            "response": "ok-from-model",
            "thought": "t",
            "model_used": kwargs.get("model") or "default-model",
        }

    fake_user = models.User(id=1, username="tester", role="admin", plan="enterprise", is_active=True)
    lifecycle = ContextLifecycle(context_type="test")
    fake_ctx = TenantContext(
        user_id=1,
        username="tester",
        organization_id=models.LEGACY_ORG_ID,
        workspace_id=models.LEGACY_WS_ID,
        organization_role="owner",
        workspace_role="lead",
        scope="organization",
        lifecycle=lifecycle,
    )

    monkeypatch.setattr(ai_api, "call_litellm", fake_call_litellm)
    monkeypatch.setattr(ai_api, "resolve_optional_tenant_context", lambda **kw: fake_ctx)
    app.dependency_overrides[get_current_user] = lambda: fake_user
    try:
        resp = client.post(
            "/api/v1/ai/chat",
            json={"message": "hello", "mode": "chat", "model": "gemini/gemini-3.8-flash"},
        )
    finally:
        app.dependency_overrides.clear()
        lifecycle.close(reason="test_cleanup")

    assert resp.status_code == 200, resp.text
    assert captured["model"] == "gemini/gemini-3.8-flash"
    assert resp.json()["model"] == "gemini/gemini-3.8-flash"
