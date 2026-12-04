from enum import Enum
import requests
import time
from typing import Dict, Any, Optional, Type, TypeVar
from pydantic import BaseModel
from app.core import config
from app.nexus.models import ModelDecision
from app.nexus.tracing import tracer
from app.nexus.guardrails import SecurityGuardrail
from app.core.patterns import TargetType, TOOL_EFFECTIVENESS, ATTACK_PATTERNS
from app.core.patterns import get_tactical_recommendations as _patterns_tactical, score_complexity as _patterns_complexity
import logging
import re
import json

T = TypeVar("T", bound=BaseModel)


class ProviderTemporaryFailure(Exception):
    """Raised when an LLM provider encounters temporary 503/service unavailable/exhausted errors."""
    pass

# ── Phase 7 fix: bounded cooldown instead of a mission-long blacklist ────────
# Benchmark shop_ctf_postfix_oxalpha_v3: two transient 429s permanently removed
# the PRIMARY model from every generate_validated() queue for the rest of the
# mission ("blacklisted for this mission"), silently deputizing fallback models
# for ~80% of all reasoning. The ProviderRouter (app/services/provider_router)
# already established the correct architecture for this: category-based
# cooldown with exponential backoff and a hard cap. The mission-level gate now
# uses the same shape:
#   - a rate-limited/unavailable model is SKIPPED only until its cooldown
#     expires (bounded seconds, escalating with consecutive failures);
#   - after MAX_MODEL_COOLDOWN_EVENTS cooldown placements for one model in one
#     mission, it is dropped for good (no infinite retry loop);
#   - when EVERY model in the queue is cooling, the soonest-expiring model is
#     attempted anyway (last-resort attempt beats guaranteed failure);
#   - every transition is recorded to telemetry (tracer.log_model_call).

import threading

# Legacy mirror of unscoped/global cooldown metadata for existing diagnostic callers/tests.
# Authoritative health & cooldown tracking (with strict tenant isolation) lives in
# app.services.provider_router.ProviderRouter.
_model_cooldown_lock = threading.Lock()
# model -> {"until": epoch_s, "consecutive": int, "events": int}
_model_cooldowns: Dict[str, Dict[str, float]] = {}

_COOLDOWN_ESCALATION_CAP = 4          # 2^n backoff cap
_MAX_MODEL_COOLDOWN_EVENTS = 4        # per model per mission; then dropped


def _sync_backdated_legacy_cooldowns() -> None:
    """Pop expired legacy _model_cooldowns entries and clear ONLY their matching ProviderRouter bucket."""
    from time import time as _now
    from app.services.provider_router import (
        get_router,
        _is_valid_finite_timestamp,
        SCOPE_GLOBAL,
        SCOPE_TENANT,
        UNSCOPED_TENANT,
    )
    now = _now()
    with _model_cooldown_lock:
        expired_items = [
            (m, dict(rec))
            for m, rec in list(_model_cooldowns.items())
            if rec.get("until", 0.0) <= now
        ]
        for m, _ in expired_items:
            _model_cooldowns.pop(m, None)

    if not expired_items:
        return

    router = get_router()
    for m, rec in expired_items:
        expected_until = rec.get("router_until")
        # Never clear ProviderRouter state if expected_until is missing, None, or non-finite.
        if not _is_valid_finite_timestamp(expected_until):
            continue
        rec_scope = rec.get("scope") or SCOPE_TENANT
        rec_org = rec.get("org_bucket") or (None if rec_scope == SCOPE_GLOBAL else UNSCOPED_TENANT)
        if hasattr(router, "_clear_exact_bucket_cooldown_sync"):
            router._clear_exact_bucket_cooldown_sync(
                m,
                scope=rec_scope,
                org_bucket=rec_org if rec_scope == SCOPE_TENANT else None,
                expected_until_lte=expected_until,
            )
        elif hasattr(router, "clear_model_cooldown_sync"):
            router.clear_model_cooldown_sync(
                m,
                organization_id=rec_org if rec_scope == SCOPE_TENANT else None,
                scope=rec_scope,
                expected_until_lte=expected_until,
            )


def reset_model_blacklist(organization_id: Optional[str] = None):
    """Call at mission start (or config update) to clear cooldown state."""
    global _model_cooldowns
    if organization_id is None:
        with _model_cooldown_lock:
            _model_cooldowns = {}
    from app.services.provider_router import reset_router
    reset_router(organization_id=organization_id)


def blacklist_model(
    model: str,
    error: str = "",
    *,
    organization_id: Optional[str] = None,
    has_tenant_credential: Optional[bool] = None,
    provider_metadata: Optional[Dict[str, Any]] = None,
    exc: Optional[BaseException] = None,
) -> float:
    """Record a failure & bounded cooldown through authoritative ProviderRouter."""
    from time import time as _now
    from app.services.provider_router import (
        get_router,
        resolve_effective_org_id,
        SCOPE_GLOBAL,
        SCOPE_NONE,
        UNSCOPED_TENANT,
    )
    eff_org = resolve_effective_org_id(organization_id)
    router = get_router()
    classification = router.record_failure_sync(
        model,
        error or "",
        organization_id=eff_org,
        has_tenant_credential=has_tenant_credential,
        provider_metadata=provider_metadata,
        exc=exc,
    )
    if classification.scope == SCOPE_NONE or not classification.degrades_health:
        return 0.0

    _, c_scope, router_until = router.cooldown_info(model, organization_id=eff_org)
    now = _now()
    seconds = max(0.0, router_until - now)

    health_bucket = router.get_health(model, organization_id=eff_org, scope=c_scope)
    events_count = int(getattr(health_bucket, "consecutive_failures", 1) or 1)
    permanent = False

    # Mirror only unscoped or genuinely global cooldowns into legacy _model_cooldowns
    # with the exact finite ProviderRouter timestamp (never 2**31 or tenant leaks).
    if eff_org is None or c_scope == SCOPE_GLOBAL:
        with _model_cooldown_lock:
            _model_cooldowns[model] = {
                "until": router_until,
                "router_until": router_until,
                "scope": c_scope or SCOPE_GLOBAL,
                "org_bucket": None if c_scope == SCOPE_GLOBAL else UNSCOPED_TENANT,
                "consecutive": events_count,
                "events": events_count,
            }

    logger.warning(
        f"Model {model} cooling down {seconds:.0f}s "
        f"(category={classification.category or 'unknown'}, scope={classification.scope}, "
        f"event={events_count})"
    )
    try:
        tracer.log_model_call({
            "event": "model_cooldown",
            "model": model,
            "failure_category": classification.category,
            "failure_scope": classification.scope,
            "tenant_scoped": classification.scope == "tenant",
            "cooldown_seconds": round(seconds, 1),
            "cooldown_event_count": events_count,
            "permanent": bool(permanent),
        })
    except Exception:
        pass
    return seconds


def model_available(model: str, *, organization_id: Optional[str] = None) -> bool:
    """True when the model is not inside a global or caller-tenant cooldown window."""
    if organization_id is None:
        _sync_backdated_legacy_cooldowns()
    import inspect
    from app.services.provider_router import get_router
    r = get_router()
    if "organization_id" in inspect.signature(r.in_cooldown).parameters:
        return not r.in_cooldown(model, organization_id=organization_id)
    return not r.in_cooldown(model)


def _queue_with_cooldowns(model_queue, *, organization_id: Optional[str] = None):
    """Order candidate queue using ProviderRouter (healthy first, cooling tail as last resort)."""
    if organization_id is None:
        _sync_backdated_legacy_cooldowns()
    from app.services.provider_router import get_router
    r = get_router()
    if hasattr(r, "select_models_sync"):
        return r.select_models_sync(list(model_queue), organization_id=organization_id)
    avail = [m for m in model_queue if not r.in_cooldown(m)]
    return avail or list(model_queue)

logger = logging.getLogger(__name__)

class MissionPhase(Enum):
    PLANNING = "planning"
    RECON = "recon"
    EXPLOIT = "exploit"
    REPORT = "report"
    COMPLETED = "completed"

class MissionState:
    """Tracks the state and evidence collected during an autonomous mission."""
    def __init__(self, target: str):
        self.target = target
        self.current_phase = MissionPhase.PLANNING
        self.evidence: Dict[str, Any] = {}
        self.history: list = []

class AgentCoordinator:
    """Manages explicit handoffs between specialized AI Agents (Phase 2)."""
    @staticmethod
    def handoff(state: MissionState, next_phase: MissionPhase, new_evidence: dict) -> MissionState:
        logger.info(f"🔄 AGENT HANDOFF: {state.current_phase.name} -> {next_phase.name}")
        state.history.append({
            "phase": state.current_phase.name,
            "evidence_collected": new_evidence
        })
        state.evidence.update(new_evidence)
        state.current_phase = next_phase
        return state

class TaskComplexity(Enum):
    REFLEXIVE = "e2b"
    COGNITIVE = "e4b"

def resolve_model_name(model: Optional[str], *, strict: bool = False) -> Optional[str]:
    """Resolve logical model aliases while preserving explicit model identifiers."""
    from app.services.local_gemma_agent import resolve_model_alias
    return resolve_model_alias(model, strict=strict)


async def generate_ai_response(
    model: str,
    prompt: str,
    system: str = "",
    format_type: str = "",
    strict_model: Optional[bool] = None,
    organization_id: Optional[str] = None,
    require_tenant_context: bool = False,
    raise_on_error: bool = False,
) -> str:
    """
    Unified AI generation entry point for NEXUS.
    Routes to AegisCore AI Core with Guardrails and Observability.
    """
    start_time = time.time()
    requested_model = (model or "").strip() or None
    from app.nexus.benchmark import is_benchmark_mode
    from app.services.provider_router import resolve_effective_org_id
    eff_org = resolve_effective_org_id(organization_id)
    if require_tenant_context and not eff_org:
        raise ValueError(
            "TENANT_CONTEXT_REQUIRED: generate_ai_response requires an active or explicit organization_id"
        )
    effective_strict = is_benchmark_mode() if strict_model is None else bool(strict_model)
    resolved_model = resolve_model_name(requested_model, strict=effective_strict)

    # [PHASE 3] Guardrails Execution
    is_flagged, clean_prompt = SecurityGuardrail.sanitize_input(prompt)
    if is_flagged:
        # Trace the rejection
        tracer.log_trace(
            agent_name="Guardrail",
            model=resolved_model or requested_model or "",
            system_prompt=system,
            user_prompt=prompt,
            response=clean_prompt,
            latency_ms=0,
            guardrail_flagged=True,
            model_requested=requested_model,
            model_resolved=resolved_model,
        )
        return clean_prompt

    from app.services.local_gemma_agent import call_local_gemma
    import inspect as _inspect

    call_kwargs: Dict[str, Any] = {
        "message": clean_prompt,
        "system_prompt": system,
        "format_type": format_type,
        "model": requested_model,
        "strict_model": effective_strict,
    }
    try:
        sig_params = _inspect.signature(call_local_gemma).parameters
        if "organization_id" in sig_params or any(
            p.kind == _inspect.Parameter.VAR_KEYWORD for p in sig_params.values()
        ):
            call_kwargs["organization_id"] = eff_org
    except (TypeError, ValueError):
        pass

    try:
        result = await call_local_gemma(**call_kwargs)
        response_text = str(result.get("response", ""))
        selected_model = str(
            result.get("selected_model")
            or resolved_model
            or requested_model
            or ""
        )
        raw_actual = result.get("actual_model") if "actual_model" in result else None
        actual_model = (
            raw_actual.strip()
            if isinstance(raw_actual, str) and raw_actual.strip()
            else None
        )
        actual_model_verified = (
            bool(result.get("actual_model_verified"))
            if "actual_model_verified" in result
            else (actual_model is not None)
        )
        model_used = str(
            result.get("model_used")
            or actual_model
            or selected_model
            or ""
        )
        did_fallback = bool(
            result.get("fallback")
            if "fallback" in result
            else (not effective_strict and resolved_model and selected_model and selected_model != resolved_model)
        )
        fallback_from = result.get("fallback_from") if did_fallback else None
        fallback_reason = result.get("fallback_reason") if did_fallback else None

        usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
        # Prefer provider usage metadata when available; conservative word fallback otherwise
        prompt_tokens = int(usage.get("prompt_tokens") or 0) or (len(clean_prompt.split()) + len(system.split()))
        completion_tokens = int(usage.get("completion_tokens") or 0) or len(response_text.split())
        latency_ms = (time.time() - start_time) * 1000

        # [PHASE 1] Tracing Execution
        tracer.log_trace(
            agent_name="NexusRouter",
            model=model_used,
            system_prompt=system,
            user_prompt=clean_prompt,
            response=response_text,
            latency_ms=latency_ms,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            guardrail_flagged=False,
            model_requested=requested_model,
            model_resolved=resolved_model,
            model_selected=selected_model,
            actual_model=actual_model,
            actual_model_verified=actual_model_verified,
            fallback=did_fallback,
            fallback_from=fallback_from,
            fallback_reason=fallback_reason,
        )
        try:
            tracer.log_model_call({
                "event": "generate_ai_response",
                "model_requested": requested_model,
                "model_resolved": resolved_model,
                "model_selected": selected_model,
                "actual_model": actual_model,
                "actual_model_verified": actual_model_verified,
                "model_used": model_used,
                "fallback": did_fallback,
                "fallback_from": fallback_from,
                "fallback_reason": fallback_reason,
                "strict_model": effective_strict,
                "status": "ok",
                "latency_ms": round(latency_ms, 1),
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
            })
        except Exception:
            pass

        return response_text
    except Exception as e:
        latency_ms = (time.time() - start_time) * 1000
        from app.core import vault
        safe_err = vault.redact_secrets(str(e))
        try:
            tracer.log_model_call({
                "event": "generate_ai_response",
                "model_requested": requested_model,
                "model_resolved": resolved_model,
                "model_selected": None,
                "actual_model": None,
                "actual_model_verified": False,
                "model_used": None,
                "fallback": False,
                "strict_model": effective_strict,
                "status": "error",
                "latency_ms": round(latency_ms, 1),
                "provider_error": safe_err[:300],
            })
        except Exception:
            pass
        from app.services.provider_router import is_fail_closed_routing_error

        logger.error(f"AI Generation Failed: {safe_err}")
        if effective_strict or raise_on_error or is_fail_closed_routing_error(e):
            raise
        return f'{{"error": "AI Engine Failure: {safe_err}"}}'


async def generate_validated(
    model: str,
    prompt: str,
    response_model: Type[T],
    system: str = "",
    max_retries: int = 1,
    strict_model: Optional[bool] = None,
) -> T:
    import traceback
    if model == "glm-5.1:cloud":
        print(f"[TRACE] generate_validated called with glm-5.1:cloud from:")
        traceback.print_stack()
    """
    Generate a validated AI response using Instructor + LiteLLM.
    Routes through the authoritative ProviderRouter with tenant-isolated
    cooldowns/health and structured telemetry.
    """
    import time as _time
    import uuid as _uuid
    import litellm
    import instructor
    import inspect
    from app.nexus.benchmark import is_benchmark_mode
    from app.services.provider_router import (
        ProviderRouter,
        get_router,
        resolve_effective_org_id,
        classify_failure_detail,
        extract_provider_metadata,
        POLICY_DENIED,
        APPLICATION_ERROR,
        SCOPE_NONE,
    )

    _req_id = _uuid.uuid4().hex[:12]
    effective_strict = is_benchmark_mode() if strict_model is None else bool(strict_model)
    active_org_id = resolve_effective_org_id()
    router = get_router()

    fallback_cands: list[str] = []
    if config.HEXSTRIKE_PRIMARY_MODEL:
        fallback_cands.append(config.HEXSTRIKE_PRIMARY_MODEL)
    if config.HEXSTRIKE_FALLBACK_MODEL and config.HEXSTRIKE_FALLBACK_MODEL not in fallback_cands:
        fallback_cands.append(config.HEXSTRIKE_FALLBACK_MODEL)

    def _load_candidates(org_id: Optional[str]) -> list[str]:
        from app.services.local_gemma_agent import get_candidate_models
        cands = list(get_candidate_models(organization_id=org_id))
        for fc in fallback_cands:
            if fc and fc not in cands:
                cands.append(fc)
        return [c for c in cands if c]

    _supports_plan_route = isinstance(router, ProviderRouter) or (
        hasattr(router, "plan_route")
        and inspect.iscoroutinefunction(getattr(router, "plan_route", None))
    )
    if _supports_plan_route:
        route_decision = await router.plan_route(
            requested_model=model,
            strict_model=effective_strict,
            organization_id=active_org_id,
            candidate_loader=_load_candidates,
            fallback_candidates=fallback_cands,
        )
        resolved_target = route_decision.resolved_model
        model_queue = list(route_decision.model_queue)
        intended_primary = route_decision.intended_primary
        pre_demoted_from = route_decision.pre_demoted_from
    else:
        resolved_target = resolve_model_name(model, strict=effective_strict)
        if effective_strict:
            if not resolved_target:
                raise ValueError(
                    "strict_model=True requires an explicit model name or configured HEXSTRIKE_PRIMARY_MODEL."
                )
            model_queue = [resolved_target]
            intended_primary = resolved_target
            pre_demoted_from = None
        else:
            raw_q: list[str] = []
            if resolved_target:
                raw_q.append(resolved_target)
            for fc in _load_candidates(active_org_id):
                if fc not in raw_q:
                    raw_q.append(fc)
            model_queue = _queue_with_cooldowns(raw_q, organization_id=active_org_id)
            intended_primary = model_queue[0] if model_queue else None
            pre_demoted_from = None

    def _log(**fields):
        try:
            tracer.log_model_call({"request_id": _req_id,
                                   "model_requested": model,
                                   "model_resolved": resolved_target,
                                   "intended_primary": intended_primary,
                                   "response_model": getattr(response_model, "__name__", ""),
                                   **fields})
        except Exception:
            pass

    client = instructor.from_litellm(
        litellm.acompletion,
        mode=instructor.Mode.MD_JSON,
    )

    import inspect
    _in_cd_accepts_org = "organization_id" in inspect.signature(router.in_cooldown).parameters

    def _is_cooling(m: str) -> bool:
        return (
            router.in_cooldown(m, organization_id=active_org_id)
            if _in_cd_accepts_org
            else router.in_cooldown(m)
        )

    last_error = None
    abort_fail_closed = False
    cooldown_skips: list[str] = []
    failed_attempts: list[tuple[str, str]] = []

    def _compute_fallback(selected_model_name: str) -> tuple[bool, Optional[str], Optional[str]]:
        if effective_strict:
            return False, None, None
        did_fb = bool(
            (intended_primary and selected_model_name != intended_primary)
            or cooldown_skips
            or failed_attempts
            or pre_demoted_from
        )
        if not did_fb:
            return False, None, None
        if cooldown_skips and cooldown_skips[0] == intended_primary:
            return True, cooldown_skips[0], "cooldown"
        if failed_attempts:
            return True, failed_attempts[0][0], failed_attempts[0][1]
        if cooldown_skips:
            return True, cooldown_skips[0], "cooldown"
        if pre_demoted_from:
            return True, pre_demoted_from, "cooldown"
        return True, intended_primary, "failover"

    for current_model in model_queue:
        if _is_cooling(current_model):
            if effective_strict:
                raise RuntimeError(
                    f"Requested strict model '{current_model}' is currently in cooldown."
                )
            if any(not _is_cooling(m) for m in model_queue):
                cooldown_skips.append(current_model)
                continue
        attempts_to_try = max_retries + 1
        for attempt in range(attempts_to_try):
            t0 = _time.time()
            from app.core import vault
            from app.core.tenant_context import get_current_tenant_context
            prov = vault.get_provider_for_model(current_model)
            _active_ctx = get_current_tenant_context()
            api_key = (
                vault.get_runtime_credential(
                    prov,
                    organization_id=_active_ctx.organization_id,
                    user=f"user:{_active_ctx.user_id}" if _active_ctx.user_id is not None else "system",
                )
                if (prov and _active_ctx is not None and _active_ctx.is_valid and _active_ctx.organization_id)
                else None
            )
            has_tenant_cred = bool(api_key)
            try:
                call_kwargs = {
                    "model": current_model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": prompt},
                    ],
                    "response_model": response_model,
                    "max_retries": 0,
                    "request_timeout": config.AI_COMPLETION_TIMEOUT,
                }
                if api_key:
                    call_kwargs["api_key"] = api_key
                result, raw = await client.chat.completions.create_with_completion(**call_kwargs)
                _latency_ms = (_time.time() - t0) * 1000.0
                raw_reported = getattr(raw, "model", None)
                actual_model = (
                    raw_reported.strip()
                    if isinstance(raw_reported, str) and raw_reported.strip()
                    else None
                )
                actual_model_verified = actual_model is not None
                model_used = actual_model or current_model
                usage = getattr(raw, "usage", None)
                _p_tokens = getattr(usage, "prompt_tokens", None) if usage else None
                _c_tokens = getattr(usage, "completion_tokens", None) if usage else None
                _r_tokens = 0
                if usage:
                    _cd = getattr(usage, "completion_tokens_details", None)
                    if _cd:
                        _r_tokens = getattr(_cd, "reasoning_tokens", 0) or 0
                try:
                    await router.record_success(
                        current_model,
                        _latency_ms / 1000.0,
                        organization_id=active_org_id,
                    )
                except TypeError:
                    await router.record_success(current_model, _latency_ms / 1000.0)
                except Exception:
                    pass
                try:
                    from app.nexus.token_tracker import token_tracker
                    token_tracker.record_call(
                        model=model_used,
                        prompt_tokens=_p_tokens or 0,
                        completion_tokens=_c_tokens or 0,
                        reasoning_tokens=_r_tokens,
                        operation="planning",
                        latency_ms=_latency_ms,
                    )
                except Exception:
                    pass
                _fb, _fb_from, _fb_reason = _compute_fallback(current_model)
                _log(model_selected=current_model,
                     actual_model=actual_model,
                     actual_model_verified=actual_model_verified,
                     model_used=model_used,
                     fallback=_fb,
                     fallback_from=_fb_from,
                     fallback_reason=_fb_reason,
                     attempt=attempt + 1,
                     status="ok",
                     latency_ms=round(_latency_ms, 1),
                     prompt_tokens=_p_tokens,
                     completion_tokens=_c_tokens)
                return result
            except Exception as e:
                safe_err = vault.redact_secrets(str(e))
                err_str = safe_err.lower()
                _latency_ms = (_time.time() - t0) * 1000.0
                provider_meta = extract_provider_metadata(e)
                detail = classify_failure_detail(
                    safe_err,
                    organization_id=active_org_id,
                    has_tenant_credential=has_tenant_cred,
                    provider_metadata=provider_meta,
                    exc=e,
                )
                category = detail.category
                rate_limited = category == "rate_limit"
                _fb, _fb_from, _fb_reason = _compute_fallback(current_model)
                _log(model_selected=current_model,
                     actual_model=None,
                     actual_model_verified=False,
                     model_used=current_model,
                     fallback=_fb,
                     fallback_from=_fb_from,
                     fallback_reason=_fb_reason,
                     attempt=attempt + 1,
                     status="error",
                     latency_ms=round(_latency_ms, 1),
                     provider_error=safe_err[:300],
                     failure_category=category,
                     failure_scope=detail.scope,
                     rate_limit_event=rate_limited)

                if category in (POLICY_DENIED, APPLICATION_ERROR):
                    last_error = e
                    abort_fail_closed = True
                    break

                # Transient 503 / ServiceUnavailable / ResourceExhausted exponential backoff
                is_transient = any(t in err_str for t in (
                    "503", "service unavailable", "serviceunavailable",
                    "resource exhausted", "overloaded", "temporarily unavailable"
                ))
                if is_transient:
                    if attempt < attempts_to_try - 1:
                        backoff_delay = min(8.0, 1.0 * (2 ** attempt))
                        logger.warning(
                            f"Transient provider error ({current_model}) on attempt {attempt + 1}: {safe_err}. Retrying in {backoff_delay}s..."
                        )
                        import asyncio as _asyncio
                        await _asyncio.sleep(backoff_delay)
                        continue
                    else:
                        failed_attempts.append((current_model, category))
                        blacklist_model(
                            current_model,
                            error=safe_err,
                            organization_id=active_org_id,
                            has_tenant_credential=has_tenant_cred,
                            provider_metadata=provider_meta,
                            exc=e,
                        )
                        last_error = ProviderTemporaryFailure(f"Transient provider failure exhausted retries: {safe_err}")
                        break

                if detail.degrades_health and detail.scope != SCOPE_NONE and category in (
                    "connection", "rate_limit", "auth", "credits", "unavailable", "timeout", "other"
                ):
                    failed_attempts.append((current_model, category))
                    blacklist_model(
                        current_model,
                        error=safe_err,
                        organization_id=active_org_id,
                        has_tenant_credential=has_tenant_cred,
                        provider_metadata=provider_meta,
                        exc=e,
                    )
                    last_error = e
                    break
                last_error = e
                logger.warning(f"Validation ({current_model}) attempt {attempt + 1} failed: {safe_err}")
                if attempt < max_retries:
                    correction_prompt = (
                        f"Your previous response was rejected because: {safe_err}\n\n"
                        f"Original request: {prompt}\n\n"
                        f"Please provide a corrected response that matches the required format."
                    )
                    prompt = correction_prompt
                    continue
                failed_attempts.append((current_model, category))
            finally:
                del api_key
        if abort_fail_closed or effective_strict:
            break
        logger.warning(f"All attempts failed for model {current_model}, trying next...")

    if isinstance(last_error, ProviderTemporaryFailure):
        raise last_error
    raise last_error or ValueError("All models in validation queue failed")

def score_complexity(task: str) -> int:
    return _patterns_complexity(task)

def get_tactical_recommendations(goal: str) -> Dict[str, Any]:
    result = _patterns_tactical(goal)
    return {
        "tools": result.get("tools", []),
        "strategy": result.get("strategy", "standard"),
        "priority_targets": [],
    }

def optional_strict_kwargs(fn: Any, strict_model: Optional[bool]) -> Dict[str, Any]:
    """Forward strict_model only when True/explicit and supported by fn's signature."""
    if not strict_model:
        return {}
    import inspect as _inspect
    try:
        params = _inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return {}
    if "strict_model" in params or any(
        p.kind == _inspect.Parameter.VAR_KEYWORD for p in params.values()
    ):
        return {"strict_model": bool(strict_model)}
    return {}


def route_task(task_description: str, *, strict_model: Optional[bool] = None) -> ModelDecision:
    """Decides whether to use E2B or E4B based on complexity (strict mode keeps primary)."""
    from app.nexus.benchmark import is_benchmark_mode
    score = score_complexity(task_description)
    effective_strict = is_benchmark_mode() if strict_model is None else bool(strict_model)
    if effective_strict:
        return ModelDecision(
            model="e4b",
            reason="Benchmark strict mode preserves primary model",
            complexity_score=score,
        )

    if score >= config.NEXUS_COMPLEXITY_THRESHOLD:
        return ModelDecision(model="e4b", reason="High complexity features detected", complexity_score=score)
    else:
        return ModelDecision(model="e2b", reason="Task is reflexive and simple", complexity_score=score)


def get_model_name(decision: str, *, strict_model: Optional[bool] = None) -> str:
    from app.nexus.benchmark import is_benchmark_mode
    effective_strict = is_benchmark_mode() if strict_model is None else bool(strict_model)
    if effective_strict and (decision or "").strip().lower() in (
        "e2b", "e4b", "aegiscore", "aegiscore-core", "default", ""
    ):
        primary = (getattr(config, "HEXSTRIKE_PRIMARY_MODEL", "") or "").strip()
        if not primary:
            raise ValueError(
                "strict_model=True requires an explicit model name or configured HEXSTRIKE_PRIMARY_MODEL."
            )
        return primary
    return resolve_model_name(decision, strict=effective_strict) or config.HEXSTRIKE_PRIMARY_MODEL
