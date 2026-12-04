"""
P4-D1 / AEG-MODEL-02 — Authoritative Provider/Model Routing, Health & Cooldown Engine.

Selects eligible LLMs using explicit model priority, tenant credential scope,
tenant-isolated health/cooldown tracking, and shared global provider health.
It has ZERO authority over tool execution — it chooses the LLM only.

Design rules:
- Failure scopes:
  - ``"tenant"``: invalid/revoked tenant credentials, org quota/billing (402),
    tenant or ambiguous 429 rate limits, and unknown/ambiguous failures.
    Tracked strictly per ``(organization_id, model)`` so one tenant cannot
    globally poison another tenant.
  - ``"global"``: genuine provider outages (500/502/503/504), service
    unavailability, model_not_found (404), connection/DNS errors, timeouts, or
    explicitly verified provider-wide throttling.
  - ``"none"``: policy-denied actions (``policy_denied``, ``tool_policy_denied``,
    ``gate_denied``). Never degrades provider health or creates cooldowns.
- select_models(): eligible (not in global or tenant cooldown) models first,
  ordered by measured latency/success for the active tenant view + global
  history; in-cooldown models retained at the tail as a last-resort fallback.
- plan_route(): single authoritative route planner shared by call_litellm(),
  nexus.router.generate_validated(), and planner initialization.
"""
from __future__ import annotations

import logging
import math
import re
import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

# Wall-clock captured at import: cooldown/health bookkeeping is real-time and
# must NOT be affected by tests that fake `time.time` for mission-budget
# simulation (they patch the shared time module attribute).
from time import time as _wall_time

from app.core import config

logger = logging.getLogger(__name__)

# ── Stable failure categories (stored in mission state / logs) ──
RATE_LIMIT = "rate_limit"            # 429
CREDITS = "credits"                  # 402 / billing / insufficient balance
MODEL_UNAVAILABLE = "unavailable"    # 404 / model-not-found / not enabled
OUTAGE = "outage"                    # 500/502/503/504 / provider service outage
CONNECTION = "connection"
TIMEOUT = "timeout"
STRUCTURED_OUTPUT = "structured_output"
APPLICATION_ERROR = "application_error"
AUTH = "auth"                        # 401 / 403 / invalid or revoked API key
POLICY_DENIED = "policy_denied"      # gate/policy denial — must not degrade health
OTHER = "other"

_CATEGORIES = (
    RATE_LIMIT, CREDITS, MODEL_UNAVAILABLE, OUTAGE, CONNECTION, TIMEOUT,
    STRUCTURED_OUTPUT, APPLICATION_ERROR, AUTH, POLICY_DENIED, OTHER,
)

# ── Failure scopes ──
SCOPE_TENANT = "tenant"
SCOPE_GLOBAL = "global"
SCOPE_NONE = "none"

UNSCOPED_TENANT = "__unscoped__"

# Base cooldown (seconds) per category; escalates with consecutive failures
# (×2^min(consec-1,4)) and is capped — no permanent blacklist.
_COOLDOWN_BASE = {
    RATE_LIMIT: 60.0,
    CREDITS: 600.0,
    MODEL_UNAVAILABLE: 1800.0,
    OUTAGE: 60.0,
    CONNECTION: 30.0,
    TIMEOUT: 45.0,
    STRUCTURED_OUTPUT: 20.0,
    AUTH: 600.0,
    OTHER: 15.0,
}
_COOLDOWN_CAP = 3600.0
_ESCALATION_CAP = 4


@dataclass(frozen=True)
class FailureClassification:
    category: str
    scope: str
    degrades_health: bool = True


def _normalize_org_bucket(organization_id: Optional[str]) -> str:
    clean = (str(organization_id).strip() if organization_id is not None else "")
    return clean or UNSCOPED_TENANT


def resolve_effective_org_id(organization_id: Optional[str] = None) -> Optional[str]:
    """Return explicit or active TenantContext organization_id; fail closed on mismatch."""
    explicit = (str(organization_id).strip() if organization_id is not None else "") or None
    from app.core.tenant_context import get_current_tenant_context

    ctx = get_current_tenant_context()

    active = (
        str(ctx.organization_id).strip()
        if (
            ctx is not None
            and ctx.is_valid
            and ctx.organization_id
            and str(ctx.organization_id).strip()
        )
        else None
    )
    if explicit is not None and active is not None and explicit != active:
        raise ValueError(
            f"Cross-tenant mismatch: explicit organization_id ({explicit}) "
            f"does not match active TenantContext organization ({active})"
        )
    return explicit or active


def resolve_model_alias(
    model: Optional[str],
    *,
    strict: bool = False,
) -> Optional[str]:
    """Single canonical alias resolver shared across switchboard and NEXUS router."""
    primary = (getattr(config, "HEXSTRIKE_PRIMARY_MODEL", "") or "").strip() or None
    raw = (model or "").strip()
    if not raw:
        return primary if strict else None
    low = raw.lower()
    if low in ("aegiscore", "aegiscore-core", "default"):
        return primary if strict else None
    if low == "e2b":
        fast = (getattr(config, "HEXSTRIKE_FAST_MODEL", "") or "").strip()
        return fast or primary
    if low == "e4b":
        return primary
    return raw


_CREDENTIAL_MISSING_RE = re.compile(
    r"\b(?:api[_\s-]?key|apikey|secret|credential(?:s)?|"
    r"auth(?:entication)?[_\s-]?token|access[_\s-]?token|bearer[_\s-]?token|"
    r"vault[_\s-]?(?:secret|key|credential))\b"
    r"[^.!?:;\n]{0,80}?"
    r"\b(?:was\s+not\s+found|could\s+not\s+be\s+found|cannot\s+be\s+found|"
    r"is\s+not\s+found|not\s+found|missing|not\s+configured|unset)\b",
    re.IGNORECASE,
)


def classify_failure(error: str, *, exc: Optional[BaseException] = None) -> str:
    """Classify an exception/error string into a stable failure category."""
    if exc is not None:
        exc_name = type(exc).__name__.lower()
        exc_mod = (getattr(type(exc), "__module__", "") or "").lower()
        if "jsondecodeerror" in exc_name or (
            "validationerror" in exc_name and ("pydantic" in exc_mod or "instructor" in exc_mod)
        ):
            return STRUCTURED_OUTPUT

    err = (error or "").lower()
    if any(k in err for k in (
            "policy_denied", "tool_policy_denied", "gate_denied",
            "gatedenied", "exec_gate", "scope_denied", "policy blocked",
            "policy denied")):
        return POLICY_DENIED
    if any(k in err for k in (
            "application validation", "internal application validation",
            "internal validation error", "app validation error")):
        return APPLICATION_ERROR
    if _CREDENTIAL_MISSING_RE.search(err) or any(k in err for k in (
            "401", "unauthorized", "invalid api key", "invalid_api_key",
            "incorrect api key", "api key not valid", "api_key_invalid",
            "api key not found", "api_key not found", "apikey not found",
            "secret not found", "credential not found", "credentials not found",
            "token not found", "missing api key", "missing credential",
            "no api key", "revoked", "authenticationerror",
            "authentication failed", "auth failed", "403",
            "permissiondenied", "permission denied")):
        return AUTH
    if any(k in err for k in (
            "402", "insufficient balance", "requires more credits", "no credits",
            "payment required", "insufficient_quota", "billing")):
        return CREDITS
    if any(k in err for k in (
            "429", "rate limit", "rate_limit", "too many requests",
            "quota exceeded", "resource exhausted", "temporarily rate-limited")):
        return RATE_LIMIT
    if any(k in err for k in (
            "response_format is not supported", "response_format not supported",
            "json mode is not supported", "json mode not supported",
            "json_object is not supported", "structured outputs not supported",
            "structured output is not supported", "does not support response_format",
            "does not support json", "unsupported response_format")):
        return MODEL_UNAVAILABLE
    if any(k in err for k in (
            "404", "not found", "model_not_found", "model not found",
            "does not exist", "unknown model", "model unavailable",
            "model is unavailable")):
        return MODEL_UNAVAILABLE
    if any(k in err for k in (
            "500", "502", "503", "504", "service unavailable", "serviceunavailable",
            "temporarily unavailable", "bad gateway", "internal server error",
            "provider outage", "upstream outage", "outage", "overloaded")):
        return OUTAGE
    if any(k in err for k in (
            "cannot connect", "connection refused", "econnrefused",
            "name or service not known", "connection error",
            "apiconnectionerror")):
        return CONNECTION
    if any(k in err for k in (
            "timeout", "timed out", "read timeout", "connect timeout",
            "request timed out")):
        return TIMEOUT
    if any(k in err for k in (
            "pydantic", "validationerror", "validation error for ",
            "jsondecodeerror", "json decode", "failed to parse json",
            "failed to parse response", "invalid json", "expecting value",
            "unterminated string", "response validation", "md_json",
            "output parser")):
        return STRUCTURED_OUTPUT
    return OTHER


def _is_json_capability_error(err_lower: str) -> bool:
    return any(k in err_lower for k in (
        "response_format",
        "json_object",
        "json mode",
        "structured output",
        "structured outputs",
    ))


def _is_valid_finite_timestamp(value: Any) -> bool:
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def extract_provider_metadata(exc: Optional[BaseException]) -> Optional[Dict[str, Any]]:
    """Extract only reliable non-secret metadata fields from an actual exception/response."""
    if exc is None:
        return None
    meta: Dict[str, Any] = {}
    raw_meta = getattr(exc, "provider_metadata", None)
    if isinstance(raw_meta, dict):
        for k in (
            "scope",
            "rate_limit_scope",
            "error_scope",
            "capability_scope",
            "endpoint_scope",
            "verified_global",
            "global_capability_unsupported",
            "tenant_endpoint",
            "custom_api_base",
            "has_custom_endpoint",
            "api_version",
            "deployment",
            "azure_deployment",
            "llm_provider",
            "provider",
        ):
            if k in raw_meta and raw_meta[k] is not None:
                if k == "azure_deployment":
                    meta.setdefault("deployment", raw_meta[k])
                else:
                    meta[k] = raw_meta[k]
        if raw_meta.get("api_base") or raw_meta.get("base_url") or raw_meta.get("endpoint"):
            meta["has_custom_endpoint"] = True

    headers = getattr(exc, "headers", None)
    if headers is None:
        resp = getattr(exc, "response", None)
        headers = getattr(resp, "headers", None) if resp is not None else None
    if hasattr(headers, "get"):
        for hk in ("x-ratelimit-scope", "x-rate-limit-scope", "x-aegiscore-failure-scope"):
            hv = headers.get(hk)
            if hv:
                if "rate_limit_scope" not in meta:
                    meta["rate_limit_scope"] = str(hv)
                    meta["rate_limit_scope_from_header"] = True
                break
        cap_hdr = headers.get("x-aegiscore-capability-scope")
        if cap_hdr:
            meta["capability_scope"] = str(cap_hdr)
        ep_hdr = headers.get("x-aegiscore-endpoint-scope")
        if ep_hdr:
            meta["endpoint_scope"] = str(ep_hdr)

    for attr, dest in (
        ("llm_provider", "llm_provider"),
        ("api_version", "api_version"),
        ("deployment", "deployment"),
        ("azure_deployment", "deployment"),
    ):
        val = getattr(exc, attr, None)
        if isinstance(val, str) and val.strip():
            meta[dest] = val.strip()

    for attr in ("api_base", "base_url", "endpoint"):
        val = getattr(exc, attr, None)
        if isinstance(val, str) and val.strip():
            meta["has_custom_endpoint"] = True
            break

    status_code = getattr(exc, "status_code", None)
    if isinstance(status_code, int) and not isinstance(status_code, bool):
        meta["status_code"] = status_code

    return meta or None


def is_fail_closed_routing_error(exc: BaseException) -> bool:
    """True when an exception is a fail-closed tenant/strict-model security error."""
    msg = str(exc or "").lower()
    if isinstance(exc, ValueError) and (
        "cross-tenant mismatch" in msg
        or "tenant_context_required" in msg
        or "strict_model=true" in msg
    ):
        return True
    if isinstance(exc, RuntimeError) and (
        "currently in cooldown" in msg
        or "authoritative providerrouter" in msg
        or "returned no eligible model" in msg
    ):
        return True
    return False


_ENDPOINT_TENANT_CUES = (
    "api_version", "api-version", "api version", "endpoint",
    "api_base", "base_url", "deployment", "custom endpoint",
    "your org", "your account", "organization", "tenant", "byok",
    "localhost", "127.0.0.1",
)


def _has_tenant_or_endpoint_scope(
    meta: Dict[str, Any],
    err_lower: str,
    *,
    explicit_scope: str,
    endpoint_scope: str,
) -> bool:
    """Return True when exception metadata or text indicates a tenant-specific endpoint or deployment."""
    return (
        explicit_scope == SCOPE_TENANT
        or endpoint_scope in (
            "tenant", "endpoint", "deployment", "api_version",
            "byok", "account", "org", "organization",
        )
        or bool(meta.get("has_custom_endpoint"))
        or bool(meta.get("custom_api_base"))
        or bool(meta.get("tenant_endpoint"))
        or bool(meta.get("api_version"))
        or bool(meta.get("deployment"))
        or any(c in err_lower for c in _ENDPOINT_TENANT_CUES)
    )


def classify_failure_detail(
    error: str,
    *,
    organization_id: Optional[str] = None,
    has_tenant_credential: Optional[bool] = None,
    provider_metadata: Optional[Dict[str, Any]] = None,
    exc: Optional[BaseException] = None,
) -> FailureClassification:
    """Classify both stable failure category and isolation scope (tenant/global/none).

    Ambiguous 401/403/402/429, endpoint/capability mismatches, and unknown errors
    default to non-global handling so a single organization's bad key, billing
    limit, BYOK endpoint, API version, or quota exhaustion cannot poison shared
    global provider health for other organizations.
    """
    category = classify_failure(error, exc=exc)
    if category in (POLICY_DENIED, APPLICATION_ERROR):
        return FailureClassification(
            category=category,
            scope=SCOPE_NONE,
            degrades_health=False,
        )

    if category == AUTH:
        # Credential/auth failures are strictly tenant-scoped regardless of metadata.
        return FailureClassification(category=AUTH, scope=SCOPE_TENANT)

    meta = dict(provider_metadata) if isinstance(provider_metadata, dict) else {}
    if exc is not None:
        extracted = extract_provider_metadata(exc)
        if extracted:
            for k, v in extracted.items():
                meta.setdefault(k, v)

    explicit_scope = str(meta.get("scope", "") or "").strip().lower()
    rate_scope = str(meta.get("rate_limit_scope", "") or "").strip().lower()
    cap_scope = str(meta.get("capability_scope", "") or "").strip().lower()
    endpoint_scope = str(meta.get("endpoint_scope", "") or "").strip().lower()
    err = (error or "").lower()

    if explicit_scope == SCOPE_NONE:
        return FailureClassification(category=category, scope=SCOPE_NONE, degrades_health=False)
    if explicit_scope == SCOPE_TENANT:
        return FailureClassification(category=category, scope=SCOPE_TENANT)

    if category == CREDITS:
        if explicit_scope == SCOPE_GLOBAL and not has_tenant_credential:
            return FailureClassification(category=CREDITS, scope=SCOPE_GLOBAL)
        return FailureClassification(category=CREDITS, scope=SCOPE_TENANT)

    has_endpoint_or_tenant = _has_tenant_or_endpoint_scope(
        meta,
        err,
        explicit_scope=explicit_scope,
        endpoint_scope=endpoint_scope,
    )

    if category == RATE_LIMIT:
        if rate_scope in ("tenant", "organization", "org", "key", "account", "user"):
            return FailureClassification(category=RATE_LIMIT, scope=SCOPE_TENANT)
        tenant_cues = (
            "quota", "your account", "your key", "api key", "organization",
            "per-org", "per-tenant", "plan limit", "billing", "insufficient",
        )
        global_cues = (
            "global rate limit", "provider-wide rate limit", "provider capacity",
            "upstream capacity", "system overloaded", "cluster capacity",
            "all backends busy", "provider rate limit",
        )
        if has_endpoint_or_tenant or has_tenant_credential or any(c in err for c in tenant_cues):
            return FailureClassification(category=RATE_LIMIT, scope=SCOPE_TENANT)
        header_only_global = bool(meta.get("rate_limit_scope_from_header")) and explicit_scope != SCOPE_GLOBAL and meta.get("verified_global") is not True
        if explicit_scope == SCOPE_GLOBAL or meta.get("verified_global") is True:
            return FailureClassification(category=RATE_LIMIT, scope=SCOPE_GLOBAL)
        if rate_scope in ("global", "provider", "cluster", "infrastructure") and not header_only_global:
            return FailureClassification(category=RATE_LIMIT, scope=SCOPE_GLOBAL)
        if any(c in err for c in global_cues):
            return FailureClassification(category=RATE_LIMIT, scope=SCOPE_GLOBAL)
        # Bare/ambiguous 429 or uncorroborated HTTP header defaults to tenant scope.
        return FailureClassification(category=RATE_LIMIT, scope=SCOPE_TENANT)

    if category in (OUTAGE, CONNECTION, TIMEOUT):
        if has_endpoint_or_tenant:
            return FailureClassification(category=category, scope=SCOPE_TENANT)
        if has_tenant_credential and not (explicit_scope == SCOPE_GLOBAL or meta.get("verified_global") is True):
            return FailureClassification(category=category, scope=SCOPE_TENANT)

        status_code = meta.get("status_code")
        verified_global = (
            explicit_scope == SCOPE_GLOBAL
            or meta.get("verified_global") is True
            or status_code in (500, 502, 503, 504)
            or bool(re.search(r"\b(?:500|502|503|504)\b", err))
            or any(
                c in err
                for c in (
                    "bad gateway", "gateway timeout", "internal server error",
                    "upstream outage", "provider outage", "service outage",
                    "upstream unavailable", "upstream error",
                )
            )
        )
        if verified_global:
            return FailureClassification(category=category, scope=SCOPE_GLOBAL)
        return FailureClassification(category=category, scope=SCOPE_TENANT)

    if category == MODEL_UNAVAILABLE:
        tenant_cues = (
            "your account", "not enabled for", "does not have access",
            "organization", "your org", "tenant", "subscription",
            "plan", "entitlement", "byok",
        )
        endpoint_cues = (
            "api_version", "api-version", "api version", "endpoint",
            "api_base", "base_url", "deployment", "custom endpoint",
        )
        has_endpoint_scope = (
            bool(meta.get("has_custom_endpoint"))
            or bool(meta.get("custom_api_base"))
            or bool(meta.get("tenant_endpoint"))
            or bool(meta.get("api_version"))
            or bool(meta.get("deployment"))
            or endpoint_scope in ("tenant", "endpoint", "deployment", "api_version")
            or any(c in err for c in endpoint_cues)
        )
        if (
            has_tenant_credential
            or has_endpoint_scope
            or cap_scope in ("tenant", "account", "endpoint")
            or any(c in err for c in tenant_cues)
        ):
            return FailureClassification(category=MODEL_UNAVAILABLE, scope=SCOPE_TENANT)

        if _is_json_capability_error(err):
            if cap_scope in ("mode", "request"):
                return FailureClassification(
                    category=MODEL_UNAVAILABLE,
                    scope=SCOPE_NONE,
                    degrades_health=False,
                )
            verified_global = (
                meta.get("verified_global") is True
                or meta.get("global_capability_unsupported") is True
                or cap_scope in (SCOPE_GLOBAL, "provider", "model")
                or explicit_scope == SCOPE_GLOBAL
            )
            if verified_global:
                return FailureClassification(category=MODEL_UNAVAILABLE, scope=SCOPE_GLOBAL)
            # Ambiguous / mode-specific JSON rejection must not globally poison shared model health.
            return FailureClassification(category=MODEL_UNAVAILABLE, scope=SCOPE_TENANT)

        if explicit_scope in ("", SCOPE_GLOBAL):
            return FailureClassification(category=MODEL_UNAVAILABLE, scope=SCOPE_GLOBAL)
        return FailureClassification(category=MODEL_UNAVAILABLE, scope=SCOPE_TENANT)

    if category == STRUCTURED_OUTPUT:
        # Request-specific malformed JSON / Pydantic parse errors are logged and
        # handled via per-request retry/fallback without tenant or global cooldowns.
        return FailureClassification(
            category=STRUCTURED_OUTPUT,
            scope=SCOPE_NONE,
            degrades_health=False,
        )

    # Ambiguous "other" errors prefer tenant-scoped isolation unless explicitly global.
    return FailureClassification(
        category=category,
        scope=SCOPE_GLOBAL if (explicit_scope == SCOPE_GLOBAL and not has_tenant_credential) else SCOPE_TENANT,
    )


@dataclass
class ModelHealth:
    model: str
    success_count: int = 0
    failure_count: int = 0
    consecutive_failures: int = 0
    last_failure: Optional[float] = None
    last_failure_category: str = ""
    last_success: Optional[float] = None
    avg_latency: float = 0.0        # EMA of successful call latency (s)
    latency_samples: int = 0
    cooldown_until: float = 0.0     # epoch seconds; 0 = healthy
    scope: str = SCOPE_GLOBAL


@dataclass(frozen=True)
class RoutingDecision:
    requested_model: Optional[str]
    resolved_model: Optional[str]
    model_queue: List[str]
    intended_primary: Optional[str]
    strict_model: bool
    organization_id: Optional[str]
    pre_demoted_from: Optional[str] = None
    cooldown_source: Optional[str] = None
    eligible_models: Tuple[str, ...] = ()
    cooling_models: Tuple[str, ...] = ()


class ProviderRouter:
    def __init__(self) -> None:
        # Shared global provider/model health (outages, 404, infra connection/timeout).
        self._health: Dict[str, ModelHealth] = {}
        # Isolated per-organization health & cooldowns: (org_bucket, model) -> ModelHealth.
        self._tenant_health: Dict[Tuple[str, str], ModelHealth] = {}
        # threading.Lock (not asyncio.Lock): the critical sections below never
        # await, so a loop-agnostic lock is correct and works across test
        # event loops and synchronous compatibility callers.
        self._lock = threading.Lock()

    # ── test / admin API ──
    def reset(self, organization_id: Optional[str] = None) -> None:
        with self._lock:
            if organization_id is None:
                self._health.clear()
                self._tenant_health.clear()
            else:
                bucket = _normalize_org_bucket(organization_id)
                stale = [k for k in self._tenant_health if k[0] == bucket]
                for k in stale:
                    del self._tenant_health[k]

    def _get_global_health_unlocked(self, model: str) -> ModelHealth:
        h = self._health.get(model)
        if h is None:
            h = ModelHealth(model=model, scope=SCOPE_GLOBAL)
            self._health[model] = h
        return h

    def _get_tenant_health_unlocked(self, org_bucket: str, model: str) -> ModelHealth:
        key = (org_bucket, model)
        h = self._tenant_health.get(key)
        if h is None:
            h = ModelHealth(model=model, scope=SCOPE_TENANT)
            self._tenant_health[key] = h
        return h

    def get_health(
        self,
        model: str,
        *,
        organization_id: Optional[str] = None,
        scope: Optional[str] = None,
    ) -> ModelHealth:
        """Inspect health record.

        When called without organization_id or active TenantContext, returns the
        combined legacy view (global or __unscoped__ tenant record, preferring
        active failure/cooldown or the global record). When scope is explicitly
        "global" or "tenant", returns that exact record.
        """
        eff_org = resolve_effective_org_id(organization_id) if scope != SCOPE_GLOBAL else None
        org_bucket = _normalize_org_bucket(eff_org)
        with self._lock:
            if scope == SCOPE_GLOBAL:
                return self._get_global_health_unlocked(model)
            if scope == SCOPE_TENANT:
                return self._get_tenant_health_unlocked(org_bucket, model)
            t = self._tenant_health.get((org_bucket, model))
            g = self._health.get(model)
            if t is not None and g is None:
                return t
            if g is not None and t is None:
                return g
            if t is not None and g is not None:
                now = _wall_time()
                if t.cooldown_until > now and g.cooldown_until <= now:
                    return t
                if t.latency_samples > 0 and g.latency_samples == 0:
                    return t
                return g
            return self._get_global_health_unlocked(model)

    # ── recording ──
    def record_success_sync(
        self,
        model: str,
        latency: Optional[float],
        *,
        organization_id: Optional[str] = None,
    ) -> None:
        eff_org = resolve_effective_org_id(organization_id)
        org_bucket = _normalize_org_bucket(eff_org)
        now = _wall_time()
        with self._lock:
            # Recover/update tenant-scoped health when an org (or __unscoped__ tenant bucket) succeeds.
            if eff_org is not None or (org_bucket, model) in self._tenant_health:
                ht = self._get_tenant_health_unlocked(org_bucket, model)
                ht.success_count += 1
                ht.consecutive_failures = 0
                ht.last_success = now
                ht.cooldown_until = 0.0
                if latency is not None and latency >= 0:
                    n = ht.latency_samples
                    ht.avg_latency = (
                        float(latency)
                        if n == 0
                        else (ht.avg_latency * n + float(latency)) / (n + 1)
                    )
                    ht.latency_samples += 1

            # Update shared global health only for global baseline or recovering global outage/cooldown.
            # When named tenants record tenant-isolated latency, avoid leaking one tenant's latency into global unless
            # global already tracked failure/cooldown or unscoped caller ran.
            hg = self._health.get(model)
            if eff_org is None or (hg is not None and (hg.cooldown_until > 0.0 or hg.consecutive_failures > 0)):
                hg = self._get_global_health_unlocked(model)
                hg.success_count += 1
                hg.consecutive_failures = 0
                hg.last_success = now
                hg.cooldown_until = 0.0
                if latency is not None and latency >= 0 and eff_org is None:
                    n = hg.latency_samples
                    hg.avg_latency = (
                        float(latency)
                        if n == 0
                        else (hg.avg_latency * n + float(latency)) / (n + 1)
                    )
                    hg.latency_samples += 1

    async def record_success(
        self,
        model: str,
        latency: Optional[float],
        *,
        organization_id: Optional[str] = None,
    ) -> None:
        self.record_success_sync(model, latency, organization_id=organization_id)

    def record_failure_sync(
        self,
        model: str,
        error: str,
        *,
        organization_id: Optional[str] = None,
        has_tenant_credential: Optional[bool] = None,
        provider_metadata: Optional[Dict[str, Any]] = None,
        scope_override: Optional[str] = None,
        exc: Optional[BaseException] = None,
    ) -> FailureClassification:
        eff_org = resolve_effective_org_id(organization_id)
        org_bucket = _normalize_org_bucket(eff_org)
        classification = classify_failure_detail(
            error,
            organization_id=eff_org,
            has_tenant_credential=has_tenant_credential,
            provider_metadata=provider_metadata,
            exc=exc,
        )
        if scope_override in (SCOPE_TENANT, SCOPE_GLOBAL, SCOPE_NONE):
            classification = FailureClassification(
                category=classification.category,
                scope=scope_override,
                degrades_health=(scope_override != SCOPE_NONE and classification.degrades_health),
            )
        if not classification.degrades_health or classification.scope == SCOPE_NONE:
            return classification

        now = _wall_time()
        with self._lock:
            if classification.scope == SCOPE_GLOBAL:
                h = self._get_global_health_unlocked(model)
            else:
                h = self._get_tenant_health_unlocked(org_bucket, model)
            h.failure_count += 1
            h.consecutive_failures += 1
            h.last_failure = now
            h.last_failure_category = classification.category
            h.cooldown_until = now + self._cooldown_for(
                classification.category, h.consecutive_failures
            )
        return classification

    async def record_failure(
        self,
        model: str,
        error: str,
        *,
        organization_id: Optional[str] = None,
        has_tenant_credential: Optional[bool] = None,
        provider_metadata: Optional[Dict[str, Any]] = None,
        scope_override: Optional[str] = None,
        exc: Optional[BaseException] = None,
    ) -> str:
        classification = self.record_failure_sync(
            model,
            error,
            organization_id=organization_id,
            has_tenant_credential=has_tenant_credential,
            provider_metadata=provider_metadata,
            scope_override=scope_override,
            exc=exc,
        )
        return classification.category

    # ── selection ──
    def _cooldown_state_unlocked(
        self,
        model: str,
        org_bucket: str,
        now: float,
    ) -> Tuple[bool, float, Optional[str]]:
        hg = self._health.get(model)
        ht = self._tenant_health.get((org_bucket, model))
        g_until = hg.cooldown_until if (hg and hg.cooldown_until > now) else 0.0
        t_until = ht.cooldown_until if (ht and ht.cooldown_until > now) else 0.0
        if g_until == 0.0 and t_until == 0.0:
            return False, 0.0, None
        if t_until >= g_until:
            return True, t_until, SCOPE_TENANT
        return True, g_until, SCOPE_GLOBAL

    def cooldown_info(
        self,
        model: str,
        *,
        organization_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str], float]:
        """Return (is_cooling, cooldown_scope, cooldown_until_epoch)."""
        eff_org = resolve_effective_org_id(organization_id)
        org_bucket = _normalize_org_bucket(eff_org)
        now = _wall_time()
        with self._lock:
            cooling, until, src = self._cooldown_state_unlocked(model, org_bucket, now)
            return cooling, src, until

    def in_cooldown(
        self,
        model: str,
        *,
        organization_id: Optional[str] = None,
    ) -> bool:
        eff_org = resolve_effective_org_id(organization_id)
        org_bucket = _normalize_org_bucket(eff_org)
        now = _wall_time()
        with self._lock:
            cooling, _, _ = self._cooldown_state_unlocked(model, org_bucket, now)
            return cooling

    def _effective_metrics_unlocked(
        self,
        model: str,
        org_bucket: str,
    ) -> Tuple[Optional[float], int, int]:
        """Return (avg_latency_or_none, success_count, failure_count) isolated to org + global."""
        hg = self._health.get(model)
        ht = self._tenant_health.get((org_bucket, model))
        succ = (hg.success_count if hg else 0) + (ht.success_count if ht else 0)
        fail = (hg.failure_count if hg else 0) + (ht.failure_count if ht else 0)
        if ht is not None and ht.latency_samples > 0:
            return ht.avg_latency, succ, fail
        if hg is not None and hg.latency_samples > 0:
            return hg.avg_latency, succ, fail
        return None, succ, fail

    def _estimate_latency_unlocked(self, model: str, org_bucket: str) -> float:
        """Measured latency for known models (org-isolated + global); unknown models get median (default 10s)."""
        lat, _, _ = self._effective_metrics_unlocked(model, org_bucket)
        if lat is not None:
            return lat
        known: List[float] = []
        for (b, _m), h in self._tenant_health.items():
            if b == org_bucket and h.latency_samples > 0:
                known.append(h.avg_latency)
        for h in self._health.values():
            if h.latency_samples > 0:
                known.append(h.avg_latency)
        if not known:
            return 10.0
        known_sorted = sorted(known)
        return known_sorted[len(known_sorted) // 2]

    def _rank_key_unlocked(self, model: str, index: int, org_bucket: str) -> Tuple[float, float, int]:
        """Lower sorts first: estimated latency, negative success rate, candidate index tie-breaker."""
        _, succ, fail = self._effective_metrics_unlocked(model, org_bucket)
        total = succ + fail
        success_rate = (succ / total) if total > 0 else 0.0
        return (self._estimate_latency_unlocked(model, org_bucket), -success_rate, index)

    def _select_models_unlocked(
        self,
        candidates: List[str],
        org_bucket: str,
        now: float,
    ) -> Tuple[List[str], List[str], List[str]]:
        eligible: List[str] = []
        cooling: List[Tuple[str, float]] = []
        index: Dict[str, int] = {m: i for i, m in enumerate(candidates)}
        for m in candidates:
            is_cool, until, _ = self._cooldown_state_unlocked(m, org_bucket, now)
            if is_cool:
                cooling.append((m, until))
            else:
                eligible.append(m)
        eligible.sort(key=lambda m: self._rank_key_unlocked(m, index.get(m, 0), org_bucket))
        cooling.sort(key=lambda item: item[1])
        cooling_names = [m for m, _ in cooling]
        ordered = (eligible + cooling_names) if eligible else (cooling_names or list(candidates))
        return ordered, eligible, cooling_names

    def select_models_sync(
        self,
        candidates: List[str],
        *,
        organization_id: Optional[str] = None,
    ) -> List[str]:
        """Return ordered model chain respecting both global and caller-tenant cooldowns/health."""
        eff_org = resolve_effective_org_id(organization_id)
        org_bucket = _normalize_org_bucket(eff_org)
        with self._lock:
            now = _wall_time()
            ordered, _, _ = self._select_models_unlocked(candidates, org_bucket, now)
            return ordered

    async def select_models(
        self,
        candidates: List[str],
        *,
        organization_id: Optional[str] = None,
    ) -> List[str]:
        return self.select_models_sync(candidates, organization_id=organization_id)

    def plan_route_sync(
        self,
        requested_model: Optional[str] = None,
        *,
        strict_model: bool = False,
        organization_id: Optional[str] = None,
        candidates: Optional[List[str]] = None,
        candidate_loader: Optional[Callable[[Optional[str]], List[str]]] = None,
        fallback_candidates: Optional[List[str]] = None,
    ) -> RoutingDecision:
        """Authoritative single routing plan across switchboard, NEXUS, and planner."""
        eff_org = resolve_effective_org_id(organization_id)
        org_bucket = _normalize_org_bucket(eff_org)
        clean_requested = (requested_model or "").strip() or None
        resolved = resolve_model_alias(clean_requested, strict=bool(strict_model))

        if strict_model:
            if not resolved:
                raise ValueError(
                    "strict_model=True requires an explicit model name or configured HEXSTRIKE_PRIMARY_MODEL."
                )
            with self._lock:
                now = _wall_time()
                cooling, _, src = self._cooldown_state_unlocked(resolved, org_bucket, now)
            return RoutingDecision(
                requested_model=clean_requested,
                resolved_model=resolved,
                model_queue=[resolved],
                intended_primary=resolved,
                strict_model=True,
                organization_id=eff_org,
                pre_demoted_from=None,
                cooldown_source=src if cooling else None,
                eligible_models=() if cooling else (resolved,),
                cooling_models=(resolved,) if cooling else (),
            )

        if candidates is not None:
            raw_candidates = list(candidates)
        elif candidate_loader is not None:
            raw_candidates = list(candidate_loader(eff_org))
        else:
            from app.services.local_gemma_agent import get_candidate_models
            raw_candidates = list(get_candidate_models(organization_id=eff_org))

        if fallback_candidates:
            seen = set(raw_candidates)
            for fc in fallback_candidates:
                if fc and fc not in seen:
                    raw_candidates.append(fc)
                    seen.add(fc)

        with self._lock:
            now = _wall_time()
            selected_queue, elig, cool = self._select_models_unlocked(
                raw_candidates, org_bucket, now
            )
            if resolved:
                model_queue = [resolved] + [m for m in selected_queue if m != resolved]
                intended_primary = resolved
                pre_demoted_from = None
                cooldown_source = None
            else:
                model_queue = selected_queue
                intended_primary = selected_queue[0] if selected_queue else None
                pre_demoted_from = None
                cooldown_source = None
                if raw_candidates and selected_queue and selected_queue[0] != raw_candidates[0]:
                    is_c, _, src = self._cooldown_state_unlocked(raw_candidates[0], org_bucket, now)
                    if is_c:
                        pre_demoted_from = raw_candidates[0]
                        cooldown_source = src

        return RoutingDecision(
            requested_model=clean_requested,
            resolved_model=resolved,
            model_queue=model_queue,
            intended_primary=intended_primary,
            strict_model=False,
            organization_id=eff_org,
            pre_demoted_from=pre_demoted_from,
            cooldown_source=cooldown_source,
            eligible_models=tuple(elig),
            cooling_models=tuple(cool),
        )

    async def plan_route(
        self,
        requested_model: Optional[str] = None,
        *,
        strict_model: bool = False,
        organization_id: Optional[str] = None,
        candidates: Optional[List[str]] = None,
        candidate_loader: Optional[Callable[[Optional[str]], List[str]]] = None,
        fallback_candidates: Optional[List[str]] = None,
    ) -> RoutingDecision:
        return self.plan_route_sync(
            requested_model=requested_model,
            strict_model=strict_model,
            organization_id=organization_id,
            candidates=candidates,
            candidate_loader=candidate_loader,
            fallback_candidates=fallback_candidates,
        )

    def _clear_exact_bucket_cooldown_sync(
        self,
        model: str,
        *,
        scope: Optional[str] = None,
        org_bucket: Optional[str] = None,
        expected_until_lte: Optional[float] = None,
    ) -> None:
        """Internal exact-bucket clearer for legacy cooldown expiration sync."""
        if not _is_valid_finite_timestamp(expected_until_lte):
            return
        threshold = float(expected_until_lte)
        with self._lock:
            if scope != SCOPE_TENANT and model in self._health:
                hg = self._health[model]
                if hg.cooldown_until <= threshold:
                    hg.cooldown_until = 0.0
            if (
                scope != SCOPE_GLOBAL
                and org_bucket is not None
                and (org_bucket, model) in self._tenant_health
            ):
                ht = self._tenant_health[(org_bucket, model)]
                if ht.cooldown_until <= threshold:
                    ht.cooldown_until = 0.0

    def clear_model_cooldown_sync(
        self,
        model: str,
        *,
        organization_id: Optional[str] = None,
        scope: Optional[str] = None,
        expected_until_lte: Optional[float] = None,
    ) -> None:
        eff_org = resolve_effective_org_id(organization_id) if scope != SCOPE_GLOBAL else None
        org_bucket = _normalize_org_bucket(eff_org) if scope != SCOPE_GLOBAL else None
        self._clear_exact_bucket_cooldown_sync(
            model,
            scope=scope,
            org_bucket=org_bucket,
            expected_until_lte=expected_until_lte,
        )

    def health_summary(self, *, organization_id: Optional[str] = None) -> List[Dict]:
        """Snapshot for logging / mission state isolated to caller tenant + global."""
        eff_org = resolve_effective_org_id(organization_id)
        org_bucket = _normalize_org_bucket(eff_org)
        with self._lock:
            now = _wall_time()
            models = sorted(
                set(self._health.keys())
                | {m for (b, m) in self._tenant_health.keys() if b == org_bucket}
            )
            out: List[Dict] = []
            for m in models:
                hg = self._health.get(m)
                ht = self._tenant_health.get((org_bucket, m))
                succ = (hg.success_count if hg else 0) + (ht.success_count if ht else 0)
                fail = (hg.failure_count if hg else 0) + (ht.failure_count if ht else 0)
                consec = max((hg.consecutive_failures if hg else 0), (ht.consecutive_failures if ht else 0))
                last_cat = (ht.last_failure_category if ht and ht.last_failure_category else (hg.last_failure_category if hg else ""))
                lat, _, _ = self._effective_metrics_unlocked(m, org_bucket)
                is_cool, _, c_src = self._cooldown_state_unlocked(m, org_bucket, now)
                out.append({
                    "model": m,
                    "success_count": succ,
                    "failure_count": fail,
                    "consecutive_failures": consec,
                    "last_failure_category": last_cat,
                    "avg_latency": round(lat, 3) if lat is not None else None,
                    "in_cooldown": is_cool,
                    "cooldown_scope": c_src,
                    "global_in_cooldown": bool(hg and hg.cooldown_until > now),
                    "tenant_in_cooldown": bool(ht and ht.cooldown_until > now),
                })
            return out

    @staticmethod
    def _cooldown_for(category: str, consecutive: int) -> float:
        base = _COOLDOWN_BASE.get(category, _COOLDOWN_BASE[OTHER])
        return min(base * (2 ** min(max(consecutive - 1, 0), _ESCALATION_CAP)),
                   _COOLDOWN_CAP)


_router: Optional[ProviderRouter] = None


def get_router() -> ProviderRouter:
    """Process-wide singleton router (sync accessor; internally locked)."""
    global _router
    if _router is None:
        _router = ProviderRouter()
    return _router


def reset_router(organization_id: Optional[str] = None) -> None:
    """Test/admin hook: clears all health history (or only one tenant's tenant-scoped state)."""
    if _router is not None:
        _router.reset(organization_id=organization_id)
