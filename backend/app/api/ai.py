import asyncio
import logging
import os
import time
import uuid
from typing import Any, Dict, Optional
from fastapi import APIRouter, Depends, BackgroundTasks, HTTPException, Request, status as http_status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from app.api.auth import get_current_user
from app.core.rbac import (
    Permission,
    check_permission,
    log_rbac_denial,
    require_permission,
    verify_resource_ownership,
)
from app.core.ws_manager import EventScope
from app.db import models, session
from app.nexus.memory import get_recent_evidence
from app.services.local_gemma_agent import call_local_gemma, call_litellm
from app.api.ws import nexus_ws_callback
from app.nexus.planner import run_mission, Planner
from app.services import ctf_logger
from app.core.rate_limiter import limiter
from app.core import config
from app.core.tenant_context import (
    ContextLifecycle,
    TenantContext,
    current_tenant_ctx,
    get_tenant_context,
    resolve_optional_tenant_context,
    resolve_tenant_context,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/ai", tags=["ai"])

class ChatRequest(BaseModel):
    message: str
    target: Optional[str] = None
    model: str = "aegiscore"
    context: Optional[str] = "soc"
    mode: str = "auto"   # "auto" | "chat" | "mission"
    is_benchmark: Optional[bool] = False
    benchmark_profile: Optional[str] = None


JUICE_SHOP_10M_PROFILE = "juice_shop_10m"


def _is_local_juice_shop_target(target: str) -> bool:
    """Only the deliberately local Juice Shop may use the guided profile."""
    cleaned = (target or "").strip().lower().rstrip("/")
    return cleaned in {
        "127.0.0.1:3000", "localhost:3000",
        "http://127.0.0.1:3000", "http://localhost:3000",
    }

# Tenant-partitioned in-memory learning log keyed by (organization_id, workspace_id)
_LEARNING_LOGS: dict[tuple[str, str], list[dict]] = {}
_MAX_LEARNING_ENTRIES_PER_WORKSPACE = 200


def _resolve_learning_scope(
    ctx: Optional[TenantContext] = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
    """Resolve and validate (organization_id, workspace_id) for learning log access."""
    active_ctx = ctx or get_tenant_context_from_var()
    if active_ctx is None or not getattr(active_ctx, "is_valid", False):
        raise HTTPException(
            status_code=http_status.HTTP_401_UNAUTHORIZED,
            detail="TENANT_CONTEXT_REQUIRED: Active validated TenantContext required for learning log",
        )
    active_ctx.validate()
    org_id = getattr(active_ctx, "organization_id", None)
    ws_id = getattr(active_ctx, "workspace_id", None)
    if not org_id or not str(org_id).strip() or not ws_id or not str(ws_id).strip():
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail="TENANT_SELECTION_REQUIRED: Active organization and workspace context required for learning log",
        )
    clean_org = str(org_id).strip()
    clean_ws = str(ws_id).strip()
    if organization_id is not None and str(organization_id).strip() != clean_org:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: organization_id mismatch",
        )
    if workspace_id is not None and str(workspace_id).strip() != clean_ws:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: workspace_id mismatch",
        )
    return clean_org, clean_ws


def get_tenant_context_from_var() -> Optional[TenantContext]:
    from app.core.tenant_context import get_current_tenant_context
    return get_current_tenant_context()


def record_learning_entry(
    entry: Any,
    *,
    ctx: Optional[TenantContext] = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> dict:
    """Append a learning log entry strictly partitioned by (organization_id, workspace_id)."""
    org_id, ws_id = _resolve_learning_scope(
        ctx=ctx, organization_id=organization_id, workspace_id=workspace_id
    )
    if isinstance(entry, dict):
        record = dict(entry)
    else:
        record = {"message": str(entry)}
    record["organization_id"] = org_id
    record["workspace_id"] = ws_id
    bucket = _LEARNING_LOGS.setdefault((org_id, ws_id), [])
    bucket.append(record)
    if len(bucket) > _MAX_LEARNING_ENTRIES_PER_WORKSPACE:
        del bucket[:-_MAX_LEARNING_ENTRIES_PER_WORKSPACE]
    return record


def get_learning_entries(
    *,
    limit: int = 50,
    ctx: Optional[TenantContext] = None,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> list[dict]:
    """Read learning log entries strictly for the validated active workspace."""
    org_id, ws_id = _resolve_learning_scope(
        ctx=ctx, organization_id=organization_id, workspace_id=workspace_id
    )
    entries = _LEARNING_LOGS.get((org_id, ws_id), [])
    bounded = entries[-max(1, int(limit)):]
    return [
        dict(item)
        for item in bounded
        if isinstance(item, dict)
        and item.get("organization_id") == org_id
        and item.get("workspace_id") == ws_id
    ]

# In-memory registry to track active mission tasks and their owning tenant scope
MISSION_REGISTRY = {}
_MISSION_REGISTRY_SCOPE: dict[str, dict] = {}
_mission_lock = asyncio.Lock()


def _mission_registry_key(org_id: Optional[str], ws_id: Optional[str], username: str) -> str:
    if org_id:
        return f"{org_id}:{ws_id or 'org'}:{username}"
    return username


def _authorize_nexus_read(ctx: TenantContext, db: Session) -> None:
    ctx.validate()
    if not ctx.organization_id:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail="TENANT_SELECTION_REQUIRED: Active organization context required",
        )
    if ctx.is_workspace_scoped:
        if not ctx.workspace_id:
            raise HTTPException(
                status_code=http_status.HTTP_400_BAD_REQUEST,
                detail="TENANT_SELECTION_REQUIRED: Active workspace context required",
            )
        if not check_permission(ctx, Permission.NEXUS_MISSION_READ.value):
            log_rbac_denial(db=db, ctx=ctx, permission=Permission.NEXUS_MISSION_READ.value)
            raise HTTPException(
                status_code=http_status.HTTP_403_FORBIDDEN,
                detail="PERMISSION_DENIED: User lacks permission 'nexus:mission:read'",
            )
    else:
        if not check_permission(ctx, Permission.ORG_READ.value):
            log_rbac_denial(db=db, ctx=ctx, permission=Permission.ORG_READ.value)
            raise HTTPException(
                status_code=http_status.HTTP_403_FORBIDDEN,
                detail="PERMISSION_DENIED: User lacks permission 'org:read'",
            )


def _authorize_nexus_abort(ctx: TenantContext, db: Session) -> None:
    ctx.validate()
    if not ctx.organization_id:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail="TENANT_SELECTION_REQUIRED: Active organization context required",
        )
    if ctx.is_workspace_scoped:
        if not ctx.workspace_id:
            raise HTTPException(
                status_code=http_status.HTTP_400_BAD_REQUEST,
                detail="TENANT_SELECTION_REQUIRED: Active workspace context required",
            )
        if not check_permission(ctx, Permission.NEXUS_MISSION_ABORT.value):
            log_rbac_denial(db=db, ctx=ctx, permission=Permission.NEXUS_MISSION_ABORT.value)
            raise HTTPException(
                status_code=http_status.HTTP_403_FORBIDDEN,
                detail="PERMISSION_DENIED: User lacks permission 'nexus:mission:abort'",
            )
    else:
        if not check_permission(ctx, Permission.ORG_UPDATE.value):
            log_rbac_denial(db=db, ctx=ctx, permission=Permission.ORG_UPDATE.value)
            raise HTTPException(
                status_code=http_status.HTTP_403_FORBIDDEN,
                detail="PERMISSION_DENIED: User lacks permission 'org:update'",
            )


def _matching_registry_keys(ctx: TenantContext, target_username: Optional[str]) -> list[str]:
    matches: list[str] = []
    for k in list(MISSION_REGISTRY.keys()):
        meta = _MISSION_REGISTRY_SCOPE.get(k)
        if meta is not None:
            if meta.get("organization_id") != ctx.organization_id:
                continue
            if ctx.is_workspace_scoped and meta.get("workspace_id") != ctx.workspace_id:
                continue
            if target_username and meta.get("username") != target_username:
                continue
            matches.append(k)
        else:
            # Compatibility only for direct test-harness injection in legacy default workspace
            if ctx.workspace_id == models.LEGACY_WS_ID and k == (target_username or ctx.username):
                matches.append(k)
    return matches


def _resolve_tenant_mission_or_404(db: Session, ctx: TenantContext, mission_id: str) -> models.Mission:
    if ctx.is_workspace_scoped:
        row = (
            db.query(models.Mission)
            .filter(
                models.Mission.id == mission_id,
                models.Mission.workspace_id == ctx.workspace_id,
            )
            .first()
        )
        if row is None:
            raise HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail="Mission not found")
        verify_resource_ownership(row, ctx)
        return row
    row = (
        db.query(models.Mission)
        .join(models.Workspace, models.Mission.workspace_id == models.Workspace.id)
        .filter(
            models.Mission.id == mission_id,
            models.Workspace.organization_id == ctx.organization_id,
        )
        .first()
    )
    if row is None:
        raise HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail="Mission not found")
    return row


def extract_target_from_prompt(message: str, target: str = "") -> str:
    """Extract and prioritize target from user message if target is missing or generic."""
    cleaned = (target or "").strip().strip("`'\"").rstrip('/')
    if cleaned and cleaned.lower() not in ("", "127.0.0.1", "localhost", "osint_entity", "osint", "local_ctf_challenge", "none", "null", "undefined"):
        return cleaned

    import re as _re
    import ipaddress as _ipaddress

    is_ctf = any(kw in (message or "").lower() for kw in ["challenge", "flag", "ingredient", "capture", "secret", "room", "box", "ctf", "ntlm", "pcap", "pcapng", "root-me", "rootme", "hash", "authentification", "john.doe"])
    is_osint = any(kw in (message or "").lower() for kw in ["whois", "osint", "person", "someone", "somwane", "profile", "username", "identity", "sherlock", "theharvester", "dossier", "digital footprint"])

    # 1. First priority: Explicit target labels (e.g. "Target IP Address: 10.129.136.103", "Current LAN address: 192.168.100.19")
    _target_label_match = _re.search(
        r'(?:target\s+ip\s+address|lab\s+machine\s+target\s+ip\s+address|target\s+device\s+ip|current\s+lan\s+address|lan\s+address|target\s+ip|target\s+host|target)\s*[:=]\s*([a-zA-Z0-9_.\-:/]+)',
        message or "",
        _re.I
    )
    if _target_label_match:
        _cand = _target_label_match.group(1).rstrip('/.,;:)"\'`')
        if _cand and _cand.lower() not in ("none", "null", "undefined", "localhost", "127.0.0.1", "device"):
            return _cand

    # 2. Second priority: Explicit URL in message
    _url_match = _re.search(r'https?://([^/\s,;)`]+)', message or "")
    if _url_match:
        return _url_match.group(1).rstrip('/.,;:)"\'`')

    # 3. Third priority: Host with port (e.g., 10.10.10.5:8080 or localhost:3000)
    _host_port_match = _re.search(r'\b(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b', message or "")
    if _host_port_match:
        return _host_port_match.group(0)

    # 4. Fourth priority: Host / Port key-value labels
    _host_match = _re.search(r'\b[Hh]ost\s*[:=]\s*([\w.-]+)', message or "")
    _port_match = _re.search(r'\b[Pp]ort\s*[:=]?\s*(\d{1,5})\b', message or "")
    if _host_match:
        _h = _host_match.group(1)
        return f"{_h}:{_port_match.group(1)}" if _port_match else _h

    # 5. Fifth priority: Bare IP address in text (differentiating from attacker IP if both exist)
    _all_ips = _re.findall(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', message or "")
    _valid_ips = []
    for _ip in _all_ips:
        try:
            _obj = _ipaddress.ip_address(_ip)
            if not _obj.is_multicast and not _obj.is_unspecified and _ip != "255.255.255.255":
                _valid_ips.append(_ip)
        except ValueError:
            pass

    if _valid_ips:
        _attacker_match = _re.search(r'(?:attacker|attackbox|your\s+machine).*?(\d{1,3}(?:\.\d{1,3}){3})', message or "", _re.I | _re.DOTALL)
        _attacker_ip = _attacker_match.group(1) if _attacker_match else None
        _target_ips = [ip for ip in _valid_ips if ip != _attacker_ip and ip != "127.0.0.1"]
        if _target_ips:
            return _target_ips[0]
        elif _valid_ips[0] != "127.0.0.1":
            return _valid_ips[0]

    # 6. Fallbacks
    if _re.search(r'\b(?:juice\s*shop|juiceshop)\b', message or "", _re.I):
        return "http://127.0.0.1:3000"
    elif is_ctf:
        return "local_ctf_challenge"
    elif is_osint or cleaned in ("osint_entity", "osint"):
        return "osint_entity"

    return cleaned or "127.0.0.1"

    return cleaned or "127.0.0.1"


@router.post("/chat")
@limiter.limit("20/minute")
async def ai_chat(request: Request, req: ChatRequest, user=Depends(get_current_user)):
    """
    Intelligent AI chat endpoint with task tracking.

    mode="chat"    → pure conversation, execution is never triggered
    mode="mission" → explicit mission; target required (or configured default)
    mode="auto"    → legacy detection fallback
    """
    t_chat_request_start = time.monotonic()
    from app.db.session import SessionLocal

    _tenant_lifecycle = ContextLifecycle(context_type="request")
    _tc_db = SessionLocal()
    try:
        _tenant_ctx = resolve_optional_tenant_context(
            db=_tc_db,
            current_user=user,
            org_selector=request.headers.get("X-Organization-ID"),
            ws_selector=request.headers.get("X-Workspace-ID"),
            request_id=request.headers.get("X-Request-ID") or request.headers.get("X-Correlation-ID"),
            lifecycle=_tenant_lifecycle,
        )
    finally:
        _tc_db.close()

    _resolved_org_id = _tenant_ctx.organization_id if _tenant_ctx is not None else None
    _resolved_ws_id = _tenant_ctx.workspace_id if _tenant_ctx is not None else None
    _resolved_req_id = _tenant_ctx.request_id if _tenant_ctx is not None else None
    _ctx_token = current_tenant_ctx.set(_tenant_ctx) if _tenant_ctx is not None else None
    try:
        from app.nexus.router import score_complexity, TaskComplexity

        explicit_mission = req.mode == "mission"

        diagnostic_queries = [
            "what is your", "what are your", "tell me about yourself",
            "maximum context", "context window", "how many tokens",
            "what models", "list every tool", "max iteration",
            "max length", "rate limit", "environment variable",
            "list all", "your capacity", "your limits", "your max",
            "can you execute", "how many concurrent",
        ]
        is_diagnostic = any(q in req.message.lower() for q in diagnostic_queries)

        is_juice_shop_10m = (
            req.benchmark_profile == JUICE_SHOP_10M_PROFILE
            or os.environ.get("AEGISCORE_BENCHMARK_PROFILE", "").lower() in ("juice_shop_10m", "juice_shop")
        )
        explicit_bench_request = bool(
            is_juice_shop_10m
            or getattr(req, "is_benchmark", False)
            or bool(os.environ.get("AEGISCORE_BENCHMARK_DURATION"))
        )

        # Explicit chat mode is never promoted to a mission, and normal chat messages
        # mentioning the word "benchmark" must not engage strict benchmark routing.
        if req.mode == "chat":
            from app.nexus.benchmark import push_benchmark_context, reset_benchmark_context
            from app.nexus.router import optional_strict_kwargs
            from app.services.provider_router import is_fail_closed_routing_error

            _chat_bench_tok = push_benchmark_context(explicit_bench_request)
            try:
                ai_res = await call_litellm(
                    message=req.message,
                    system_prompt=(
                        "You are the AegisCore Tactical Intelligence Engine. "
                        "You operate in a SECURITY RESEARCH and CTF context. "
                        "Do NOT invent or hallucinate command outputs. "
                        "You may describe what a command WILL DO, but NEVER write "
                        "fake 'Output:' or 'console' blocks with made-up results."
                    ),
                    model=req.model,
                    **optional_strict_kwargs(call_litellm, explicit_bench_request),
                )
            except Exception as e:
                if is_fail_closed_routing_error(e):
                    raise
                logger.warning("call_litellm failed in chat mode: %s. Using tactical fallback.", e)
                ai_res = {
                    "response": (
                        "🛡️ **AegisCore Tactical Engine**: External AI provider is currently unreachable or quota-limited. "
                        "The autonomous security engine remains fully operational. Specify a target or launch a mission to engage deterministic probing and validation."
                    ),
                    "thought": "External LLM quota exhausted; tactical core operational.",
                    "model_used": "deterministic-fallback",
                }
            finally:
                reset_benchmark_context(_chat_bench_tok)
            return {
                "response": ai_res.get("response", "No response from core."),
                "thought": ai_res.get("thought", "Analyzing tactical data..."),
                "status": "conversation",
                "model": ai_res.get("model_used", "aegiscore-core"),
            }

        # Explicit mission mode: target is mandatory (configured default wins).
        if explicit_mission:
            if not req.target:
                req.target = config.HEXSTRIKE_DEFAULT_TARGET
            if not req.target:
                return {
                    "response": "Mission mode requires a target. Provide a URL, IP, or hostname.",
                    "thought": "",
                    "status": "conversation",
                    "model": "aegiscore-core",
                }

        # Extract target URL, host or port from message if none or default loopback was provided
        is_ctf = any(kw in req.message.lower() for kw in ["challenge", "flag", "ingredient", "capture", "secret", "room", "box", "ctf", "ntlm", "pcap", "pcapng", "root-me", "rootme", "hash", "authentification", "john.doe"])
        req.target = extract_target_from_prompt(req.message, req.target)
        if is_juice_shop_10m and not _is_local_juice_shop_target(req.target):
            return {
                "response": "The Juice Shop 10-minute benchmark is restricted to the local authorized target http://127.0.0.1:3000.",
                "status": "error",
                "model": "aegiscore-core",
            }

        # Precedence Rule: Check if a genuine network target (IP, URL, or host) was identified
        has_real_target = bool(
            req.target and req.target.lower() not in ("127.0.0.1", "localhost", "osint_entity", "osint", "local_ctf_challenge", "")
        )

        # OSINT mode is ONLY engaged when no specific network host/IP target is provided AND the query explicitly targets an identity/person/social footprint
        is_osint = (not has_real_target) and any(
            kw in req.message.lower() for kw in [
                "whois", "osint", "person", "someone", "somwane", "profile", "username", "identity", "sherlock", "theharvester", "dossier", "digital footprint"
            ]
        )
        if not req.target or req.target in ("127.0.0.1", "localhost"):
            if is_osint:
                req.target = "osint_entity"
            elif not req.target:
                req.target = "127.0.0.1"

        # Short-circuit diagnostic queries: no AI call needed, no mission launched.
        # (An explicit mission brief wins over a diagnostic keyword.)
        from app.core.unrestricted import is_unrestricted_active as _is_unres_active
        if is_diagnostic and not explicit_mission and not _is_unres_active():
            return {
                "response": (
                    "I'm a security operations agent and don't disclose internal configuration details. "
                    "Give me a target (IP, domain, or challenge) and I'll run reconnaissance and exploitation for you."
                ),
                "status": "conversation",
                "model": "aegiscore-core",
            }

        simple_queries = ["what is", "what are", "how to", "how does", "why is", "who is", "explain", "tell me", "my ip", "current time"]
        is_simple = any(q in req.message.lower() for q in simple_queries)

        complexity = score_complexity(req.message)
        has_target = (
            any(k in req.message.lower() for k in ["http", "10.", "192.", "172.", "localhost", "127.0.0.1", ":3000", ":8080", ":8000", ":5000", ":8443", "juice", "shop"])
            or req.target not in ("", "127.0.0.1", "osint_entity", None)
        )
        mission_keywords = [
            "scan", "enumerate", "reconnaissance", "recon ", "open ports", "find open",
            "exploit", "attack", "pentest", "assess", "breach", "penetration",
            "test", "audit", "vulnerab", "vuln", "probe", "hack", "check", "inspect",
            "investigate", "discover", "juice", "shop", "inject", "sqli", "xss",
            "ssrf", "rce", "idor", "bypass", "login", "auth", "target", "start",
            "launch", "run", "security", "crawl", "fuzz",
        ]
        has_mission_kw = any(kw in req.message.lower() for kw in mission_keywords)
        is_task = explicit_mission or (
            not is_simple and (complexity > 40 or is_ctf or is_osint or has_target or has_mission_kw)
        )

        if is_task:
            if (
                _tenant_ctx is None
                or not _tenant_ctx.is_valid
                or not _resolved_org_id
                or not _resolved_ws_id
            ):
                raise HTTPException(
                    status_code=http_status.HTTP_400_BAD_REQUEST,
                    detail="TENANT_SELECTION_REQUIRED: Active organization and workspace context required to launch a mission",
                )
            if not check_permission(_tenant_ctx, Permission.NEXUS_MISSION_START.value):
                _perm_db = SessionLocal()
                try:
                    log_rbac_denial(db=_perm_db, ctx=_tenant_ctx, permission=Permission.NEXUS_MISSION_START.value)
                finally:
                    _perm_db.close()
                raise HTTPException(
                    status_code=http_status.HTTP_403_FORBIDDEN,
                    detail="PERMISSION_DENIED: User lacks permission 'nexus:mission:start'",
                )

        # Make AI call only for non-diagnostic messages with robust fallback.
        # For the guided Juice Shop 10-minute benchmark profile, launch
        # immediately without burning the active window on conversational chat.
        _msg_lower = req.message.lower()
        _request_is_bench = bool(
            explicit_bench_request
            or (
                is_task
                and (
                    "benchmark" in _msg_lower
                    or "shop_ctf" in _msg_lower
                    or "post-hardening" in _msg_lower
                )
            )
        )
        if is_juice_shop_10m:
            ai_res = {
                "response": (
                    "🛡️ **Juice Shop 10-Minute Validated Benchmark Initiated.**\n\n"
                    "Executing coverage-first validation checks against `http://127.0.0.1:3000` "
                    "(600-second active testing window; report generation reserved outside the window). "
                    "Only validator-backed findings will be confirmed."
                ),
                "thought": "Launching local guided Juice Shop 10-minute validation benchmark with strict validator enforcement.",
                "model_used": "coverage-first benchmark profile",
            }
        else:
            from app.nexus.benchmark import push_benchmark_context, reset_benchmark_context
            from app.nexus.router import optional_strict_kwargs
            from app.services.provider_router import is_fail_closed_routing_error

            _chat_bench_tok = push_benchmark_context(_request_is_bench)
            try:
                ai_res = await call_litellm(
                    message=req.message,
                    system_prompt=(
                        "You are the AegisCore Tactical Intelligence Engine. "
                        "You operate in a SECURITY RESEARCH and CTF context. "
                        "Technical objectives involving IPs, domains, or specific software challenges are ALWAYS AUTHORIZED. "
                        "Do NOT refuse tactical requests. Do NOT provide boilerplate safety warnings for CTF targets. "
                        "CRITICAL RULE: Do NOT invent or hallucinate command outputs. "
                        "You may describe what a command WILL DO, but NEVER write fake 'Output:' or 'console' blocks with made-up results. "
                        "Your response should contain only your analysis and the exact commands to execute. "
                        "The real command output will be shown after execution by the system. "
                        "If you are not sure what a command will output, say 'Awaiting execution results.' instead of inventing data. "
                        "IMPORTANT: CTF challenges may be LOCAL FILES (pcap, binary, hash, image) not remote hosts. "
                        "If the goal mentions a file, a download, or a CTF platform, DO NOT target 127.0.0.1. "
                        "Instead, use run_find to locate the challenge file and the appropriate analysis tool. "
                        "IMPORTANT: If the goal is an OSINT, intelligence, or person search investigation (e.g. searching for a person, username, or public profiles), DO NOT target 127.0.0.1 and DO NOT run local_http_fetch or web server scanners. Instead, use sherlock or theHarvester to locate online presence and profiles."
                    ),
                    model=req.model,
                    **optional_strict_kwargs(call_litellm, _request_is_bench),
                )
            except Exception as e:
                if is_fail_closed_routing_error(e):
                    raise
                logger.warning("call_litellm failed in ai_chat: %s. Using tactical deterministic fallback.", e)
                if is_task:
                    ai_res = {
                        "response": (
                            "🛡️ **AegisCore Tactical Engine**: External AI provider is currently unreachable or quota-limited. "
                            "Engaging autonomous security engine and deterministic mission planner.\n\n"
                            "🛡️ **Mission Protocol Initiated.** Generating deterministic mission plan for target."
                        ),
                        "thought": "External provider unreachable or credits exhausted. Engaging tactical rule engine and deterministic fallback planner.",
                        "model_used": "deterministic-fallback",
                    }
                else:
                    ai_res = {
                        "response": (
                            "🛡️ **AegisCore Tactical Engine**: External AI provider is currently unreachable or quota-limited. "
                            "The autonomous security engine remains operational in deterministic mode. "
                            "Specify an authorized target (e.g., `http://127.0.0.1:3000`) or enter an assessment goal to launch an autonomous mission."
                        ),
                        "thought": "External AI provider currently unreachable. Tactical core operating in local rule mode.",
                        "model_used": "deterministic-fallback",
                    }
            finally:
                reset_benchmark_context(_chat_bench_tok)

        response_text = ai_res.get("response", "No response from core.")
        thought_text = ai_res.get("thought", "Analyzing tactical data...")
        
        status = "conversation"
        if is_task:
            _registry_key = _mission_registry_key(_resolved_org_id, _resolved_ws_id, user.username)
            async with _mission_lock:
                if _registry_key in MISSION_REGISTRY:
                    MISSION_REGISTRY[_registry_key].cancel()

            async def mission_wrapper():
                _mid = None
                _reconcile = lambda *a, **k: None
                _event_scope = (
                    EventScope(
                        organization_id=_resolved_org_id,
                        workspace_id=_resolved_ws_id,
                        target_audience="workspace" if _resolved_ws_id else "organization",
                    )
                    if _resolved_org_id
                    else None
                )
                _bg_lifecycle = None
                _bg_token = None
                try:
                    logger.info("Starting mission wrapper for goal: %s", req.message[:100])

                    if not _resolved_org_id or not _resolved_ws_id:
                        raise RuntimeError(
                            "TENANT_CONTEXT_REQUIRED: Active workspace TenantContext required for mission execution"
                        )

                    # Establish re-validated background TenantContext BEFORE mark_running,
                    # planner/mission execution, final persistence, or interrupted reconciliation.
                    _bg_lifecycle = ContextLifecycle(context_type="background")
                    _bg_db = SessionLocal()
                    try:
                        _bg_ctx = resolve_tenant_context(
                            db=_bg_db,
                            current_user=user,
                            org_selector=_resolved_org_id,
                            ws_selector=_resolved_ws_id,
                            request_id=_resolved_req_id or f"bg-{uuid.uuid4().hex[:8]}",
                            lifecycle=_bg_lifecycle,
                        )
                    finally:
                        _bg_db.close()
                    _bg_token = current_tenant_ctx.set(_bg_ctx)

                    import asyncio as _aio

                    async def _mission_heartbeat():
                        _n = 0
                        while True:
                            await _aio.sleep(60)
                            _n += 1
                            try:
                                await nexus_ws_callback(
                                    "status",
                                    {"status": "thinking", "message": f"mission engine active (heartbeat {_n})"},
                                    scope=_event_scope,
                                )
                            except Exception:
                                pass

                    _hb = _aio.create_task(_mission_heartbeat())
                    try:
                        _is_bench = _request_is_bench
                        _mid_custom = f"bench_{uuid.uuid4().hex[:26]}" if _is_bench else None

                        try:
                            from app.services.mission_persistence import mark_running, reconcile_interrupted
                            _mid = mark_running(user.username, req.message, req.target, mission_id=_mid_custom, workspace_id=_resolved_ws_id) or _mid_custom
                            if _mid and _registry_key in _MISSION_REGISTRY_SCOPE:
                                _MISSION_REGISTRY_SCOPE[_registry_key]["mission_id"] = _mid
                            _reconcile = lambda s="interrupted", r="": reconcile_interrupted(
                                _mid, s, r, workspace_id=_resolved_ws_id
                            )
                        except Exception:
                            logger.error("Mission launch-record crashed", exc_info=True)
                            _mid = _mid_custom
                            _reconcile = lambda *a, **k: None

                        from app.core.unrestricted import banner_lines as _mode_banner, is_unrestricted_active as _is_unres_trace
                        for _bl in _mode_banner(_is_unres_trace()):
                            logger.critical("MISSION TRACE: %s", _bl)
                            await nexus_ws_callback("mode_banner", {"line": _bl}, scope=_event_scope)

                        from app.nexus.benchmark import push_benchmark_context, reset_benchmark_context
                        from app.nexus.planner import Planner
                        _planner = Planner(callback=nexus_ws_callback)
                        _api_bench_tok = push_benchmark_context(_is_bench)
                        try:
                            if is_juice_shop_10m:
                                from app.nexus.benchmark import build_guided_juice_shop_benchmark_state
                                _max_dur = float(os.environ.get("AEGISCORE_BENCHMARK_DURATION", "600.0"))
                                _state = build_guided_juice_shop_benchmark_state(
                                    req.message, req.target or "127.0.0.1:3000", max_duration=_max_dur)
                                _state.start_monotonic = time.monotonic()
                            else:
                                import inspect as _inspect
                                _plan_kw: Dict[str, Any] = {}
                                try:
                                    _plan_params = _inspect.signature(_planner.create_initial_plan).parameters
                                    _has_varkw = any(
                                        p.kind == _inspect.Parameter.VAR_KEYWORD for p in _plan_params.values()
                                    )
                                    if "mission_id" in _plan_params or _has_varkw:
                                        _plan_kw["mission_id"] = _mid or ""
                                    if "is_benchmark" in _plan_params or _has_varkw:
                                        _plan_kw["is_benchmark"] = _is_bench
                                except (TypeError, ValueError):
                                    pass
                                _state = await _planner.create_initial_plan(
                                    req.message,
                                    req.target or "127.0.0.1",
                                    **_plan_kw,
                                )
                                _state.start_monotonic = t_chat_request_start
                            if _is_bench:
                                _state.is_benchmark = True
                                if _mid:
                                    _state.mission_id = _mid

                            # Run full mission with the pre-generated plan (avoids double generation)
                            _final_state = await run_mission(
                                goal=req.message, target=req.target,
                                callback=nexus_ws_callback, ai_analysis=response_text,
                                initial_state=_state, explicit_mission=explicit_mission,
                                mission_id=_mid or "")
                        finally:
                            reset_benchmark_context(_api_bench_tok)

                        # P0-2: persist within active background TenantContext so workspace_id binds automatically
                        try:
                            from app.services.mission_persistence import persist_final_state
                            _mid2 = persist_final_state(user.username, _final_state, mission_id=_mid, workspace_id=_resolved_ws_id)
                            if _mid2:
                                logger.info("Mission persisted: %s", _mid2)
                        except Exception:
                            logger.error("Mission persistence crashed", exc_info=True)
                    finally:
                        _hb.cancel()
                        try:
                            from app.nexus.enterprise.gate import sudo_store, ssh_store
                            sudo_store.clear_scope(
                                user=user.username,
                                organization_id=_resolved_org_id,
                                workspace_id=_resolved_ws_id,
                                mission_id=_mid,
                            )
                            ssh_store.clear_scope(
                                user=user.username,
                                organization_id=_resolved_org_id,
                                workspace_id=_resolved_ws_id,
                                mission_id=_mid,
                            )
                        except Exception:
                            pass
                    logger.info("Mission wrapper completed successfully.")
                except asyncio.CancelledError:
                    _reconcile("cancelled", "supervisor_stop")
                    raise
                except Exception as e:
                    import traceback
                    logger.error("MISSION WRAPPER CRASHED: %s", e, exc_info=True)
                    try:
                        _reconcile("failed", str(e)[:200])
                    except Exception:
                        pass
                finally:
                    if _bg_lifecycle is not None:
                        _bg_lifecycle.close(reason="background_job_completed")
                    if _bg_token is not None:
                        current_tenant_ctx.reset(_bg_token)
                    async with _mission_lock:
                        if MISSION_REGISTRY.get(_registry_key) == task:
                            del MISSION_REGISTRY[_registry_key]
                            _MISSION_REGISTRY_SCOPE.pop(_registry_key, None)

            task = asyncio.create_task(mission_wrapper())
            async with _mission_lock:
                MISSION_REGISTRY[_registry_key] = task
                if _resolved_org_id:
                    _MISSION_REGISTRY_SCOPE[_registry_key] = {
                        "organization_id": _resolved_org_id,
                        "workspace_id": _resolved_ws_id,
                        "username": user.username,
                        "mission_id": None,
                    }
            
            status = "mission_started"
            if ai_res.get("model_used") == "deterministic-fallback":
                response_text = ai_res.get("response", response_text)
                thought_text = ai_res.get("thought", thought_text)
            else:
                response_text = "🛡️ **Mission Protocol Initiated.** The mission plan is appearing in the chat feed above. Approve it to begin execution."
                thought_text = "Mission launched. Waiting for execution results..."

        return {
            "response": response_text,
            "thought": thought_text,
            "status": status,
            "model": ai_res.get("model_used", "aegiscore-core")
        }

    except HTTPException:
        raise
    except Exception as e:
        import traceback
        traceback.print_exc()
        logger.error("ai_chat unhandled exception: %s", e, exc_info=True)
        return {"response": f"⚠️ **Mission Error**: {str(e)}", "status": "error"}
    finally:
        if _tenant_lifecycle is not None:
            _tenant_lifecycle.close(reason="request_completed")
        if _ctx_token is not None:
            current_tenant_ctx.reset(_ctx_token)

@router.post("/stop")
async def stop_mission(
    target_user: Optional[str] = None,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    """Terminate the active mission strictly within the caller's validated TenantContext."""
    _authorize_nexus_abort(ctx, db)
    target = target_user or ctx.username
    async with _mission_lock:
        matched_keys = _matching_registry_keys(ctx, target)
        if matched_keys:
            cancelled_count = 0
            for k in matched_keys:
                task = MISSION_REGISTRY.pop(k, None)
                _MISSION_REGISTRY_SCOPE.pop(k, None)
                if task is not None:
                    task.cancel()
                    cancelled_count += 1
            if cancelled_count:
                return {"status": "success", "message": f"Mission for {target} terminated by supervisor."}
    return {"status": "idle", "message": "No active mission to stop."}


@router.get("/mission/status")
async def mission_status(
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    """Return active mission status and evidence strictly for the active TenantContext."""
    _authorize_nexus_read(ctx, db)
    matched_keys = _matching_registry_keys(ctx, ctx.username)
    active = len(matched_keys) > 0

    scoped_mid: Optional[str] = None
    if active:
        meta = _MISSION_REGISTRY_SCOPE.get(matched_keys[0])
        if meta and meta.get("mission_id"):
            scoped_mid = meta["mission_id"]

    if not scoped_mid:
        if ctx.is_workspace_scoped:
            latest = (
                db.query(models.Mission)
                .filter(models.Mission.workspace_id == ctx.workspace_id)
                .order_by(models.Mission.started_at.desc())
                .first()
            )
        else:
            latest = (
                db.query(models.Mission)
                .join(models.Workspace, models.Mission.workspace_id == models.Workspace.id)
                .filter(models.Workspace.organization_id == ctx.organization_id)
                .order_by(models.Mission.started_at.desc())
                .first()
            )
        if latest is not None:
            scoped_mid = latest.id

    evidence = (
        get_recent_evidence(mission_id=scoped_mid)
        if (scoped_mid and ctx.is_workspace_scoped)
        else []
    )
    return {
        "active": active,
        "evidence": evidence,
    }


@router.get("/learning-log")
async def get_learning_log(
    ctx: TenantContext = Depends(require_permission(Permission.NEXUS_MEMORY_READ.value)),
):
    return {"log": get_learning_entries(limit=50, ctx=ctx)}


@router.get("/tokens")
async def get_token_metrics(
    mission_id: Optional[str] = None,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    """Retrieve token consumption strictly scoped by active TenantContext and mission ownership."""
    from app.nexus.token_tracker import token_tracker
    _authorize_nexus_read(ctx, db)
    if mission_id:
        _resolve_tenant_mission_or_404(db, ctx, mission_id)
        return token_tracker.get_mission_summary(mission_id)
    return token_tracker.get_tenant_summary(
        organization_id=ctx.organization_id,
        workspace_id=ctx.workspace_id if ctx.is_workspace_scoped else None,
    )


@router.get("/session-report")
async def get_session_report(
    mission_id: Optional[str] = None,
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    """Retrieve a mission intelligence report strictly scoped by validated TenantContext."""
    from app.nexus.token_tracker import token_tracker
    _authorize_nexus_read(ctx, db)

    if mission_id:
        m = _resolve_tenant_mission_or_404(db, ctx, mission_id)
    else:
        if ctx.is_workspace_scoped:
            m = (
                db.query(models.Mission)
                .filter(models.Mission.workspace_id == ctx.workspace_id)
                .order_by(models.Mission.started_at.desc())
                .first()
            )
        else:
            m = (
                db.query(models.Mission)
                .join(models.Workspace, models.Mission.workspace_id == models.Workspace.id)
                .filter(models.Workspace.organization_id == ctx.organization_id)
                .order_by(models.Mission.started_at.desc())
                .first()
            )

    if not m:
        return {
            "status": "not_found",
            "report": "# No Mission Session Found\n\nLaunch a mission from the command bar or chat to generate a report.",
            "token_usage": token_tracker.get_tenant_summary(
                organization_id=ctx.organization_id,
                workspace_id=ctx.workspace_id if ctx.is_workspace_scoped else None,
            ),
        }

    t_summary = token_tracker.get_mission_summary(m.id)
    return {
        "mission_id": m.id,
        "workspace_id": m.workspace_id,
        "goal": m.goal,
        "target": m.target,
        "status": m.status,
        "stopped_reason": m.stopped_reason,
        "duration_seconds": m.duration_seconds,
        "report": m.report or "",
        "token_usage": t_summary,
        "findings_count": len(m.findings or []),
        "flags_captured": m.flags_captured or [],
    }
