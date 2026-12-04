"""
DEPRECATED / LEGACY MODULE:
This module is superseded by app.services.provider_router (ProviderRouter).
Kept for backward-compatibility with legacy test runners.
"""
import re
import os
import shutil
import asyncio
import shlex
import logging
import time
import litellm
from app.core import config, vault
from typing import Dict, Tuple, Optional, List

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────────────────
# AegisCore Universal System Prompt
# ──────────────────────────────────────────────────────────────────────────────
HEXSTRIKE_SYSTEM_PROMPT = """You are the AegisCore Autonomous Agent. 

AGENTIC PROTOCOLS:
1. NO PLACEHOLDERS: NEVER use [GATEWAY_IP], <target>, etc. Use `ip route` to find the gateway IP first.
2. VARIABLE SUBSTITUTION: Use actual values found in history.
3. REASONING: Use `<|think|>` to plan.
4. EXECUTION: Use `<|execute|>command<|/execute|>`.

CTF & FILE-BASED CHALLENGES:
- If the goal mentions a local file (pcap, hash, binary, image) or a CTF platform (root-me, hackthebox):
  DO NOT target 127.0.0.1. DO NOT run nmap on localhost.
  Instead, find the file first using `find /home/kam/Downloads -name "*.pcap*"` or similar.
  Use the right tool for the file type:
  - pcap: tshark -r file.pcap -Y "ntlmssp" to extract NTLM hashes
  - hash: hashcat -m 5600 hash.txt wordlist.txt to crack
  - binary: file, strings, checksec, objdump to analyze
  - image: strings, exiftool, binwalk to extract hidden data

EXAMPLE:
<|think|>I need the gateway IP. I will run `ip route`.<|/think|>
<|execute|>ip route show | grep default<|/execute|>

<|think|>Gateway is 10.49.235.1. Port 53 is open. Instead of a generic scan, I will use `dnsrecon` for professional enumeration.<|/think|>
<|execute|>dnsrecon -r 10.49.235.1/24 -n 10.49.235.1<|/execute|>"""

# LiteLLM Configuration
litellm.telemetry = False
litellm.drop_params = True # Ignore unsupported parameters across different providers
litellm.set_verbose = False
if config.OPENROUTER_API_KEY:
    os.environ["OPENROUTER_API_KEY"] = config.OPENROUTER_API_KEY


# ──────────────────────────────────────────────────────────────────────────────
# Universal Switchboard
# ──────────────────────────────────────────────────────────────────────────────

def _resolve_active_org_id(
    organization_id: Optional[str] = None,
) -> Tuple[Optional[str], str]:
    """Return active validated (organization_id, user_identity) or (None, 'system').

    Fails closed without raising when no TenantContext is active, while still
    rejecting cross-tenant organization_id mismatches if a TenantContext is active.
    """
    from app.core.tenant_context import get_current_tenant_context

    ctx = get_current_tenant_context()
    if (
        ctx is None
        or not ctx.is_valid
        or not ctx.organization_id
        or not str(ctx.organization_id).strip()
    ):
        return None, "system"

    active_org = str(ctx.organization_id).strip()
    if organization_id is not None:
        clean_org = str(organization_id).strip()
        if clean_org != active_org:
            raise ValueError(
                f"Cross-tenant mismatch: explicit organization_id ({organization_id}) does not match active TenantContext organization ({active_org})"
            )
    caller_user = f"user:{ctx.user_id}" if ctx.user_id is not None else "system"
    return active_org, caller_user


def _is_vault_provider_configured(
    provider: str,
    organization_id: Optional[str],
    user: str,
    db=None,
) -> bool:
    if not organization_id:
        return False
    from app.core import vault
    return vault.is_provider_configured(
        provider,
        db=db,
        organization_id=organization_id,
        user=user,
    )


def _provider_ok(
    model: str,
    organization_id: Optional[str] = None,
    db=None,
) -> bool:
    """Provider-gating: a model is only eligible when its provider key is present."""
    active_org_id, caller_user = _resolve_active_org_id(organization_id)
    if model.startswith("gemini/"):
        return bool(config.GEMINI_API_KEY) or _is_vault_provider_configured("gemini", active_org_id, caller_user, db=db)
    if model.startswith("openrouter/"):
        return bool(config.HEXSTRIKE_CLOUD_API_KEY) or _is_vault_provider_configured("openrouter", active_org_id, caller_user, db=db)
    if model.startswith("deepseek/"):
        return bool(config.DEEPSEEK_API_KEY) or _is_vault_provider_configured("deepseek", active_org_id, caller_user, db=db)
    if model.startswith("anthropic/"):
        return bool(config.ANTHROPIC_API_KEY) or _is_vault_provider_configured("claude", active_org_id, caller_user, db=db) or _is_vault_provider_configured("anthropic", active_org_id, caller_user, db=db)
    if model.startswith("xai/"):
        return bool(config.XAI_API_KEY) or _is_vault_provider_configured("grok", active_org_id, caller_user, db=db) or _is_vault_provider_configured("xai", active_org_id, caller_user, db=db)
    if model.startswith("openai/"):
        return bool(os.getenv("OPENAI_API_KEY")) or _is_vault_provider_configured("openai", active_org_id, caller_user, db=db)
    if model.startswith("nvidia/"):
        return bool(os.getenv("NVIDIA_API_KEY"))
    if model.startswith("ollama/"):
        return not config.DISABLE_LOCAL_FALLBACK and bool(shutil.which("ollama"))
    return True


def get_candidate_models(
    organization_id: Optional[str] = None,
    db=None,
) -> List[str]:
    """Build the switchboard candidate queue from configured keys (deduplicated)."""
    active_org_id, caller_user = _resolve_active_org_id(organization_id)
    local_db = None
    query_db = db
    if active_org_id and query_db is None:
        from app.db.session import SessionLocal
        local_db = SessionLocal()
        query_db = local_db

    try:
        model_queue = [
            config.HEXSTRIKE_PRIMARY_MODEL,
            config.HEXSTRIKE_FALLBACK_MODEL,
        ]
        if (config.GEMINI_API_KEY or _is_vault_provider_configured("gemini", active_org_id, caller_user, db=query_db)) and "gemini/gemini-3.8-flash" not in model_queue:
            model_queue.append("gemini/gemini-3.8-flash")
        if (config.HEXSTRIKE_CLOUD_API_KEY or _is_vault_provider_configured("openrouter", active_org_id, caller_user, db=query_db)) and "openrouter/auto" not in model_queue:
            model_queue.append("openrouter/auto")
        if os.getenv("NVIDIA_API_KEY"):
            model_queue.append("nvidia/meta/llama-3.1-405b-instruct")
        if os.getenv("OPENAI_API_KEY") or _is_vault_provider_configured("openai", active_org_id, caller_user, db=query_db):
            model_queue.append("openai/gpt-4o-mini")
        if config.ANTHROPIC_API_KEY or _is_vault_provider_configured("claude", active_org_id, caller_user, db=query_db) or _is_vault_provider_configured("anthropic", active_org_id, caller_user, db=query_db):
            model_queue.append("anthropic/claude-3-haiku-20240307")
        if config.DEEPSEEK_API_KEY or _is_vault_provider_configured("deepseek", active_org_id, caller_user, db=query_db):
            model_queue.append("deepseek/deepseek-chat")
        if config.XAI_API_KEY or _is_vault_provider_configured("grok", active_org_id, caller_user, db=query_db) or _is_vault_provider_configured("xai", active_org_id, caller_user, db=query_db):
            model_queue.append("xai/grok-2-1212")
        if not config.DISABLE_LOCAL_FALLBACK and shutil.which("ollama"):
            model_queue.append("ollama/gemma:2b")
        seen = set()
        return [x for x in model_queue if not (x in seen or seen.add(x))]
    finally:
        if local_db is not None:
            local_db.close()


def resolve_model_alias(
    model: Optional[str],
    *,
    strict: bool = False,
) -> Optional[str]:
    """Delegate to the single canonical alias resolver in provider_router."""
    from app.services.provider_router import resolve_model_alias as _canonical_resolve
    return _canonical_resolve(model, strict=strict)


def _extract_provider_metadata(exc: Exception) -> Optional[Dict[str, object]]:
    """Delegate to the single authoritative provider metadata extractor."""
    from app.services.provider_router import extract_provider_metadata
    return extract_provider_metadata(exc)


async def call_litellm(
    message: str,
    system_prompt: Optional[str] = None,
    format_type: Optional[str] = None,
    organization_id: Optional[str] = None,
    model: Optional[str] = None,
    strict_model: bool = False,
) -> Dict[str, object]:
    """
    Unified entry point for AI reasoning using LiteLLM.
    Routes via the authoritative ProviderRouter (with tenant-isolated health
    and cooldown tracking) while preserving Stage 2 attribution & strictness.
    """
    import inspect
    from app.services.provider_router import (
        ProviderRouter,
        get_router,
        classify_failure_detail,
        POLICY_DENIED,
        APPLICATION_ERROR,
        STRUCTURED_OUTPUT,
        SCOPE_NONE,
    )

    final_system = system_prompt or HEXSTRIKE_SYSTEM_PROMPT
    active_org_id, caller_user = _resolve_active_org_id(organization_id)
    requested_model = (model or "").strip() or None

    router = get_router()
    _supports_plan_route = isinstance(router, ProviderRouter) or (
        hasattr(router, "plan_route")
        and inspect.iscoroutinefunction(getattr(router, "plan_route", None))
    )
    if _supports_plan_route:
        decision = await router.plan_route(
            requested_model=requested_model,
            strict_model=bool(strict_model),
            organization_id=active_org_id,
            candidate_loader=lambda org_id: get_candidate_models(organization_id=org_id),
        )
        resolved_model = decision.resolved_model
        model_queue = list(decision.model_queue)
        intended_primary = decision.intended_primary
        pre_demoted_from = decision.pre_demoted_from
    else:
        # Backward compatibility for minimal dummy routers in legacy unit tests.
        resolved_model = resolve_model_alias(requested_model, strict=bool(strict_model))
        if strict_model:
            if not resolved_model:
                raise ValueError(
                    "strict_model=True requires an explicit model name or configured HEXSTRIKE_PRIMARY_MODEL."
                )
            model_queue = [resolved_model]
            intended_primary = resolved_model
            pre_demoted_from = None
        else:
            candidates = get_candidate_models(organization_id=active_org_id)
            selected_queue = await router.select_models(candidates)
            if resolved_model:
                model_queue = [resolved_model] + [m for m in selected_queue if m != resolved_model]
                intended_primary = resolved_model
                pre_demoted_from = None
            else:
                model_queue = selected_queue
                intended_primary = selected_queue[0] if selected_queue else None
                pre_demoted_from = (
                    candidates[0]
                    if (
                        candidates
                        and router.in_cooldown(candidates[0])
                        and selected_queue
                        and selected_queue[0] != candidates[0]
                    )
                    else None
                )

    # [LOOP PREVENTION] - Process-global config.MISSION_HISTORY is disabled for tenant isolation
    history_context = ""

    messages = [
        {"role": "system", "content": final_system + history_context},
        {"role": "user", "content": message}
    ]

    import random
    import inspect

    _in_cd_accepts_org = "organization_id" in inspect.signature(router.in_cooldown).parameters
    _rec_ok_accepts_org = "organization_id" in inspect.signature(router.record_success).parameters
    _rec_fail_sig = inspect.signature(router.record_failure).parameters
    _rec_fail_accepts_org = "organization_id" in _rec_fail_sig

    def _is_cooling(m: str) -> bool:
        return (
            router.in_cooldown(m, organization_id=active_org_id)
            if _in_cd_accepts_org
            else router.in_cooldown(m)
        )

    all_cooling = bool(model_queue) and all(_is_cooling(m) for m in model_queue)
    last_error = None
    cooldown_skips: List[str] = []
    failed_attempts: List[Tuple[str, str]] = []
    start_time = time.time()
    for attempt, current_model in enumerate(model_queue):
        # Models in global or tenant cooldown are skipped when at least one non-cooling
        # candidate exists; if every candidate is cooling in non-strict mode, attempt
        # them in router-selected order as a last resort.
        is_cooling = _is_cooling(current_model)
        if is_cooling:
            if strict_model:
                raise RuntimeError(
                    f"Requested strict model '{current_model}' is currently in cooldown."
                )
            if not all_cooling:
                cooldown_skips.append(current_model)
                logger.info("AegisCore AI: Model %s in cooldown, skipping.", current_model)
                continue
        provider = vault.get_provider_for_model(current_model)
        if provider and active_org_id:
            api_key = vault.get_runtime_credential(
                provider,
                organization_id=active_org_id,
                user=caller_user,
            )
        else:
            api_key = None
        has_tenant_cred = bool(api_key)
        try:
            logger.info("AegisCore AI: Attempting reasoning via %s...", current_model)
            
            call_kwargs = {
                "model": current_model,
                "messages": messages,
                "temperature": 0.3,
                "max_tokens": config.AI_COMPLETION_MAX_TOKENS,
                "response_format": {"type": "json_object"} if format_type == "json" else None,
                "num_retries": 0,
                "request_timeout": config.AI_COMPLETION_TIMEOUT,
            }
            if api_key:
                call_kwargs["api_key"] = api_key

            response = await litellm.acompletion(**call_kwargs)
            latency = time.time() - start_time

            full_text = response.choices[0].message.content
            if full_text is None or not full_text.strip():
                # P15: an empty completion carries zero information — treat
                # it like any other provider failure and FAILOVER to the
                # next model in the queue instead of returning emptiness
                # upstream (this previously stalled missions when a provider
                # degraded mid-run).
                logger.warning("AegisCore AI: Model %s returned empty content; failing over.", current_model)
                try:
                    if _rec_fail_accepts_org:
                        await router.record_failure(
                            current_model,
                            "empty content",
                            organization_id=active_org_id,
                            has_tenant_credential=has_tenant_cred,
                        )
                    else:
                        await router.record_failure(current_model, "empty content")
                except Exception:
                    pass
                failed_attempts.append((current_model, "empty_content"))
                last_error = "empty content"
                if strict_model:
                    break
                continue

            raw_reported = getattr(response, "model", None)
            actual_model = (
                raw_reported.strip()
                if isinstance(raw_reported, str) and raw_reported.strip()
                else None
            )
            actual_model_verified = actual_model is not None
            model_used = actual_model or current_model

            # P7 MODEL-QUALITY instrumentation: per-completion usage line
            # & TokenAccounting integration
            _prompt_tok = 0
            _comp_tok = 0
            _reasoning_tok = 0
            _total_tok = 0
            try:
                _u = getattr(response, "usage", None)
                _cd = getattr(_u, "completion_tokens_details", None) if _u else None
                _prompt_tok = int(getattr(_u, "prompt_tokens", 0) or 0) if _u else 0
                _comp_tok = int(getattr(_u, "completion_tokens", 0) or 0) if _u else 0
                _reasoning_tok = int(getattr(_cd, "reasoning_tokens", 0) or 0)
                _total_tok = int(getattr(_u, "total_tokens", 0) or (_prompt_tok + _comp_tok)) if _u else 0
                logger.info(
                    "AI_USAGE model=%s latency_ms=%d prompt_tokens=%s "
                    "completion_tokens=%s reasoning_tokens=%s total_tokens=%s",
                    model_used, int(latency * 1000),
                    _prompt_tok, _comp_tok, _reasoning_tok, _total_tok)
                from app.nexus.token_tracker import token_tracker
                token_tracker.record_call(
                    model=model_used,
                    prompt_tokens=_prompt_tok,
                    completion_tokens=_comp_tok,
                    reasoning_tokens=_reasoning_tok,
                    operation="chat",
                    latency_ms=latency * 1000.0,
                )
            except Exception:
                pass
            
            # Extract tags
            thought = ""
            thought_match = re.search(r"<|think|>(.*?)(?:<|/think|>|$)", full_text, re.DOTALL)
            if thought_match:
                thought = (thought_match.group(1) or "").strip()
            
            command = ""
            cmd_match = re.search(r"<|execute|>(.*?)(?:<|/execute|>|$)", full_text, re.DOTALL)
            if cmd_match:
                command = (cmd_match.group(1) or "").strip()
                _cmd_base = shlex.split(command)[0].lower() if command else ""
                _allowed_commands = {
                    "nmap","masscan","rustscan","nikto","whatweb","wpscan","gobuster","dirb",
                    "ffuf","wfuzz","dalfox","nuclei","sqlmap","hydra","medusa","hashcat","john",
                    "searchsploit","msfvenom","sshpass","ssh","socat","ncat","python3","python",
                    "curl","wget","tcp_interact","ping","traceroute","arp-scan","netdiscover",
                    "ip","iw","iwconfig","ss","netstat","route","openssl","whois","dig","host",
                    "nslookup","theHarvester","recon-ng","strings","binwalk","exiftool","file",
                    "objdump","nm","readelf","gdb","ls","cat","grep","awk","sed","echo","head",
                    "tail","sort","uniq","wc","cut","tr","base64","md5sum","sha256sum","find",
                    "locate","which","checksec","dnsrecon","dnsenum","fierce","enum4linux",
                    "tshark","tcpdump","capinfos","radare2","r2","proxychains",
                    "run_nmap","run_feroxbuster","run_httpx","run_dirsearch","run_katana",
                }
                if _cmd_base and _cmd_base not in _allowed_commands:
                    _logger = logging.getLogger(__name__)
                    _logger.warning("AI model suggested blocked command '%s' via <|execute|>. Blocked.", _cmd_base)
                    command = ""
            
            _SAFE_ALLOWED = _allowed_commands if cmd_match else set()
            
            # Clean up the response text for display
            clean_response = re.sub(r"<\|think\|>.*?<\|/think\|>", "", full_text, flags=re.DOTALL)
            clean_response = re.sub(r"<\|execute\|>.*?<\|/execute\|>", "", clean_response, flags=re.DOTALL).strip()
            
            if _rec_ok_accepts_org:
                await router.record_success(current_model, latency, organization_id=active_org_id)
            else:
                await router.record_success(current_model, latency)
            did_fallback = (not strict_model) and bool(
                (intended_primary and current_model != intended_primary)
                or cooldown_skips
                or failed_attempts
                or pre_demoted_from
            )
            fallback_from: Optional[str] = None
            fallback_reason: Optional[str] = None
            if did_fallback:
                if cooldown_skips and cooldown_skips[0] == intended_primary:
                    fallback_from = cooldown_skips[0]
                    fallback_reason = "cooldown"
                elif failed_attempts:
                    fallback_from, fallback_reason = failed_attempts[0]
                elif cooldown_skips:
                    fallback_from = cooldown_skips[0]
                    fallback_reason = "cooldown"
                elif pre_demoted_from:
                    fallback_from = pre_demoted_from
                    fallback_reason = "cooldown"
                else:
                    fallback_from = intended_primary
                    fallback_reason = "failover"
            return {
                "thought": thought,
                "response": clean_response or full_text,
                "command": command,
                "requested_model": requested_model,
                "resolved_model": resolved_model,
                "selected_model": current_model,
                "actual_model": actual_model,
                "actual_model_verified": actual_model_verified,
                "model_used": model_used,
                "fallback": did_fallback,
                "fallback_from": fallback_from,
                "fallback_reason": fallback_reason,
                "latency": latency,
                "usage": {
                    "prompt_tokens": _prompt_tok,
                    "completion_tokens": _comp_tok,
                    "reasoning_tokens": _reasoning_tok,
                    "total_tokens": _total_tok,
                    "million_tokens": round(_total_tok / 1_000_000.0, 6),
                },
            }
            
        except Exception as e:
            safe_err = vault.redact_secrets(str(e))
            logger.error("AegisCore AI: Model %s failed: %s", current_model, safe_err)
            last_error = safe_err
            provider_meta = _extract_provider_metadata(e)
            detail = classify_failure_detail(
                safe_err,
                organization_id=active_org_id,
                has_tenant_credential=has_tenant_cred,
                provider_metadata=provider_meta,
                exc=e,
            )
            if detail.category in (POLICY_DENIED, APPLICATION_ERROR):
                break
            if detail.degrades_health and detail.scope != SCOPE_NONE:
                failed_attempts.append((current_model, detail.category))
                if _rec_fail_accepts_org:
                    await router.record_failure(
                        current_model,
                        safe_err,
                        organization_id=active_org_id,
                        has_tenant_credential=has_tenant_cred,
                        provider_metadata=provider_meta,
                        exc=e,
                    )
                else:
                    await router.record_failure(current_model, safe_err)
            elif detail.category == STRUCTURED_OUTPUT:
                # Telemetry/failover without degrading tenant or global cooldowns.
                failed_attempts.append((current_model, detail.category))
            if strict_model:
                break
            
            # Jittered back-off before trying next model (capped at 4s)
            wait_time = min(2 ** attempt, 4) + random.uniform(0.5, 1.5)
            logger.info("Rate-limit protection: Backing off for %.2fs...", wait_time)
            await asyncio.sleep(wait_time)
            continue # Try next model in queue
        finally:
            del api_key

    tried = ", ".join(model_queue)
    detail_err = last_error or "All candidate models unavailable or in cooldown"
    raise Exception(f"All models in the switchboard failed. Tried: {tried or 'none'}. Last error: {detail_err}")

async def call_local_gemma(
    message: str,
    system_prompt: Optional[str] = None,
    format_type: Optional[str] = None,
    organization_id: Optional[str] = None,
    model: Optional[str] = None,
    strict_model: bool = False,
) -> Dict[str, object]:
    """Legacy wrapper for compatibility with existing modules."""
    return await call_litellm(
        message,
        system_prompt,
        format_type,
        organization_id=organization_id,
        model=model,
        strict_model=strict_model,
    )
