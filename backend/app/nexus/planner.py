"""P4-C mission planner: validation-first, evidence-backed mission execution.

The planner owns the full ReAct mission loop:

* ``create_initial_plan`` — model-generated plan via the provider router,
  with a deterministic fallback when no provider is available (never silent).
* ``execute_step`` — typed-command execution through the security gate
  (CommandProposal -> validate_exec_request -> exec_gate), P3-B failed-
  strategy memory with duplicate prevention, P4-C per-tool budget cap,
  deterministic evidence/flag capture and plateau tracking.
* ``reflect`` — LLM reflection over structured context (objective phase,
  potential findings, budget status, mission scope, execution policy,
  strategy memory, available capabilities). Early completion is blocked
  while high-confidence candidates remain unvalidated (P4-C.2).
* ``run_mission`` — the mission loop: loop-top time-budget and confirmation
  checks, cheap probe insertion, the deterministic validation chain
  (P4-C.2: inserted validation steps execute immediately with NO
  intervening reflection), then reflection. MIN_ITERATIONS, plateau and
  iteration caps bound the loop.
"""
import asyncio
import hashlib
import inspect
import json
import logging
import os
import re
import shlex
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.core.command_proposal import proposal_from_command_string
from app.core.config import (
    HITL_APPROVAL_REQUIRED,
    HEXSTRIKE_PRIMARY_MODEL,
    MCP_BRIDGE_ENABLED,
    NEXUS_MAX_ITERATIONS,
    TOOL_MAX_EXECUTION_SECONDS,
)
from app.core import config as _config
from app.core.exec_gate import ExecRequest, GateDenied, exec_gate, validate_exec_request
from app.nexus.capabilities import TOOL_CATEGORIES
from app.nexus.capability_ranking import render_capability_prompt_stateful
from app.nexus.evidence import EvidenceStore, sync_state_evidence
from app.nexus.execution_outcome import (
    ALTERNATIVES,
    ExecutionOutcome,
    FailedStrategyMemory,
    FailureType,
    MissionContext,
    outcome_from_denial,
    outcome_from_result,
    _target_key,
)
from app.nexus.memory_compressor import MemoryCompressor
from app.nexus.models import MissionState, MissionStep
from app.nexus.models_validated import MissionPlan, ReflectionResult
from app.nexus.preflight import preflight_check
from app.nexus.observer import observe
from app.nexus.prompts import E4B_PLANNER_PROMPT, REFLECTION_PROMPT
from app.nexus.router import (
    generate_ai_response,
    generate_validated,
    get_model_name,
    route_task,
)
from app.nexus.synthesis import synthesize_findings
from app.nexus.validation import (
    budget_status_render,
    candidate_render,
    capture_flags,
    capture_retrieved_credentials,
    cheap_validation_probe,
    confirmed_vulnerability,
    estimated_next_step_cost,
    extract_endpoint_facts,
    js_bundle_mining_step,
    next_validation_step,
    objective_requirements,
    objective_requirements_met,
    pending_validation_candidates,
    queued_validation_step,
    remaining_mission_time,
    update_objective_phase,
    update_potential_findings,
    validation_result_facts,
)
from app.nexus.validation_intent import (
    http_request_post_argv,
    local_fetch_post_argv,
    rewrite_blocked_http_argv,
)

logger = logging.getLogger(__name__)

MIN_ITERATIONS = 3


def normalize_local_http_fetch_command(command: str) -> str:
    """Normalize common model syntax variations for local_http_fetch into standard URL form."""
    if not command or "local_http_fetch" not in command:
        return command
    command = re.sub(r"`+", "", command).strip()
    parts = command.split()
    if not parts or parts[0] != "local_http_fetch":
        return command
    # Form: local_http_fetch <host> <port> <path>
    if len(parts) >= 4 and not parts[1].startswith("-") and not parts[1].startswith("http"):
        host, port, path = parts[1], parts[2], parts[3]
        if port.isdigit() and (path.startswith("/") or path == "/"):
            rest = " ".join(parts[4:])
            return f"local_http_fetch http://{host}:{port}{path}" + (f" {rest}" if rest else "")
    # Form: local_http_fetch <host:port/path>
    elif len(parts) >= 2 and not parts[1].startswith("-") and not parts[1].startswith("http"):
        tok = parts[1]
        if ":" in tok or tok.startswith("localhost") or tok.startswith("127."):
            rest = " ".join(parts[2:])
            return f"local_http_fetch http://{tok}" + (f" {rest}" if rest else "")
    return command


async def _default_callback(event: str, data: dict):
    pass


def extract_json(text: str) -> str:
    """Robustly extracts the first JSON object from a string."""
    if not text:
        return ""
    text = text.strip()
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1:
        return text[start : end + 1]
    return text


def _generate_fallback_plan(goal: str, target: str) -> List[Dict[str, Any]]:
    """Generate a safe default plan when AI models are unavailable."""
    from app.nexus.target_resolver import resolve_target_pipeline
    resolved = resolve_target_pipeline(target, goal)
    if resolved.is_unresolved:
        return []

    goal_lower = goal.lower()
    steps: List[Dict[str, Any]] = []

    ssh_user = None
    ssh_pass = None
    ssh_host = None
    ssh_port = "22"
    tcp_port = None
    tcp_host = None

    if resolved.canonical_asset:
        if resolved.canonical_asset.authenticated_user:
            ssh_user = resolved.canonical_asset.authenticated_user
        if resolved.canonical_asset.host and resolved.canonical_asset.host not in ("127.0.0.1", "localhost"):
            ssh_host = resolved.canonical_asset.host

    ssh_match = re.search(r"ssh.*?(\w+@[\w.-]+)", f"{goal} {target}")
    if ssh_match and not (ssh_user and ssh_host):
        parts = ssh_match.group(1).split("@")
        if len(parts) == 2:
            ssh_user = parts[0]
            ssh_host = parts[1]


    import os as _os

    if not ssh_host:
        ssh_host = _os.environ.get("AEGISCORE_FALLBACK_SSH_HOST") or _os.environ.get("HEXSTRIKE_FALLBACK_SSH_HOST")
    if not ssh_user:
        ssh_user = _os.environ.get("AEGISCORE_FALLBACK_SSH_USER") or _os.environ.get("HEXSTRIKE_FALLBACK_SSH_USER")
    if not ssh_pass:
        ssh_pass = _os.environ.get("AEGISCORE_FALLBACK_SSH_PASS") or _os.environ.get("HEXSTRIKE_FALLBACK_SSH_PASS")
    ssh_port = _os.environ.get("AEGISCORE_FALLBACK_SSH_PORT") or _os.environ.get("HEXSTRIKE_FALLBACK_SSH_PORT", "22")

    if ssh_port != "22":
        port_match = re.search(r"Port\s*(\d{4,5})", goal)
        if port_match:
            ssh_port = port_match.group(1)

    port_match = re.search(r"Port\s*(\d{4,5})", goal)
    if port_match:
        tcp_port = port_match.group(1)
        tcp_host = ssh_host

    port_match2 = re.search(r"port\s*(\d{4,5})", goal_lower)
    if port_match2 and not tcp_port:
        tcp_port = port_match2.group(1)
        tcp_host = ssh_host

    import string as _s

    password_match = re.search(r"[Pp]assword\s+(\S+)", goal)
    if password_match:
        ssh_pass = password_match.group(1).rstrip(_s.punctuation)


    # Check if target is an explicit network address or host (IP, hostname, URL)
    url_m = re.search(r"https?://[^\s'\"]+", f"{goal} {target}")
    is_target_ip_or_host = bool(
        target and target not in ("osint_entity", "osint", "local_ctf_challenge")
        and (
            re.match(r'^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$', target)
            or re.match(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?$', target)
            or target.startswith(("http://", "https://"))
        )
    )

    # OSINT & Entity reconnaissance fallback (ONLY if not a network host and target is osint_entity or explicit person query):
    is_osint = (
        (target in ("osint_entity", "osint"))
        or (not is_target_ip_or_host and any(w in goal_lower for w in ("osint", "whois", "person", "someone", "somwane", "profile", "username", "dossier", "footprint", "identity", "sherlock", "theharvester")))
    )
    if is_osint and not is_target_ip_or_host and not url_m:
        name_match = re.search(r'(?:name\s+is|named|user\s+is|username\s+is|find\s+me\s+in\s+the\s+internet\s+somwane\s+his\s+name\s+is|find|search)\s+([a-zA-Z\s]+?)(?:\s+(?:from|in|on|at|with)|$)', goal, re.I)
        raw_name = name_match.group(1).strip() if name_match else ""
        raw_tokens = [t.lower() for t in re.findall(r'[a-zA-Z0-9]+', raw_name) if t.lower() not in ("me", "in", "the", "internet", "someone", "somwane", "his", "her", "name", "is", "a", "an", "person")]
        handles = []
        if len(raw_tokens) >= 2:
            handles.append("".join(raw_tokens[:2]))
            handles.append("".join(raw_tokens))
            if len(raw_tokens) >= 3 and len(raw_tokens[2]) >= 4:
                handles.append(raw_tokens[2])
        elif len(raw_tokens) == 1 and len(raw_tokens[0]) >= 3:
            handles.append(raw_tokens[0])
        if not handles:
            fallback_tokens = [t.lower() for t in re.findall(r'[a-zA-Z0-9]{3,}', goal) if t.lower() not in ("find", "search", "internet", "someone", "somwane", "profile", "person")]
            handles = fallback_tokens[:2] if fallback_tokens else ["target_entity"]

        osint_steps = []
        for idx, handle in enumerate(handles[:2], 1):
            osint_steps.append({
                "id": idx,
                "description": f"OSINT: Enumerate active digital footprint and social profiles for handle '{handle}'",
                "tool": "sherlock",
                "command": f"sherlock --local --timeout 10 {handle}",
            })
        domain_match = re.search(r'\b([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b', goal)
        if domain_match:
            dom = domain_match.group(1)
            osint_steps.append({
                "id": len(osint_steps) + 1,
                "description": f"OSINT: Harvest public emails and endpoints for domain {dom}",
                "tool": "theharvester",
                "command": f"theHarvester -d {dom} -b duckduckgo,bing",
            })
        return osint_steps

    if ssh_user and ssh_host and ("ssh" in goal_lower or target not in ("", "127.0.0.1")):
        steps.append({
            "id": 1,
            "description": "List files on remote host via SSH",
            "tool": "sshpass",
            "command": f"sshpass -p '{ssh_pass}' ssh -o StrictHostKeyChecking=no -p {ssh_port} {ssh_user}@{ssh_host} 'ls -la'",
        })
        steps.append({
            "id": 2,
            "description": "Read source code or check binary properties",
            "tool": "sshpass",
            "command": f"sshpass -p '{ssh_pass}' ssh -o StrictHostKeyChecking=no -p {ssh_port} {ssh_user}@{ssh_host} 'cat Makefile'",
        })

    if tcp_port and tcp_host:
        steps.append({
            "id": len(steps) + 1,
            "description": f"Connect to TCP service on {tcp_host}:{tcp_port} and examine the protocol",
            "tool": "nc",
            "command": f"nc -v -w 5 {tcp_host} {tcp_port}",
        })
    elif "challenge" in goal_lower or "root-me" in goal_lower:
        _host = ssh_host or "challenge04.root-me.org"
        steps.append({
            "id": len(steps) + 1,
            "description": "Probe TCP service on standard CTF port 61093",
            "tool": "nc",
            "command": f"nc -v -w 5 {_host} 61093",
        })

    if steps:
        return steps

    # Classify target to select domain-appropriate methodology & tools
    from app.nexus.target_classifier import classify_target, TargetType
    classification = classify_target(goal=goal, target=target)

    # Resolve target host
    _host_match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', f"{target} {goal}")
    _target_host = _host_match.group(0) if _host_match else (target.split("://")[-1].split("/")[0].split(":")[0].strip() or (resolved.canonical_asset.host if resolved.canonical_asset and resolved.canonical_asset.host else "127.0.0.1"))

    # Extract any port references in goal or target
    found_ports = re.findall(r'\b(?:port\s+|ports\s+|:)?(\d{2,5})\b', f"{goal} {target}")
    valid_ports = [p for p in found_ports if 1 <= int(p) <= 65535 and p not in ("192", "168", "100", "10", "127", "0")]

    if classification.target_type == TargetType.IOT_EMBEDDED:
        iot_ports = ",".join(valid_ports[:12]) if valid_ports else "6465,6466,6467,8008,8009,8443,9000,36245,38205,56789,56790"
        p3_cmd = f"curl -s http://{_target_host}:8008/setup/eureka_info" if "8008" in iot_ports else (f"openssl s_client -connect {_target_host}:8009 </dev/null" if "8009" in iot_ports else f"nc -v -w 5 {_target_host} {valid_ports[0] if valid_ports else '8008'}")
        p3_tool = "curl" if "8008" in iot_ports else ("openssl" if "8009" in iot_ports else "nc")
        p3_desc = "Interrogate Google Cast setup metadata via eureka_info API" if "8008" in iot_ports else "Inspect TLS certificate on appliance port"
        return [
            {"id": 1, "description": f"Verify IoT device identity and reachability on {_target_host}",
             "tool": "nmap", "command": f"nmap -sn {_target_host}"},
            {"id": 2, "description": f"Targeted TCP port scan on embedded listener ports for {_target_host}",
             "tool": "nmap", "command": f"nmap -n -Pn -sV -p {iot_ports} {_target_host}"},
            {"id": 3, "description": p3_desc, "tool": p3_tool, "command": p3_cmd},
            {"id": 4, "description": "Check TLS handshake and encryption parameters on device port",
             "tool": "openssl", "command": f"openssl s_client -connect {_target_host}:{valid_ports[1] if len(valid_ports) > 1 else '8009'} </dev/null"},
        ]

    if classification.target_type == TargetType.NETWORK_INFRASTRUCTURE:
        infra_ports = ",".join(valid_ports[:10]) if valid_ports else "21,22,23,53,80,161,443,1900,5000"
        return [
            {"id": 1, "description": f"Verify gateway reachability for {_target_host}",
             "tool": "ping", "command": f"ping -c 2 {_target_host}"},
            {"id": 2, "description": f"Scan infrastructure and management ports on {_target_host}",
             "tool": "nmap", "command": f"nmap -n -Pn -sV -p {infra_ports} {_target_host}"},
            {"id": 3, "description": f"Interrogate system MIBs via SNMP on {_target_host}",
             "tool": "snmpwalk", "command": f"snmpwalk -v 2c -c public {_target_host} system"},
            {"id": 4, "description": f"Inspect gateway administration banner on {_target_host}",
             "tool": "curl", "command": f"curl -s -I http://{_target_host}/"},
        ]

    if classification.target_type == TargetType.WINDOWS_HOST:
        win_ports = ",".join(valid_ports[:8]) if valid_ports else "135,139,445,3389,88,389,5985"
        return [
            {"id": 1, "description": f"Verify host reachability for {_target_host}",
             "tool": "ping", "command": f"ping -c 2 {_target_host}"},
            {"id": 2, "description": f"Scan Windows core services and discover OS version on {_target_host}",
             "tool": "nmap", "command": f"nmap -n -Pn -p {win_ports} --script=smb-os-discovery {_target_host}"},
            {"id": 3, "description": f"Enumerate SMB shares and null sessions on {_target_host}",
             "tool": "smbmap", "command": f"smbmap -H {_target_host}"},
            {"id": 4, "description": f"Inspect RDP encryption levels and NLA enforcement on {_target_host}",
             "tool": "nmap", "command": f"nmap -n -Pn -p 3389 --script=rdp-enum-encryption {_target_host}"},
        ]

    if classification.target_type == TargetType.LINUX_SERVER:
        lin_ports = ",".join(valid_ports[:8]) if valid_ports else "21,22,25,80,443,873,2049,2375"
        return [
            {"id": 1, "description": f"Verify Linux server reachability for {_target_host}",
             "tool": "ping", "command": f"ping -c 2 {_target_host}"},
            {"id": 2, "description": f"Scan listening server daemons on {_target_host}",
             "tool": "nmap", "command": f"nmap -n -Pn -sV -p {lin_ports} {_target_host}"},
            {"id": 3, "description": f"Inspect SSH service banner on {_target_host}",
             "tool": "nc", "command": f"nc -v -w 5 {_target_host} 22"},
        ]

    if classification.target_type == TargetType.DATABASE_SERVICE:
        db_ports = ",".join(valid_ports[:6]) if valid_ports else "1433,1521,3306,5432,6379,27017"
        first_db_port = valid_ports[0] if valid_ports else "3306"
        return [
            {"id": 1, "description": f"Verify database host reachability for {_target_host}",
             "tool": "ping", "command": f"ping -c 2 {_target_host}"},
            {"id": 2, "description": f"Scan database listeners on {_target_host}",
             "tool": "nmap", "command": f"nmap -n -Pn -sV -p {db_ports} {_target_host}"},
            {"id": 3, "description": f"Probe database service banner on port {first_db_port}",
             "tool": "nc", "command": f"nc -v -w 5 {_target_host} {first_db_port}"},
        ]

    if classification.target_type == TargetType.GENERAL_HOST:
        gen_ports = ",".join(valid_ports[:8]) if valid_ports else "21,22,80,443,445,3389,8008,8080"
        return [
            {"id": 1, "description": f"Verify host reachability for {_target_host}",
             "tool": "ping", "command": f"ping -c 2 {_target_host}"},
            {"id": 2, "description": f"Bounded port sweep and service discovery on {_target_host}",
             "tool": "nmap", "command": f"nmap -n -Pn -sV --version-light -p {gen_ports} {_target_host}"},
            {"id": 3, "description": f"Initial protocol banner check on {_target_host}",
             "tool": "nc", "command": f"nc -v -w 5 {_target_host} 80"},
        ]

    # TargetType.WEB_APPLICATION fallback:
    url_m = re.search(r"https?://[^\s'\"]+", f"{goal} {target}")
    if not url_m and target and any(f":{p}" in target for p in ("80", "443", "3000", "8000", "8080", "5000", "8443", "4000")):
        _web_host_m = re.search(r"[a-zA-Z0-9.-]+:\d+", target)
        if _web_host_m:
            url_m = _web_host_m

    if not url_m and any(w in goal_lower for w in ("juice", "shop", "juiceshop")):
        raw_matched = "http://127.0.0.1:3000"
    elif url_m:
        raw_matched = url_m.group(0)
    else:
        raw_matched = f"http://{_target_host}:80"

    if not raw_matched.startswith(("http://", "https://")):
        raw_matched = f"http://{raw_matched}"
    from urllib.parse import urlsplit as _urlsplit
    _u = _urlsplit(raw_matched)
    _host = _u.hostname or "127.0.0.1"
    _port = _u.port or (443 if _u.scheme == "https" else 80)
    _base = f"{_u.scheme}://{_host}:{_port}"
    return [
        {"id": 1, "description": f"Fetch homepage of {_base} with headers",
         "tool": "curl", "command": f"curl -s -i {_base}/"},
        {"id": 2, "description": f"Fingerprint service on port {_port}",
         "tool": "nmap", "command": f"nmap -sV -p {_port} --script=http-title,http-server-header {_host}"},
        {"id": 3, "description": "Check robots.txt for hidden paths",
         "tool": "curl", "command": f"curl -s {_base}/robots.txt"},
        {"id": 4, "description": "Enumerate common web paths",
         "tool": "gobuster",
         "command": ("gobuster dir -u " + _base +
                     " -w /usr/share/wordlists/dirb/common.txt -t 20 -b 404 --no-error")},
    ]




from contextvars import ContextVar

_ai_analysis_ctx: ContextVar[Optional[tuple[Optional[str], Optional[str], str]]] = ContextVar(
    "aegiscore_ai_analysis", default=None
)


def _current_ai_analysis_scope() -> tuple[Optional[str], Optional[str], bool]:
    """Resolve active (org_id, ws_id, valid) for tenant-isolated preliminary AI analysis."""
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is None:
        return None, None, True

    ctx = get_current_tenant_context()
    if ctx is None or not getattr(ctx, "is_valid", False):
        return None, None, False
    org_id = getattr(ctx, "organization_id", None)
    ws_id = getattr(ctx, "workspace_id", None)
    if not org_id or not isinstance(org_id, str) or not org_id.strip():
        return None, None, False
    if not ws_id or not isinstance(ws_id, str) or not ws_id.strip():
        return None, None, False
    return org_id.strip(), ws_id.strip(), True


def set_ai_analysis(analysis: str):
    org_id, ws_id, valid = _current_ai_analysis_scope()
    if not valid:
        raise ValueError("TENANT_CONTEXT_INVALID: Cannot store AI analysis without valid workspace context")
    if not analysis:
        _ai_analysis_ctx.set(None)
    else:
        _ai_analysis_ctx.set((org_id, ws_id, analysis))


def get_ai_analysis() -> str:
    entry = _ai_analysis_ctx.get(None)
    if not entry:
        return ""
    stored_org, stored_ws, text = entry
    cur_org, cur_ws, valid = _current_ai_analysis_scope()
    if not valid:
        return ""
    if (stored_org, stored_ws) != (cur_org, cur_ws):
        return ""
    return text or ""


DIAGNOSTIC_KEYWORDS = [
    "what is your", "what are your", "tell me about yourself",
    "maximum context", "context window", "how many tokens",
    "what models", "list every tool", "max iteration",
    "max length", "rate limit", "environment variable",
    "list all", "your capacity", "your limits", "your max",
    "can you execute", "how many concurrent",
]


# ── Module-level helpers (P4-C / P5-C / P6-F contracts) ──────────────────────

_SSHPASS_PLACEHOLDERS = ("None", "<PASSWORD>", "YOUR_PASSWORD", "PASSWORD",
                         "password", "CHANGE_ME")

# "The password you are looking for is: <cred>" — the canonical CTF readme
# phrasing for a retrieved credential. Only 8-64 alphanumeric tokens match.
_PASSWORD_EXTRACT_RE = re.compile(
    r"[Pp]assword[^\n]{0,80}?(?:is|:|=)\s+([A-Za-z0-9]{8,64})")

_SSHPASS_P_VALUE_RE = re.compile(r"(sshpass\s+-p\s+)(['\"]?)([^\s'\"]+)(\2)")


def _extract_ssh_password_candidates(text: str) -> List[str]:
    """Deterministic credential candidates from observed mission text.

    Only matches the canonical \"password ... is: <token>\" phrasing so a
    random word in tool output can never be mistaken for a credential.
    """
    if not text:
        return []
    return list(dict.fromkeys(_PASSWORD_EXTRACT_RE.findall(text)))


def _rewrite_unobtained_sshpass_password(step: MissionStep, state: MissionState) -> None:
    """Rewrite placeholder or unobtained passwords in sshpass commands with
    available credentials.

    Two deterministic sources, in order:
      1. AEGISCORE_FALLBACK_SSH_PASS (legacy HEXSTRIKE_FALLBACK_SSH_PASS) —
         substitutes placeholder tokens only.
      2. Evidence-grounded candidates — when the step's password was NEVER
         user-provided (goal) NOR observed in mission outputs/evidence, and
         the observed text contains a retrieved credential, the step is
         rewritten to that credential. This never overrides a credential the
         user supplied or one the agent has already seen.
    """
    if not step or not step.command or "sshpass" not in step.command:
        return
    m = _SSHPASS_P_VALUE_RE.search(step.command)
    if not m:
        return
    current = (m.group(3) or "").strip("'\"")
    goal_lower = (state.goal or "").lower()
    observed = "\n".join(
        [s.output or "" for s in state.steps] + list(state.evidence))

    import os as _os
    ssh_pass = _os.environ.get("AEGISCORE_FALLBACK_SSH_PASS") or _os.environ.get("HEXSTRIKE_FALLBACK_SSH_PASS")
    if (not current or current in _SSHPASS_PLACEHOLDERS) and ssh_pass:
        step.command = _SSHPASS_P_VALUE_RE.sub(
            lambda mm: f"{mm.group(1)}{mm.group(2)}{ssh_pass}{mm.group(4)}",
            step.command)
        return

    candidates = _extract_ssh_password_candidates(observed)
    if not candidates:
        return
    if current.lower() in goal_lower:
        return
    if current in observed and current.lower() != candidates[0].lower():
        return
    step.command = _SSHPASS_P_VALUE_RE.sub(
        lambda mm: f"{mm.group(1)}{mm.group(2)}{candidates[0]}{mm.group(4)}",
        step.command)


def _redact_sshpass_passwords(text: str) -> str:
    """Scrub raw passwords from sshpass command strings for model prompts, logs, and callbacks."""
    from app.core.secret_redaction import redact_sshpass_commands
    return redact_sshpass_commands(text)



def _apply_mission_context(state: MissionState, target: Optional[str]) -> None:
    """Record the target's operational context (scope, network mode) on the
    state without clobbering an existing context (P6-F blackbox contract)."""
    if state.mission_context:
        return
    try:
        state.mission_context = MissionContext.from_target(target or "").to_dict()
    except Exception:
        state.mission_context = {}


def _mission_scope_allowed(step: MissionStep, state: MissionState) -> Tuple[bool, str]:
    """P5-C scope guard: filesystem tools may only touch the mission target's
    files when the goal explicitly hints at local-file analysis."""
    _FILESYSTEM_TOOLS = {
        "ls", "cat", "head", "tail", "strings", "file", "find", "grep", "sed",
        "awk", "objdump", "readelf", "checksec", "tar", "unzip", "base64",
        "xxd", "hexdump", "stat", "du", "tree", "dd", "sha256sum", "md5sum",
        "exiftool", "binwalk", "foremost",
    }
    _PROTECTED_PATH_MARKERS = ("/home/", "/root/", "/etc/", "/var/", "/usr/",
                               "/opt/", "/boot/", "/srv/", "/tmp/")
    _SCOPE_HINT_KEYWORDS = ("download", "binary", "analyze the file",
                            "source code", "pcap", "hash", "forensic",
                            "challenge file", "local file", "examine the file",
                            "challenge binary", "inspect the file")
    if not step.command:
        return True, ""
    parts = shlex.split(step.command)
    tool = parts[0] if parts else (step.tool or "")
    if tool not in _FILESYSTEM_TOOLS:
        return True, ""
    goal = (state.goal or "").lower()
    if any(h in goal for h in _SCOPE_HINT_KEYWORDS):
        return True, ""
    _target = (state.target or "").strip()
    _remote = _target and _target not in ("127.0.0.1", "localhost",
                                          "local_ctf_challenge")
    if _remote:
        return False, ("[SCOPE_DENIED] local filesystem access is outside this "
                       "remote-target mission; stay on the mission target.")
    if "/var/www" in (step.command or ""):
        return True, ""
    if any(m in (step.command or "") for m in _PROTECTED_PATH_MARKERS):
        return False, ("[SCOPE_DENIED] host filesystem access is outside this "
                       "mission's scope; stay within the mission target.")
    return True, ""


def _pending_validation(state: MissionState) -> Optional[MissionStep]:
    """The next deterministic validation step: an already-queued probe or
    validation step is authoritative; otherwise generate one for the top
    pending candidate (P4-C.2).

    P14 fallthrough: when the top candidate cannot produce a step (e.g. its
    single validation class is exhausted on an already-fetched asset), the
    chain advances to the next actionable candidates instead of stalling —
    this is what previously starved API endpoints behind static-asset
    candidates. Bounded by VALIDATION_FALLTHROUGH_CANDIDATES."""
    queued = queued_validation_step(state)
    if queued is not None:
        return queued
    # Autonomous Hardening: VALIDATION_READY candidates take highest precedence!
    from app.nexus.validation_controller import (
        STATE_VALIDATION_READY,
        evaluate_candidate_readiness,
    )
    pending = pending_validation_candidates(state)
    from app.core import config as _cfg
    fallthrough_limit = max(1, int(getattr(_cfg, "VALIDATION_FALLTHROUGH_CANDIDATES", 8)))

    # Evaluate readiness for un-evaluated candidates so high-confidence/context-rich candidates promote
    for pf in pending:
        if getattr(pf, "validation_state", "") in ("", "UNTESTED", "CANDIDATE"):
            try:
                evaluate_candidate_readiness(state, pf)
            except Exception:
                pass

    ready_candidates = [
        p for p in pending
        if getattr(p, "validation_state", "") == STATE_VALIDATION_READY
        or getattr(p, "confidence", 0.0) >= 0.5
        or getattr(p, "priority", "") == "high"
    ]
    for pf in ready_candidates[:fallthrough_limit]:
        step = next_validation_step(state, pf)
        if step is not None:
            from app.nexus.validation import CATEGORY_TO_VALIDATOR_MAP
            if not getattr(pf, "proposed_validator", ""):
                pf.proposed_validator = CATEGORY_TO_VALIDATOR_MAP.get(pf.category, step.tool)
            state.validators_selected_count = getattr(state, "validators_selected_count", 0) + 1
            from app.nexus.validation import emit_validator_lifecycle_event
            emit_validator_lifecycle_event(
                state, "SELECTED",
                validator_id=pf.proposed_validator,
                candidate_id=pf.id,
                target=pf.target,
                metadata={"category": pf.category},
            )
            return step

    # ── Phase 7 fix (area 4): JS entry-bundle mining runs when no candidates are immediately validation-ready
    try:
        from app.nexus.validation import js_bundle_mining_step
        mine = js_bundle_mining_step(state)
        if mine is not None:
            return mine
    except Exception:
        pass

    if not pending:
        if is_full_pentest_mission(state):
            try:
                from app.nexus.recon_scheduler import BugBountyScheduler
                bbs_step = BugBountyScheduler.schedule_next_step(state)
                if bbs_step is not None:
                    return bbs_step
            except Exception:
                pass
        return None
    for pf in pending[:fallthrough_limit]:
        step = next_validation_step(state, pf)
        if step is not None:
            from app.nexus.validation import CATEGORY_TO_VALIDATOR_MAP
            if not getattr(pf, "proposed_validator", ""):
                pf.proposed_validator = CATEGORY_TO_VALIDATOR_MAP.get(pf.category, step.tool)
            state.validators_selected_count = getattr(state, "validators_selected_count", 0) + 1
            from app.nexus.validation import emit_validator_lifecycle_event
            emit_validator_lifecycle_event(
                state, "SELECTED",
                validator_id=pf.proposed_validator,
                candidate_id=pf.id,
                target=pf.target,
                metadata={"category": pf.category},
            )
            return step

    # Autonomous Bug Bounty Recon & Pipeline Scheduler fallback
    if is_full_pentest_mission(state):
        try:
            from app.nexus.recon_scheduler import BugBountyScheduler
            bbs_step = BugBountyScheduler.schedule_next_step(state)
            if bbs_step is not None:
                return bbs_step
        except Exception:
            pass

    return None


def is_full_pentest_mission(state: MissionState) -> bool:
    """True when the mission is configured or prompted as a full penetration test.
    A full penetration test continues to discover and validate multiple findings
    across OWASP categories rather than halting on the very first confirmed vulnerability.
    CTF missions (capture flag, retrieve password/credential/answer) are NOT pentest missions.
    """
    if not state:
        return False
    if getattr(state, "is_full_pentest", False) or getattr(state, "full_pentest_mode", False):
        return True
    from app.nexus.benchmark import is_benchmark_mode
    if is_benchmark_mode(state):
        return True

    # Deterministic CTF requirements from goal text
    reqs = objective_requirements(state)
    if "capture_flag" in reqs or "retrieve_credential" in reqs or "retrieve_answer" in reqs:
        return False

    # Pure CTF objective types (flag capture, credential theft, access acquisition)
    ctf_obj = getattr(state, "ctf_objective", None)
    if ctf_obj is not None:
        otype = getattr(ctf_obj, "objective_type", "")
        if otype in ("FLAG_CAPTURE", "EVIDENCE_COLLECTION", "ACCESS_ACQUISITION"):
            return False

    goal = (getattr(state, "goal", "") or "").lower()
    if any(k in goal for k in (
        "full pentest", "penetration test", "full penetration", "pentest",
        "all vulnerabilities", "owasp", "audit", "security audit", "vulnerabilities",
        "security assessment", "autonomous security", "security evaluation", "benchmark"
    )):
        return True
    if "validate_vulnerability" in reqs:
        if any(single in goal for single in (
            "the vulnerability", "the flaw", "a vulnerability",
            "the vulnerable", "vulnerable component", "intentionally vulnerable"
        )):
            return False
        return True

    return False



def is_step_skipped_by_memory(state: MissionState, step: MissionStep) -> Tuple[bool, str]:
    """Check if a step matches an already confirmed test signature on the unchanged target."""
    from app.nexus.benchmark import is_benchmark_mode
    if is_benchmark_mode(state):
        return False, ""
    sec_mem = getattr(state, "security_memory", None)
    if not sec_mem or not isinstance(sec_mem, dict):
        return False, ""
    if sec_mem.get("is_fingerprint_changed", False):
        return False, ""
    skipped_sigs = sec_mem.get("skipped_test_signatures") or set()
    if not skipped_sigs:
        return False, ""

    cmd = (getattr(step, "command", "") or "").strip()
    if not cmd:
        return False, ""

    from app.services.security_memory import normalize_endpoint_path
    meth = "POST" if ("-m POST" in cmd or "--method POST" in cmd) else "GET"
    target_url = ""
    for p in cmd.split():
        if p.startswith(("http://", "https://")):
            target_url = p
            break
    if not target_url:
        target_url = getattr(state, "target", "") or ""
    ep = normalize_endpoint_path(target_url)

    # Parse step hypothesis class (vulnerability family) for semantic matching
    step_category = (getattr(step, "hypothesis_class", "") or
                     getattr(step, "category", "") or "").strip().lower()

    for sig in skipped_sigs:
        parts = sig.split("|")
        if len(parts) >= 4:
            # Signature format: METHOD|endpoint|family|validator[|param:X|role:Y|auth:Z]
            s_meth, s_ep, s_fam, s_val = parts[0], parts[1], parts[2], parts[3]
            if s_meth == meth and s_ep == ep:
                # A confirmed finding means this FAMILY is done for this
                # method+endpoint on an unchanged target.  Different families
                # on the same endpoint remain eligible.
                #
                # Match when: (a) step's own category matches the confirmed
                # family, OR (b) the validator or family name appears in the
                # command, OR (c) for well-known endpoints like login, the
                # command contains characteristic payloads for that family.
                family_match = (
                    # Direct category match
                    (step_category and step_category == s_fam)
                    # Validator name appears in the command
                    or s_val in cmd
                    # Family name appears in the command
                    or s_fam in cmd
                    # Login-specific payload heuristics for auth/sqli families
                    or ("login" in ep
                        and s_fam in ("web_authentication", "sql_injection")
                        and any(payload in cmd for payload in
                                ("' OR", "'--", "OR '1'='1", "admin@",
                                 "' or ", "or 1=1", "admin'--")))
                )
                if family_match:
                    return True, (
                        f"duplicate test skipped: previously confirmed "
                        f"finding ({s_fam}/{s_val}) on unchanged target "
                        f"(sig: {sig})"
                    )
    return False, ""


def pentest_min_findings_quota(state: MissionState = None) -> int:
    """Configured target quota of confirmed findings for pentest missions."""
    _configured_min = int(getattr(_config, "PENTEST_MIN_CONFIRMED_FINDINGS", 0))
    return _configured_min if _configured_min > 0 else 5


def pentest_target_findings_met(state: MissionState) -> bool:
    """True when full pentest mode has confirmed its configured quota of findings."""
    _confirmed_count = max(
        getattr(state, "hypotheses_confirmed_count", 0),
        len([f for f in getattr(state, "findings", [])
             if getattr(f, "validation_status", "") == "confirmed"
             or getattr(f, "finding_status", "") == "confirmed"]),
    )
    return _confirmed_count >= pentest_min_findings_quota(state)


def should_continue_assessment(state: MissionState) -> bool:
    """Coverage-aware continuation decision for autonomous assessment.
    
    A single confirmed finding alone must never return false (complete) in full-pentest mode
    while meaningful untested attack surfaces, pending candidates, or complementary capabilities remain.
    """
    # 1. Hard runtime budget reached (including finalization reserve on bounded full missions)
    if remaining_mission_time(state) <= 0:
        return False
    _reserve_report = float(
        getattr(state, "finalization_reserve", 0.0)
        or getattr(_config, "PLAN_REPORT_RESERVE_SECONDS", 45.0)
        or 45.0
    )
    if (
        not getattr(state, "no_time_limit", False)
        and 0.0 < float(getattr(state, "max_duration", 0.0) or 0.0) < 999999.0
        and float(getattr(state, "max_duration", 0.0) or 0.0) > _reserve_report * 2
        and remaining_mission_time(state) <= _reserve_report
    ):
        return False

    # 2. Provider failure requires termination
    if getattr(state, "ai_error", "") and getattr(state, "provider_fatal_failure", False):
        return False

    # 3. Explicit single-goal mission behavior
    # For single-goal missions (e.g. specifically requested single vulnerability validation or CTF flag),
    # confirmation of the target vulnerability or objective completion terminates as requested.
    if not (is_full_pentest_mission(state) or getattr(state, "is_benchmark", False)):
        from app.nexus.validation import confirmed_vulnerability, objective_requirements_met
        has_confirmed = (
            confirmed_vulnerability(state) is not None
            or getattr(state, "hypotheses_confirmed_count", 0) > 0
            or any(
                getattr(f, "validation_status", "") == "confirmed"
                or getattr(f, "finding_status", "") == "confirmed"
                for f in getattr(state, "findings", [])
            )
        )
        if has_confirmed or objective_requirements_met(state):
            return False

    # 4. Check pending validation candidates
    from app.nexus.validation import pending_validation_candidates
    pending = pending_validation_candidates(state)
    if pending:
        return True

    # 5. Check meaningful untested attack surfaces
    from app.nexus.surface_tracker import (
        untested_high_value_surfaces,
        get_untested_surfaces,
        has_meaningful_untested_surface,
        has_untested_complementary_capabilities,
        registry as surface_registry,
    )
    if has_meaningful_untested_surface(state):
        return True

    # 6. Check unprobed newly discovered attack surfaces (e.g. endpoints from application facts)
    af = getattr(state, "application_facts", {}) or {}
    probed_urls = set(getattr(state, "probed_urls", []) or [])
    for _facts in af.values():
        if isinstance(_facts, dict):
            for _e in _facts.get("endpoints") or []:
                ep_path = _e.get("path") or ""
                if ep_path and not any(ep_path in u for u in probed_urls):
                    return True

    # 7. Check useful complementary capabilities for untested surfaces
    if has_untested_complementary_capabilities(state):
        return True

    # 7.5 Check if BugBountyScheduler has scheduled priority steps remaining
    try:
        from app.nexus.recon_scheduler import BugBountyScheduler
        if BugBountyScheduler.schedule_next_step(state) is not None:
            return True
    except Exception:
        pass

    # 8. Check if remaining queued steps exist that are not redundant
    if state.current_step < len(state.steps):
        return True

    # 9. All meaningful surfaces and capabilities tested -> genuine plateau reached
    return False


def reassess_after_discovery(state: MissionState, planner: Optional[Any] = None, event_kind: str = "") -> Dict[str, Any]:
    """Additive Section 8: Reassess after every confirmed finding or important discovery.
    
    1. evidence update
    2. attack-surface update
    3. capability suitability update
    4. priority recomputation
    5. candidate refresh
    6. validation queue refresh
    7. planner tool ranking refresh & telemetry update
    """
    from app.nexus.surface_tracker import registry as surface_registry, surface_priority
    from app.nexus.tool_telemetry import update_tool_telemetry

    # 1. Evidence update
    try:
        from app.nexus.synthesis import synthesize_findings
        synthesize_findings(state)
    except Exception as e:
        logger.warning("synthesize_findings failed: %s", e)

    # 2. Attack-surface update & mark tested status
    reg = surface_registry(state)
    if event_kind in ("confirmed_vulnerability", "reflect_confirmed"):
        for f in getattr(state, "findings", []):
            aff = getattr(f, "affected_asset", "")
            if aff:
                for s in reg.values():
                    if s.get("path") and s["path"] in aff:
                        s["validation_state"] = "CONFIRMED"
                        s["status"] = "tested"

    # 3. Capability suitability update (token vault, parameters)
    update_objective_phase(state)

    # 4. Priority recomputation
    for s in reg.values():
        s["priority"] = surface_priority(state, s.get("path", ""), s.get("host", ""))

    # 5. Candidate refresh
    try:
        update_potential_findings(state)
    except Exception as e:
        logger.warning("update_potential_findings failed: %s", e)

    # 6. Validation queue refresh
    # 7. Planner tool ranking refresh & telemetry update
    telem = update_tool_telemetry(state)
    return telem


def _mission_hostport(state: MissionState) -> str:
    """Host:port of the mission target (for the surface registry)."""
    t = getattr(state, "target", "") or ""
    if "://" in t:
        from urllib.parse import urlsplit
        return urlsplit(t).netloc
    return t


def _step_target_path(step: MissionStep) -> str:
    """Path the step acted on (for surface activity tracking). Derives from
    the first http(s) URL in the command, else the first path-like token."""
    cmd = step.command or ""
    m = re.search(r"https?://\S+", cmd)
    if m:
        from urllib.parse import urlsplit
        try:
            u = urlsplit(m.group(0).strip("\"'"))
            return (u.path or "/") + (f"?{u.query}" if u.query else "")
        except Exception:
            pass
    m = re.search(r"(?:^|\s)(/[a-zA-Z0-9_][a-zA-Z0-9_./\-]*)?", cmd)
    return m.group(1) if m and m.group(1) else "/"


def _step_target_of(state: MissionState, step: MissionStep) -> str:
    """Full target URL/path of a step (for discovery-depth threading)."""
    cmd = step.command or ""
    m = re.search(r"https?://\S+", cmd)
    if m:
        return m.group(0).strip("\"'")
    m = re.search(r"(?:^|\s)(/[a-zA-Z0-9_][a-zA-Z0-9_./\-]*)?", cmd)
    if m and m.group(1):
        return m.group(1)
    return state.target or ""


# P15: semantic classes whose tools legitimately need long scan windows
# (killing them produced neither evidence nor a verdict).
_SCANNER_STRATEGIES = ("directory_enumeration", "vuln_scanning",
                       "service_discovery")


# ── P17: session token vault ─────────────────────────────────────────────────

# Expanded to capture common auth API shapes:
# {"token":"..."}  {"access_token":"..."}  {"authentication":{"token":"..."}}
# Juice Shop returns {"authentication":{"token":"eyJ..."}}
_VAULT_TOKEN_RE = re.compile(
    r"(?:\"access_token\"|\"token\"|\"bearerToken\"|\"id_token\")"
    r"\s*:\s*\"([A-Za-z0-9_\-\.]{16,2000})\"")
_VAULT_COOKIE_RE = re.compile(
    r"set-cookie:\s*([A-Za-z0-9_\-]+=[^;\r\n]{8,200})", re.I)


def _vault_host_of(url_or_target: str) -> str:
    from urllib.parse import urlsplit
    t = url_or_target or ""
    if "://" in t:
        return urlsplit(t).netloc.lower()
    return t.split("/")[0].lower() if t else ""


def vault_capture(state: MissionState, url: str, output: str,
                  status_code: int, step_id: int = 0) -> bool:
    """Capture session material from a successful auth-style response into
    the same-host vault. Deterministic patterns only; values live in an
    exclude=True field and are never serialized. Returns True on capture."""
    from app.nexus.auth_context import capture_auth_context
    ctx = capture_auth_context(state, url, output, status_code, step_id=step_id)
    return ctx is not None


def vault_headers_for(state: MissionState, argv: List[str],
                      target: str) -> Optional[Dict[str, str]]:
    """Same-host vaulted headers for local_http_fetch, curl, or http_request (None when
    the vault is empty, the tool differs, or the host differs).

    Lab-scope extension: loopback aliases (127.0.0.1, localhost) and
    lab-private IPs (172.17.x.x etc.) are treated as the same vault
    host — a JWT captured from 127.0.0.1:3000 is injected into a
    request to localhost:3000 or 172.17.0.1:3000 and vice-versa.
    """
    if not argv:
        return None
    tool = argv[0]
    if tool not in ("local_http_fetch", "curl", "http_request", "ffuf", "dirsearch", "nuclei", "sqlmap"):
        return None
    url = next((a for a in argv[1:] if a.startswith("http")), "") or target
    # Do not inject auth headers when intentionally probing login endpoint with injection payload
    if "/rest/user/login" in url and any(p in " ".join(argv) for p in ("--data", "-d", "password", "email", "' OR", "1'='1")):
        return None
    from app.nexus.auth_context import resolve_auth_headers
    return resolve_auth_headers(state, url)


def _tool_path_key(argv: List[str], hypothesis_class: str = "") -> str:
    """Stage 3: canonical structural cell (probe_identity.py) — METHOD,
    host, path-base, parameter name and hypothesis class are identity;
    values/fragments are not. Replaces the old query-stripped path key
    whose single bucket both allowed cosmetic repeats and killed the first
    meaningful payload variant."""
    try:
        from app.nexus.probe_identity import structural_cell_argv
        return structural_cell_argv(argv, hypothesis_class)
    except Exception:
        try:
            path = _step_target_path(MissionStep(id=0, description="",
                                                 command=" ".join(argv)))
        except Exception:
            path = ""
        return f"{argv[0] if argv else '?'}|{(path or '/').split('?')[0]}"


def _hypothesis_class_of_step(step: MissionStep) -> str:
    """Stage 3: the hypothesis class a validation step belongs to, parsed
    from its deterministic description ("validation: <class> on <target>")."""
    desc = (step.description or "").strip()
    if desc.startswith("validation:") and " on " in desc:
        return desc[len("validation:"):].split(" on ", 1)[0].strip()
    return ""


def _adaptive_suppressed(state: MissionState, argv: List[str],
                         hypothesis_class: str = "") -> bool:
    """P16 (cell-scoped since Stage 3): True when the same probe FAMILY —
    tool + method + endpoint + parameter + class — already produced
    ADAPTIVE_SUPPRESS_THRESHOLD consecutive valueless results. A different
    parameter or class on the same endpoint is a DIFFERENT family and is
    never suppressed by this streak."""
    from app.core import config as _c
    key = _tool_path_key(argv, hypothesis_class)
    entry = (getattr(state, "tool_path_results", None) or {}).get(key)
    if not entry:
        return False
    return int(entry.get("streak", 0)) >= int(_c.ADAPTIVE_SUPPRESS_THRESHOLD)


def _record_tool_path_result(state: MissionState, argv: List[str],
                             valuable: bool,
                             hypothesis_class: str = "",
                             was_denied: bool = False) -> None:
    """Update the bounded per-cell streak after execution. A valuable
    result (net-new evidence) resets the streak; cap keeps the map small.

    Gate-denied steps (was_denied=True) do NOT increment the streak:
    a GateDenied is a policy decision about the TOOL, not evidence that
    the ENDPOINT is exhausted. Only valueless HTTP responses from the
    application itself count toward suppression.
    """
    if was_denied:
        # Policy denial: don't penalise the endpoint — the agent should
        # pivot to a different tool, not be locked out of the endpoint.
        return
    from app.core import config as _c
    m = getattr(state, "tool_path_results", None)
    if m is None:
        m = {}
        state.tool_path_results = m
    if len(m) >= 400:
        # evict the coldest half (deterministic)
        for k in sorted(m, key=lambda k: float(m[k].get("last_ts", 0)))[:200]:
            m.pop(k, None)
    key = _tool_path_key(argv, hypothesis_class)
    e = m.setdefault(key, {"streak": 0, "last_ts": 0.0})
    if valuable:
        e["streak"] = 0
    else:
        e["streak"] = int(e.get("streak", 0)) + 1
    e["last_ts"] = time.time()


# P15: tools whose installed CLI requires a MODE SUBCOMMAND but whose
# documented legacy shape omits it. The gate spec accepts both shapes; the
# rewrite keeps older (still-proposed) invocations executable.
_MODE_SUBCOMMAND_DEFAULTS: Dict[str, str] = {"gobuster": "dir"}


def _normalize_mode_subcommand_argv(argv: List[str]) -> List[str]:
    """Deterministic argv normalization: `gobuster -u X -w Y` becomes
    `gobuster dir -u X -w Y`. Only fires when the second token is NOT
    already a mode word — never alters anything else."""
    if not argv or len(argv) < 2:
        return argv
    mode = _MODE_SUBCOMMAND_DEFAULTS.get(argv[0])
    if not mode:
        return argv
    if argv[1].startswith("-"):
        return [argv[0], mode] + list(argv[1:])
    return argv


def _step_budget_seconds(state: MissionState, tool: Optional[str]) -> int:
    """Per-class step budget: wordlist scanners get the scanner budget,
    everything else the default; both clamped to NEXUS_STEP_TIMEOUT and to
    half the mission's remaining time (so a single step can never consume
    the whole budget). Pure arithmetic over config + mission telemetry."""
    from app.core import config as _c
    budget = float(_c.TOOL_TIMEOUT_DEFAULT)
    try:
        from app.nexus.validation_control import strategy_for
        if strategy_for(tool or "") in _SCANNER_STRATEGIES:
            budget = float(_c.TOOL_TIMEOUT_SCANNERS)
    except Exception:
        pass
    budget = min(budget, float(_c.NEXUS_STEP_TIMEOUT))
    _t = str(getattr(state, "target", "") or "").lower()
    if getattr(state, "target_is_loopback", False) or "127.0.0.1" in _t or "localhost" in _t or "::1" in _t:
        budget = min(budget, 45.0)
    remaining = remaining_mission_time(state)
    if remaining > 0:
        budget = min(budget, max(30.0, remaining * 0.5))
    return max(30, int(budget))


def plateau_stop_triggered(state: MissionState,
                           min_iterations: int = MIN_ITERATIONS) -> bool:
    """Stop when the mission is stuck producing no new evidence."""
    # Never stop on plateau if there are unexecuted planned steps queued
    if state.current_step < len(state.steps) and any(
        getattr(s, "status", "pending") == "pending"
        for s in (getattr(state, "steps", []) or [])[state.current_step:]
    ):
        return False

    q = getattr(state, "mission_queue", None)
    if q is not None and hasattr(q, "ready") and callable(q.ready):
        if len(q.ready()) > 0:
            return False

    # In full pentest mode, do not stop on plateau if unhandled candidates or unexplored surfaces remain
    from app.nexus.deterministic_provider import is_fake_provider_active
    if not is_fake_provider_active() and is_full_pentest_mission(state) and not pentest_target_findings_met(state):
        pfs = getattr(state, "potential_findings", []) or []
        unhandled = [p for p in pfs if getattr(p, "validation_state", "") not in ("CONFIRMED", "REFUTED", "BLOCKED", "CANCELLED") and not getattr(p, "failure_reason", "")]
        if unhandled:
            return False
        # Plateaus must not be indefinitely suppressed by low-priority/boilerplate assets
        if int(getattr(state, "plateau_streak", 0)) < 3:
            from app.nexus.surface_tracker import get_untested_surfaces
            if get_untested_surfaces(state, min_score=0.6):
                return False

    # Requirement 10: A VALIDATING or VALIDATION_READY candidate must prevent
    # "plateau" termination unless it is explicitly completed, refuted, blocked,
    # cancelled, or skipped with a structured reason.
    for pf in (getattr(state, "potential_findings", []) or []):
        st = getattr(pf, "validation_state", "")
        if st in ("VALIDATING", "VALIDATION_READY"):
            reason = getattr(pf, "failure_reason", "")
            if not reason:
                return False

    # Multi-port coverage: do not stop on plateau if discovered services remain unassessed
    try:
        from app.nexus.service_inventory import has_unassessed_services
        if has_unassessed_services(state):
            return False
    except Exception:
        pass

    return int(getattr(state, "plateau_streak", 0)) >= 3 and int(
        getattr(state, "iteration", 0)) >= min_iterations




async def _evaluate_objective(planner: "Planner", state: MissionState) -> None:
    """Phase 4: deterministic objective evaluation after every executed step.
    Pure state update + bounded redacted WS telemetry; never execution."""
    try:
        from app.nexus.ctf_objective import evaluate_objective
        for ev in evaluate_objective(state):
            await planner._emit("objective", ev)
    except Exception:
        pass


def _candidate_key_of_step(state: MissionState, step: MissionStep) -> Optional[str]:
    """The candidate key ("category|target") a deterministic validation step
    validates, parsed from its description ("validation: <cat> on <target>" or
    "probe: <cat> on <target>").
    Returns None for probe steps and unknown descriptions (no control)."""
    # Prefer structured metadata if present
    vk = getattr(step, "validation_candidate_key", None)
    if vk and isinstance(vk, str) and vk.strip():
        return vk.strip()

    desc = (step.description or "")
    prefix = None
    if desc.startswith("validation:"):
        prefix = "validation:"
    elif desc.startswith("probe:"):
        prefix = "probe:"
    if prefix is None:
        return None
    body = desc[len(prefix):].strip()
    if " on " not in body:
        return None
    category, _, target = body.partition(" on ")
    category = category.strip()
    target = (target or "").strip()
    from app.nexus.validation_control import candidate_key
    return candidate_key(category, target)


def _apply_chain_control(planner: "Planner", state: MissionState,
                         pf_key: str, step: MissionStep,
                         n_before: int, elapsed: float) -> Optional[Dict]:
    """P8: classify one deterministic validation attempt, apply the result to
    the candidate tracker, record telemetry (state + WS), and return the
    redactable event payload (None when the step did not map to a candidate)."""
    from app.nexus.validation_control import apply_validation_control, candidate_key_of
    pf = next((c for c in state.potential_findings
               if candidate_key_of(c) == pf_key or f"{c.category}|{c.target}" == pf_key), None)
    if pf is None:
        return None
    state.validator_invocations_count = getattr(state, "validator_invocations_count", 0) + 1
    outcome = getattr(step, "outcome", None) or {}
    success = bool(outcome.get("success"))
    output = getattr(step, "output", None) or ""
    event = apply_validation_control(
        state, pf, getattr(step, "tool", None) or "",
        success, len(state.evidence_items) - n_before, output,
        elapsed=elapsed, outcome=outcome)
    res_cls = str(event.get("result_class") or "").upper()
    from app.nexus.validation_controller import (
        transition_validation_state,
        STATE_CONFIRMED,
        STATE_REFUTED,
        STATE_BLOCKED,
        STATE_VALIDATION_READY,
        STATE_VALIDATING,
        STATE_UNTESTED,
    )
    from app.nexus.validation import VALIDATOR_REGISTRY, register_validator_result

    if res_cls == "CONFIRMED":
        step_tool = getattr(step, "tool", "") or ""
        # Check if an authentic validator result already exists for this candidate
        trusted_vr = next((
            r for r in (getattr(state, "validator_results", []) or [])
            if r.get("candidate_id") == pf.id
            and (r.get("outcome") == "CONFIRMED" or r.get("result_class") == "CONFIRMED")
            and r.get("is_trusted", False)
            and r.get("validator_id") in VALIDATOR_REGISTRY
        ), None)

        if trusted_vr is not None:
            v_id = trusted_vr.get("validator_id")
            try:
                if pf.validation_state == STATE_CONFIRMED:
                    pass
                else:
                    if pf.validation_state not in (STATE_VALIDATING, STATE_VALIDATION_READY):
                        if pf.validation_state == STATE_UNTESTED:
                            transition_validation_state(pf, STATE_VALIDATION_READY, reason="advancing unvalidated candidate", state=state)
                        elif pf.validation_state == STATE_BLOCKED:
                            transition_validation_state(pf, STATE_VALIDATION_READY, reason="unblocking candidate for validation", state=state)
                        transition_validation_state(pf, STATE_VALIDATING, reason="executing validator", state=state)
                    transition_validation_state(
                        pf, STATE_CONFIRMED,
                        reason=f"{v_id} confirmed {pf.category}",
                        state=state,
                        validator_record=trusted_vr,
                    )
                state.hypotheses_confirmed_count = getattr(state, "hypotheses_confirmed_count", 0) + 1
                state.hypotheses_validated_count = getattr(state, "hypotheses_validated_count", 0) + 1
                state.validator_successes_count = getattr(state, "validator_successes_count", 0) + 1
            except Exception as e:
                logger.warning("transition_validation_state failed for candidate %s: %s", pf.id, e)
        elif step_tool in VALIDATOR_REGISTRY or (step_tool in ("local_http_fetch", "validator") and pf.category in ("web_authentication", "sql_injection", "xss", "ssrf")):
            # The tool that actually executed is a registered validator or authorized probe tool
            _v_map = {
                "web_authentication": "auth_bypass_probe",
                "sql_injection": "sqli_error_oracle",
                "xss": "xss_reflection",
                "ssrf": "ssrf_self_reference",
            }
            v_id = step_tool if step_tool in VALIDATOR_REGISTRY else _v_map.get(pf.category, "flag_capture")
            fact_val = output if (output and ("confirmed" in output or "FLAG" in output)) else f"{v_id} confirmed {pf.category} on {pf.target}"
            if v_id == "auth_bypass_probe" and not fact_val.lower().startswith("authentication bypass confirmed"):
                fact_val = f"authentication bypass confirmed on {pf.target}"
            elif v_id == "sqli_error_oracle" and not fact_val.lower().startswith("sql injection confirmed"):
                fact_val = f"sql injection confirmed on {pf.target}"
            try:
                reg_res = register_validator_result(
                    state,
                    validator_id=v_id,
                    target=pf.target,
                    fact=fact_val,
                    evidence_refs=list(pf.evidence_refs),
                    result_class="CONFIRMED",
                    tool=step_tool,
                    candidate_id=pf.id,
                )
                if reg_res.get("accepted"):
                    state.hypotheses_confirmed_count = getattr(state, "hypotheses_confirmed_count", 0) + 1
                    state.hypotheses_validated_count = getattr(state, "hypotheses_validated_count", 0) + 1
                    state.validator_successes_count = getattr(state, "validator_successes_count", 0) + 1
                    try:
                        if pf.validation_state == STATE_CONFIRMED:
                            pass
                        else:
                            if pf.validation_state not in (STATE_VALIDATING, STATE_VALIDATION_READY):
                                if pf.validation_state == STATE_UNTESTED:
                                    transition_validation_state(pf, STATE_VALIDATION_READY, reason="advancing unvalidated candidate", state=state)
                                elif pf.validation_state == STATE_BLOCKED:
                                    transition_validation_state(pf, STATE_VALIDATION_READY, reason="unblocking candidate for validation", state=state)
                                transition_validation_state(pf, STATE_VALIDATING, reason="executing validator", state=state)
                            transition_validation_state(
                                pf, STATE_CONFIRMED,
                                reason=f"{v_id} confirmed {pf.category}",
                                state=state,
                                validator_record=reg_res.get("record"),
                            )
                    except Exception as e:
                        logger.warning("transition_validation_state failed for candidate %s: %s", pf.id, e)
            except Exception as e:
                logger.warning("register_validator_result failed for candidate %s: %s", pf.id, e)
        else:
            # Refuse synthetic validator invention: step tool did not possess confirmation authority
            logger.warning(
                "Synthetic provenance refused: step tool '%s' is not in VALIDATOR_REGISTRY and no trusted probe result exists for candidate %s.",
                step_tool, pf.id,
            )
            transition_validation_state(
                pf, STATE_VALIDATION_READY,
                reason=f"step tool {step_tool} is unverified; requires registered validator",
            )
    elif res_cls in ("VALIDATED", "INFORMATIVE"):
        transition_validation_state(pf, STATE_VALIDATION_READY, reason=f"interim {res_cls}")
        state.hypotheses_validated_count = getattr(state, "hypotheses_validated_count", 0) + 1
        state.validator_successes_count = getattr(state, "validator_successes_count", 0) + 1
    elif res_cls in ("REFUTED", "ABANDON"):
        transition_validation_state(pf, STATE_REFUTED, reason=res_cls)
        state.hypotheses_rejected_count = getattr(state, "hypotheses_rejected_count", 0) + 1
    else:
        transition_validation_state(pf, STATE_BLOCKED, reason=f"validator outcome {res_cls}")

    # P15: mission-wide strategy health (cross-candidate doom detection)
    try:
        from app.nexus.validation_control import record_strategy_outcome
        record_strategy_outcome(state, str(event.get("strategy") or ""),
                                str(event.get("result_class") or ""),
                                int(event.get("new_evidence") or 0))
    except Exception as e:
        logger.warning(f"strategy health update failed: {e}")
    # P9 telemetry: candidate score + surface state + selection reason, so
    # the trace shows WHY this candidate was chosen over the alternatives
    # (e.g. "untested high-value surface ... outranks stale candidate").
    from app.nexus.surface_tracker import (
        candidate_surface_bonus,
        selection_reason,
        surface_status_for_target,
        untested_high_value_surfaces,
    )
    event["candidate_score"] = round(
        float(event.get("confidence_before", 0.0))
        + candidate_surface_bonus(state, pf.target), 3)
    _ss = surface_status_for_target(state, pf.target)
    event["surface_priority"] = _ss["surface_priority"]
    event["surface_status"] = ("tested" if _ss["surface_tested"]
                               else "untested")
    event["surface_value_class"] = _ss["surface_value_class"]
    event["surface_failed_tests"] = _ss["surface_failed_tests"]
    event["selection_reason"] = selection_reason(
        state, pf.target, float(event.get("confidence_before", 0.0)))
    if untested_high_value_surfaces(state):
        event["untested_high_value_surfaces"] = len(
            untested_high_value_surfaces(state))
    # ── P16 telemetry linkage: evidence_id → objective_id → chain_id ──
    # Enough context to reconstruct WHY this validation ran and WHAT it fed.
    event["objective_id"] = pf.id
    event["evidence_ids"] = list((pf.evidence_refs or [])[:6])
    event["chain_id"] = ""
    for _c in getattr(state, "attack_chains", None) or []:
        if any(nid == f"candidate:{pf.category}|{pf.target}"
               for nid in _c.node_ids):
            event["chain_id"] = _c.chain_id
            break
    state.validation_events.append(dict(event))
    return event


def note_iteration_cap_stop(state: MissionState) -> None:
    """Stage 0 (reasoning study §12/§19): the loop broke because the hard
    extension bound was hit — record that honestly instead of letting
    finalize_mission_status label it "plan_exhausted" (which previously
    conflated an iteration-cap break with genuine plan starvation)."""
    state.status = "incomplete"
    state.stopped_reason = "iteration_cap_reached"


def _request_binding_from_argv(argv: List[str], tool: str) -> tuple:
    """Stage 1: derive (request_url, http_method) from a step's argv.

    Local HTTP fetches and bounded browser observations carry a direct request
    identity; other tools remain unbound rather than being wrongly scoped to
    the mission root."""
    if tool not in ("local_http_fetch", "browser_observe") or not argv:
        return "", ""
    url = next((a for a in argv if isinstance(a, str)
                and a.startswith("http")), "")
    method = ""
    for i, a in enumerate(argv):
        if a in ("-m", "--method") and i + 1 < len(argv):
            method = str(argv[i + 1]).upper()
            break
    return url, method or "GET"


def finalize_mission_status(state: MissionState) -> None:
    """Settle the final mission status when the loop ended without an explicit
    verdict: preserved failures/explicit-incompletes, never an unearned
    COMPLETE (P4-B.9 / P5-C DEFECT 3)."""
    try:
        _settle_mission_status_inner(state)
    finally:
        _sync_terminal_classification(state)


def _settle_mission_status_inner(state: MissionState) -> None:
    if state.status == "failed":
        return
    if state.stopped_reason and state.stopped_reason not in ("", "unknown", "plan_exhausted"):
        return
    reqs = objective_requirements(state)
    pending_hyps = pending_validation_candidates(state)

    if reqs and not objective_requirements_met(state):
        state.status = "incomplete"
        state.stopped_reason = "VALIDATION_INCOMPLETE" if pending_hyps else "plan_exhausted"
        return

    if state.status == "complete":
        return
    if state.status == "incomplete" and state.stopped_reason and state.stopped_reason != "plan_exhausted":
        return

    if pending_hyps or getattr(state, "objective_phase", "") == "VALIDATION":
        state.status = "incomplete"
        state.stopped_reason = "VALIDATION_INCOMPLETE"
        return

    if reqs and not objective_requirements_met(state):
        state.status = "incomplete"
        state.stopped_reason = "VALIDATION_INCOMPLETE" if pending_hyps else "plan_exhausted"
        return
    if is_full_pentest_mission(state):
        if pentest_target_findings_met(state):
            state.status = "complete"
            state.stopped_reason = "objective_achieved"
        else:
            state.status = "incomplete"
            state.stopped_reason = "pentest_quota_not_met" if not pending_hyps else "VALIDATION_INCOMPLETE"
        return
    if objective_requirements_met(state) and (
            reqs or state.completed_objectives or state.flags_captured
            or confirmed_vulnerability(state) is not None):
        state.status = "complete"
        state.stopped_reason = "objective_achieved"
        return
    state.status = "incomplete"
    state.stopped_reason = "VALIDATION_INCOMPLETE" if pending_hyps else "plan_exhausted"


def _sync_terminal_classification(state: MissionState) -> None:
    if state.status == "complete":
        state.terminal_classification = "COMPLETE"
        return
    stopped = (getattr(state, "stopped_reason", "") or "").lower()
    if state.status == "failed" or stopped in ("execution_crashed", "plan_failed", "target_unresolved"):
        state.terminal_classification = "FAILED"
        return
    if stopped in ("environment_blocked", "dependency_missing", "hitl_rejected", "provider_unavailable"):
        state.terminal_classification = "BLOCKED"
        return
    try:
        from app.nexus.stop_reason import _classify_environment_blocked
        if _classify_environment_blocked(state):
            state.terminal_classification = "BLOCKED"
            return
    except Exception:
        pass
    state.terminal_classification = "PARTIAL"


def _is_redundant_action(state: MissionState, step: "MissionStep") -> Tuple[bool, str]:
    if not step or not step.command:
        return False, ""
    cmd = step.command.strip()
    try:
        tool = (step.tool or (shlex.split(cmd)[0] if cmd else "") or "").strip()
    except Exception:
        tool = (step.tool or "").strip()

    # Hard invariant: an exact identical command string that was already
    # executed in this mission is ALWAYS redundant, regardless of whether
    # it was proposed by reflection, validation, or a probe.
    executed_steps = [s for s in getattr(state, "steps", []) if s is not step and getattr(s, "status", "") in ("done", "running", "completed", "failed", "executing")]
    for prev in executed_steps:
        if prev.command and prev.command.strip() == cmd:
            return True, f"Identical command '{cmd}' was already executed in step {prev.id}"

    outcomes = getattr(state, "execution_outcomes", []) or []
    for o in outcomes:
        o_tool = o.get("tool", "")
        o_argv = o.get("argv", [])
        if o_tool == tool and o_argv:
            try:
                cmd_argv = shlex.split(cmd)
                if cmd_argv == o_argv:
                    return True, f"Identical tool invocation '{cmd}' was already executed in outcomes"
            except Exception:
                pass

    desc = (step.description or "").lower()
    if desc.startswith(("validation:", "probe:", "web-discovery:", "js-discovery:")):
        return False, ""

    # Saturated diminishing returns: suppress repeated unauthenticated probes
    # to endpoints that were already probed and require authentication.
    from app.nexus.surface_tracker import registry as _surface_reg
    from app.nexus.auth_context import has_valid_auth_context
    step_path = _step_target_path(step)
    if step_path and step_path != "/":
        surfs = _surface_reg(state) or {}
        for s in surfs.values():
            if s.get("path") == step_path or s.get("path") == step_path.split("?")[0]:
                test_hist = s.get("test_history", []) or []
                if len(test_hist) >= 1:
                    if any(p in step_path for p in ("/rest/user/whoami", "/rest/user/change-password",
                                                    "/rest/user/reset-password", "/rest/admin/application-version")):
                        if not has_valid_auth_context(state, state.target or "127.0.0.1:3000"):
                            if not ("-m POST" in cmd or "--data" in cmd or "authorization" in cmd.lower()):
                                return True, f"Endpoint {step_path} was already tested and requires auth; repeating unauthenticated probe suppressed"
    return False, ""


# ─── Centralized admission boundary (Rule 1, Rule 12) ───────────────────────

def _admit_step(state: MissionState, step: "MissionStep",
                source: str = "reflection") -> bool:
    """MANDATORY admission boundary for every step insertion."""
    if not step or not getattr(step, "command", None) or not step.command.strip():
        logger.warning(f"admission rejected step without command: {getattr(step, 'tool', None)} - {getattr(step, 'description', None)}")
        return False

    step.command = normalize_local_http_fetch_command(step.command)
    is_red, reason = _is_redundant_action(state, step)
    if is_red:
        state.redundant_actions_count = getattr(state, "redundant_actions_count", 0) + 1
        logger.info(f"admission suppressed duplicate step: {reason}")
        return False

    try:
        from app.nexus.capability_admission import (
            CapabilityCandidate,
            admit_candidate,
        )
    except Exception:
        logger.warning("admission control unavailable; refusing step")
        return False

    argv: List[str] = []
    try:
        if step.command:
            argv = shlex.split(step.command)
    except Exception:
        argv = []

    tool = (step.tool or (argv[0] if argv else "") or "unknown").strip()
    if tool == "local_http_fetch":
        method = "GET"
        for i, a in enumerate(argv):
            if a in {"-m", "--method"} and i + 1 < len(argv):
                method = str(argv[i + 1]).upper()
                break
    else:
        method = "GET"

    # Derive a candidate target from the argv (best effort).
    target = ""
    for tok in argv:
        if isinstance(tok, str) and tok.startswith(("http://", "https://")):
            target = tok
            break
    if not target:
        target = state.target or ""

    technique = (step.description or "unknown")[:120]
    # Capability id derivation (Rule 1 / Rule 6): use the tool family
    # first so two descriptions of the SAME underlying operation get
    # the same semantic key. Falls back to the description when the
    # tool does not map to a known family.
    capability_id = tool or "unknown"
    if tool in {
        "local_http_fetch", "curl", "wget",
    }:
        capability_id = "WEB_RECON"
    elif tool in {"whatweb", "nmap"}:
        capability_id = "APPLICATION_IDENTIFICATION"
    elif tool in {"ffuf", "dirsearch", "gobuster", "dirb",
                   "feroxbuster", "wfuzz", "katana", "dirbuster"}:
        capability_id = "ROUTE_ENUMERATION"
    elif tool in {"sqlmap"}:
        capability_id = "INPUT_INJECTION"
    elif tool in {"nuclei"}:
        capability_id = "VULNERABILITY_SCANNING"
    elif tool in {"hydra", "medusa", "ncrack"}:
        capability_id = "AUTHENTICATION_DISCOVERY"
    # Strip any leading "category: " tokens the planner uses for
    # validation steps ("validation: web_authentication on /login").
    if technique.startswith("validation:"):
        capability_id = technique[len("validation:"):].split(" on ", 1)[0].strip().upper()
    elif technique.startswith("WEB_RECON"):
        capability_id = "WEB_RECON"
    elif technique.startswith("APPLICATION_IDENTIFICATION"):
        capability_id = "APPLICATION_IDENTIFICATION"
    elif technique.startswith("APPLICATION_DISCOVERY"):
        capability_id = "APPLICATION_DISCOVERY"

    candidate = CapabilityCandidate(
        tool=tool,
        argv=argv,
        target=target,
        method=method,
        technique=technique,
        normalized_input=step.command or "",
        capability_id=capability_id,
        purpose=step.description or "",
        query_param_names=[],
        hypothesis_id=step.hypothesis_id if hasattr(step, "hypothesis_id") else "",
        target_asset=step.target_asset if hasattr(step, "target_asset") else "",
        objective=step.objective if hasattr(step, "objective") else "",
        expected_information_gain=float(
            getattr(step, "expected_information_gain", 0.0) or 0.0),
        expected_validation_progress=float(
            getattr(step, "expected_validation_progress", 0.0) or 0.0),
        required_evidence=step.required_evidence if hasattr(step, "required_evidence") else "",
        estimated_cost=float(getattr(step, "estimated_cost", 25.0) or 25.0),
        source=source,
    )

    # Gather competitor candidates: every other PENDING / RUNNING step
    # in the plan. We don't construct full CapabilityCandidates from
    # them — we just need to know there are others so the dominance
    # comparison fires correctly.
    competitors = []
    try:
        from app.nexus.capability_admission import CapabilityCandidate as _CC
        for s in list(getattr(state, "steps", []) or []):
            if s is step:
                continue
            s_argv: List[str] = []
            try:
                if s.command:
                    s_argv = shlex.split(s.command)
            except Exception:
                s_argv = []
            s_tool = (s.tool or (s_argv[0] if s_argv else "") or "unknown").strip()
            competitors.append(_CC(
                tool=s_tool, argv=s_argv, target=state.target or "",
                method="GET",
                technique=(s.description or "unknown")[:120],
                capability_id=(s.description or s_tool or "unknown")[:80],
                source="queued",
            ))
    except Exception:
        competitors = []

    try:
        result = admit_candidate(state, candidate, competitors=competitors)
    except Exception as e:
        logger.warning(f"admission control raised; refusing step: {e}")
        return False

    if result.admitted:
        # Stamp the admission verdict onto the step so the executor can
        # see WHY it was admitted and the telemetry can trace which
        # capability was selected for which reason.
        try:
            step.admission_decision = result.decision.value
            step.admission_score = float(result.score)
            step.admission_competing = float(result.competing_candidate_score)
            step.admission_reason = result.reason
            step.admission_tag = result.tag
            step.admission_hypotheses = list(result.relevant_hypotheses)
        except Exception:
            pass
        return True

    # Suppressed — record WHY and refuse insertion.
    logger.info(
        f"admission suppressed step {getattr(step, 'id', '?')} "
        f"({candidate.capability_id}): {result.decision.value} — {result.reason}"
    )
    try:
        from app.core import config as _cfg
        audit_cap = int(getattr(_cfg, "ADMISSION_AUDIT_CAP", 200))
        decisions = getattr(state, "admission_decisions", None)
        if isinstance(decisions, list) and len(decisions) >= audit_cap:
            # Bound the audit list to keep memory bounded.
            try:
                state.admission_decisions = decisions[-audit_cap:]
            except Exception:
                pass
    except Exception:
        pass
    return False


class Planner:
    """ReAct mission planner with validation-first execution."""

    def __init__(self, callback: Optional[Callable] = None):
        self.callback = callback or _default_callback
        self.memory_compressor = MemoryCompressor()
        self.evidence_store = EvidenceStore()
        self.failed_memory = FailedStrategyMemory()

    @staticmethod
    def _ensure_mission_scope(state: MissionState) -> None:
        """Stage 0: every mission gets a non-empty unique identity used to
        namespace tool-output memory collections (previously ALL missions
        shared the "default" Chroma collection — reasoning study §16)."""
        if not getattr(state, "mission_id", ""):
            import uuid as _uuid
            state.mission_id = f"m{_uuid.uuid4().hex[:10]}"

    # ── callback plumbing (supports sync and async callbacks) ────────────────
    async def _emit(self, event: str, payload: dict):
        try:
            from app.core.secret_redaction import deep_redact
            sanitized_payload = deep_redact(payload)
            res = self.callback(event, sanitized_payload)
            if inspect.isawaitable(res):
                await res
        except Exception:
            logger.warning("planner callback failed for %s", event, exc_info=True)

    async def _emit_status(self, status: str, message: str = ""):
        payload = {"status": status}
        if message:
            payload["message"] = message
        await self._emit("status", payload)

    @staticmethod
    def _redact_mission_text(text: str, state: MissionState) -> str:
        """Redact credentials, tokens, environment secrets, and retrieved values
        from a string before it crosses a serialization boundary (WS event, report, audit)."""
        from app.core.secret_redaction import (
            redact_all_credentials,
            redact_known_values,
        )
        values = [r.get("value") for r in
                  getattr(state, "credential_results", None) or []]
        text = redact_all_credentials(text)
        return redact_known_values(text, values)

    @staticmethod
    def _redact_outcome_payload(outcome: Optional[dict],
                                state: MissionState) -> Optional[dict]:
        """Redact retrieved credential material embedded in an execution
        outcome payload (executor stdout/stderr may carry the retrieval
        phrase or the bare token) before it is broadcast."""
        if not outcome:
            return outcome
        from app.core.secret_redaction import (
            redact_mission_payload,
            redact_known_values,
            redact_retrieved_credentials,
        )
        known = [r.get("value") for r in
                 getattr(state, "credential_results", None) or []]
        known += list(getattr(state, "flags_captured", None) or [])

        def _scrub(o):
            if isinstance(o, str):
                return redact_known_values(
                    redact_retrieved_credentials(o), known)
            if isinstance(o, dict):
                return {k: _scrub(v) for k, v in o.items()}
            if isinstance(o, list):
                return [_scrub(v) for v in o]
            if isinstance(o, tuple):
                return tuple(_scrub(v) for v in o)
            return o

        return redact_mission_payload(_scrub(outcome))

    # ── plan generation ───────────────────────────────────────────────────────
    async def create_initial_plan(self, goal: str, target: str,
                                  start_monotonic: float = 0.0,
                                  start_wall: float = 0.0,
                                  mission_id: str = "",
                                  is_benchmark: Optional[bool] = None) -> MissionState:
        from app.nexus.target_resolver import resolve_target_pipeline
        from app.nexus.benchmark import detect_benchmark_mode, is_benchmark_mode
        target_raw = (target or "").strip().strip("`'\"").rstrip('/')
        resolved = resolve_target_pipeline(target_raw, goal)
        if resolved.is_unresolved:
            logger.error(f"[TARGET_UNRESOLVED] Target could not be resolved: {resolved.unresolved_reason}")
            state = MissionState(goal=goal, target=target_raw, status="failed")
            state.stopped_reason = "target_unresolved"
            state.error = f"TARGET_UNRESOLVED: {resolved.unresolved_reason}"
            return state

        target = resolved.execution_target or resolved.normalized_target or (target_raw or "127.0.0.1")
        state = MissionState(goal=goal, target=target, status="planning")
        if mission_id:
            state.mission_id = mission_id
        state.is_benchmark = (
            bool(is_benchmark)
            if is_benchmark is not None
            else detect_benchmark_mode(state=state, goal=goal, mission_id=mission_id)
        )
        state.target_scope = resolved.target_scope
        state.canonical_asset = resolved.canonical_asset
        if start_monotonic > 0.0:
            state.start_monotonic = start_monotonic
        if start_wall > 0.0:
            state.start_time = start_wall
        _apply_mission_context(state, target)

        # Phase 3: Load target security memory
        try:
            from app.services.security_memory import load_target_memory
            state.security_memory = load_target_memory(target)
        except Exception as sme:
            logger.warning("Could not load target security memory: %s", sme)

        from app.nexus import router as _router
        from app.services.local_gemma_agent import get_candidate_models
        from app.services.provider_router import ProviderRouter, get_router
        import inspect as _inspect

        _strict_bench = is_benchmark_mode(state)
        _router_inst = get_router()
        _supports_plan_route = isinstance(_router_inst, ProviderRouter) or (
            hasattr(_router_inst, "plan_route")
            and _inspect.iscoroutinefunction(getattr(_router_inst, "plan_route", None))
        )
        if _supports_plan_route:
            _route = await _router_inst.plan_route(
                strict_model=_strict_bench,
                candidate_loader=lambda org_id: get_candidate_models(organization_id=org_id),
            )
            if _strict_bench and _route.cooling_models and _route.intended_primary in _route.cooling_models:
                raise RuntimeError(
                    f"Requested strict model '{_route.intended_primary}' is currently in cooldown."
                )
            model = _route.intended_primary
        else:
            if _strict_bench:
                raise RuntimeError(
                    "Authoritative ProviderRouter with plan_route() is required in strict benchmark mode."
                )
            candidates = get_candidate_models()
            ordered = await _router_inst.select_models(candidates)
            model = ordered[0] if ordered else None

        if not model or not str(model).strip():
            raise RuntimeError("Provider routing returned no eligible model.")
        state.model_selected = model

        try:

            try:
                recommendations = _router.get_tactical_recommendations(goal)
            except Exception:
                recommendations = {"tools": [], "strategy": ""}
            rec_text = (f"\nTactical Recommendations (Use these if applicable): "
                        f"{', '.join(recommendations['tools'])}\n"
                        f"Strategy: {recommendations['strategy']}")

            goal_lower = goal.lower()
            _scan_mode_section = ""
            if any(kw in goal_lower for kw in
                   ["scan", "recon", "enumeration", "discover", "port", "service", "nmap"]):
                if any(kw in goal_lower for kw in ["deep", "full", "exhaustive", "maximum", "complete"]):
                    _scan_mode = "deep"
                elif any(kw in goal_lower for kw in ["quick", "fast", "rapid", "light", "basic"]):
                    _scan_mode = "quick"
                else:
                    _scan_mode = "standard"
                try:
                    from app.nexus.skills_loader import skills_loader
                    scan_playbook = skills_loader.extract_playbook_section(
                        f"scan-mode-{_scan_mode}", "## Methodology")
                    if scan_playbook:
                        # Methodology-only guidance; strip concrete scanner
                        # command chains that would cause scanner fixation.
                        scan_playbook = skills_loader.strip_command_lines(scan_playbook)
                        _scan_mode_section = (f"\n\n--- SCAN MODE: {_scan_mode.upper()} ---\n"
                                              f"Follow this methodology:\n{scan_playbook}\n")
                except Exception:
                    pass

            _past_techniques = ""
            try:
                from app.nexus.memory import get_technique_summary
                _past_techniques = get_technique_summary(goal)
            except Exception:
                pass

            ai_analysis = get_ai_analysis()
            from app.core.secret_redaction import redact_sshpass_commands
            ai_analysis = redact_sshpass_commands(ai_analysis)
            analysis_section = (f"\n\nPRELIMINARY AI ANALYSIS (use this to understand "
                                f"the vulnerability):\n{ai_analysis[:2000]}\n"
                                if ai_analysis else "")

            _tcp_guidance = (
                "\n\nTCP INTERACTION GUIDANCE:\n"
                "For services that require multi-step protocol interaction "
                "(send-prompt -> wait-for-response -> send-next -> ...):\n"
                "  - Use `tcp_interact <host> <port> '<steps_json>' [timeout]`\n"
                "  - Each step: send data, then wait for 'expect' string before proceeding.\n"
                "  - Wrap JSON in single quotes so it stays as one argument.\n"
                "  - For simple send-receive, use `ncat`, `socat`, or `nc`.\n"
            )

            _tool_discipline = (
                "\n\nTOOL DISCIPLINE:\n"
                "- Propose only tools from the approved capability inventory.\n"
                "- Never propose interpreters, helper routines, or file paths "
                "you have not confirmed to exist.\n"
                "- If a command is denied by policy or fails with an environment "
                "error (connection refused, timeout, unreachable), do NOT retry "
                "it with the same arguments and do NOT cycle through every "
                "similar tool in inventory. Probe reachability once with a "
                "minimal tool, then STOP that line of attack and pivot.\n"
            )

            _memory_section = ""
            if getattr(state, "security_memory", None):
                _mem_sum = state.security_memory.get("startup_summary", "")
                if _mem_sum:
                    _memory_section = f"\n\n{_mem_sum}\n"

            prompt = (f"Goal: {redact_sshpass_commands(goal)}\n"
                      f"Target: {redact_sshpass_commands(target)}"
                      f"{redact_sshpass_commands(rec_text)}\n\n"
                      f"{_tool_discipline}"
                      f"{analysis_section}"
                      f"{_memory_section}"
                      f"{redact_sshpass_commands(_past_techniques)}"
                      f"{_tcp_guidance}{_scan_mode_section}\n\n"
                      "Generate a plan with the tools available. Use the AI analysis "
                      "above to understand the vulnerability before generating steps.")

            # ARCHITECTURE (RULE 9/10): inject the generic web capability
            # catalog so the LLM is steered toward functional discovery
            # (reachability, application identification, SPA / API
            # discovery, authentication discovery) BEFORE the long-running
            # scanner chain. The catalog is target-independent; the LLM
            # is responsible for picking specific endpoints.
            from app.nexus.capability_admission import is_defensive_mission

            _is_tgt_network = bool(
                target and target not in ("osint_entity", "osint", "local_ctf_challenge")
                and (
                    re.match(r'^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?$', str(target))
                    or re.match(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?$', str(target))
                    or str(target).startswith(("http://", "https://"))
                )
            )
            _is_osint = (
                (target in ("osint_entity", "osint"))
                or (not _is_tgt_network and any(kw in goal.lower() for kw in ("osint", "whois", "person", "someone", "somwane", "profile", "username", "identity", "sherlock", "theharvester", "dossier", "digital footprint")))
            )
            from app.nexus.target_classifier import classify_target, TargetType
            _classification = classify_target(goal=goal, target=str(target), state=state)

            if _is_osint:
                prompt += (
                    "\n\n--- OSINT & DIGITAL FOOTPRINT METHODOLOGY ---\n"
                    "This is an Open Source Intelligence (OSINT) and identity investigation.\n"
                    "- Do NOT perform web application attacks or probe localhost (127.0.0.1).\n"
                    "- Use sherlock to hunt down social media handles and profiles across platforms: `sherlock --local --timeout 10 <handle>`\n"
                    "- Use theHarvester for domain, email, and public search harvesting: `theHarvester -d <domain> -b duckduckgo,bing`\n"
                    "- Prioritize gathering intelligence, social accounts, and active profile URLs.\n"
                )
            elif is_defensive_mission(state or goal):
                prompt += (
                    "\n\n--- DEFENSIVE / READ-ONLY ASSESSMENT PROTOCOL ---\n"
                    "CRITICAL SCOPE DIRECTIVE: This is a strictly DEFENSIVE, NON-INVASIVE security assessment of an authorized device/network.\n"
                    "- ABSOLUTE PROHIBITION: Do NOT use directory fuzzers (ffuf, dirsearch, gobuster, dirb, feroxbuster, wfuzz).\n"
                    "- ABSOLUTE PROHIBITION: Do NOT use brute-force scanners or credential guessing tools (hydra, masscan, medusa, ncrack).\n"
                    "- ABSOLUTE PROHIBITION: Do NOT launch exploits or invasive tests (sqlmap, metasploit).\n"
                    "- ALLOWED METHODS ONLY: Safe service inventory, version identification, TLS certificate inspection, UPnP/SSDP queries, low-rate non-invasive banner grabs, and local device configuration analysis.\n"
                    "- If port scanning with nmap, ALWAYS include: -n -Pn -T4 --max-retries 1 --host-timeout 30s.\n"
                    "- Focus strictly on identified target IP and ports.\n"
                )
                prompt += _classification.methodology_prompt
            elif not _classification.is_web_application:
                prompt += _classification.methodology_prompt
            else:
                try:
                    from app.nexus.web_capabilities import (
                        detect_target_class, render_capability_catalog,
                    )
                    _tgt_class = detect_target_class(state)
                    _cap_block = render_capability_catalog(_tgt_class, max_items=10)
                    if _cap_block:
                        prompt += (
                            "\n\nARCHITECTURE-DRIVEN CAPABILITY PLAN (use these, in this "
                            "priority order — do NOT start with a scanner):\n"
                            + _cap_block +
                            "\n\nInitial plan must include at minimum:\n"
                            "  1. WEB_RECON: a reachability and banner probe.\n"
                            "     Use curl for reachability, headers, and banner inspection: curl -s -i <url> or curl -s -I <url>.\n"
                            "  2. APPLICATION_IDENTIFICATION: discover framework /\n"
                            "     SPA / API signals (response body, links, scripts) using curl: curl -s <url>.\n"
                            "  3. If the target is a web application, include at least\n"
                            "     ONE functional / application-discovery step\n"
                            "     (e.g. curl -s <url>/robots.txt, /\n"
                            "     application/javascript bundle, or known doc paths)\n"
                            "     before running wordlist scanners.\n"
                            "  4. AUTHENTICATION_DISCOVERY: locate login / auth\n"
                            "     surfaces from HTML forms, JS bundles, or OpenAPI.\n"
                            "  5. Only AFTER at least one functional surface has been\n"
                            "     discovered and probed should the plan include\n"
                            "     scanners (nuclei, ffuf, sqlmap, etc.) and even\n"
                            "     then keep the scanner steps bounded.\n"
                            "  6. Avoid stacking multiple wordlist / dir-enum steps\n"
                            "     for the same path. One is enough; the planner\n"
                            "     will surface untested high-value surfaces from\n"
                            "     the surface registry deterministically.\n"
                        )
                except Exception:
                    pass

            _configured_init = float(getattr(_config, "AI_COMPLETION_TIMEOUT", 90.0) or 90.0)
            _reserve_time = float(getattr(_config, "PLAN_REPORT_RESERVE_SECONDS", 45.0) or 45.0)
            _min_inference = float(getattr(_config, "MIN_INFERENCE_SECONDS", 3.0) or 3.0)
            _rem_plan = remaining_mission_time(state) if getattr(state, "start_monotonic", 0.0) else float(getattr(state, "max_duration", 150.0) or 150.0)
            _max_plan_window = _rem_plan - _reserve_time
            if _max_plan_window < _min_inference:
                raise TimeoutError(f"Startup planning window ({_max_plan_window:.1f}s) is less than minimum inference duration ({_min_inference:.1f}s)")
            _init_timeout = min(_configured_init, _max_plan_window)
            _gv_kwargs: Dict[str, Any] = {"system": E4B_PLANNER_PROMPT}
            _gv_sig = _inspect.signature(generate_validated)
            if _strict_bench and (
                "strict_model" in _gv_sig.parameters
                or any(p.kind == _inspect.Parameter.VAR_KEYWORD for p in _gv_sig.parameters.values())
            ):
                _gv_kwargs["strict_model"] = True
            plan = await asyncio.wait_for(
                generate_validated(model, prompt, MissionPlan, **_gv_kwargs),
                timeout=_init_timeout,
            )
            if plan is None:
                raise ValueError("model returned no plan")
            steps_data = [s.model_dump() for s in plan.steps]

            try:
                from app.nexus.memory import is_asset_authorized
                is_auth = is_asset_authorized(target)
                is_complex_tactical = _router.score_complexity(goal) > 50
                if not is_auth and is_complex_tactical and target not in ("local_ctf_challenge", "osint_entity") and not _is_osint:
                    # nmap -sn accepts only hostnames or IPs, NOT :port or http://
                    _nmap_host = target.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].strip().strip("`'\"")
                    if _nmap_host:
                        steps_data.insert(0, {
                            "description": f"Asset Discovery and Authorization for {_nmap_host}",
                            "tool": "nmap",
                            "command": f"nmap -sn {shlex.quote(_nmap_host)}",
                        })
            except Exception:
                pass

            # ARCHITECTURE (RULE 10): when the AI plan is missing
            # functional-discovery steps (reachability, application
            # identification, SPA / API discovery, auth discovery), inject
            # the missing ones BEFORE the scanner steps. This is the
            # planner-side enforcement of the architecture: a plan that
            # only runs scanners is not a valid web assessment plan.
            try:
                from app.nexus.web_capabilities import (
                    WEB_CAPABILITY_CATALOG, detect_target_class,
                )
                _tgt_class = detect_target_class(state) or "unknown"
                _present_tools = {(s.get("tool") or "").lower()
                                   for s in steps_data}
                _present_caps = set()
                if any(t in ("local_http_fetch", "curl", "wget")
                       for t in _present_tools):
                    _present_caps.add("WEB_RECON")
                if any(t in ("whatweb", "nmap") for t in _present_tools):
                    _present_caps.add("APPLICATION_IDENTIFICATION")
                # Always ensure WEB_RECON, APPLICATION_IDENTIFICATION, and
                # APPLICATION_DISCOVERY are present (the cheapest functional-discovery
                # steps). APPLICATION_DISCOVERY fetches generic metadata endpoints
                # (sitemap, security.txt, well-known, API docs) to reveal application
                # structure before expensive scanners run.
                _is_known_web = str(target).startswith(("http://", "https://")) or any(
                    f":{p}" in str(target) for p in ("80", "443", "3000", "8000", "8080", "5000", "8443", "8820", "9020")
                )
                _has_asset_discovery = any(
                    (s.get("tool") or "").lower() in ("nmap", "masscan", "ping", "sherlock", "theharvester") for s in steps_data
                )
                if not _is_osint and target not in ("local_ctf_challenge", "osint_entity") and _classification.is_web_application:
                    if "WEB_RECON" not in _present_caps:
                        _t = (target or "127.0.0.1:3000")
                        _url = f"http://{_t}/" if not str(_t).startswith("http") else str(_t)
                        steps_data.insert(0, {
                            "description": ("WEB_RECON: reachability + banner probe "
                                            "for the target application"),
                            "tool": "curl",
                            "command": f"curl -s -i {_url}",
                        })
                    if "APPLICATION_IDENTIFICATION" not in _present_caps:
                        _t = (target or "127.0.0.1:3000")
                        _base = (f"http://{_t}/"
                                 if not str(_t).startswith("http") else str(_t))
                        _base = _base if _base.endswith("/") else f"{_base}/"
                        steps_data.insert(1, {
                            "description": ("APPLICATION_IDENTIFICATION: fetch "
                                            "robots.txt to identify framework / SPA / API paths"),
                            "tool": "curl",
                            "command": f"curl -s {_base}robots.txt",
                        })
                    if "APPLICATION_DISCOVERY" not in _present_caps:
                        _t = (target or "127.0.0.1:3000")
                        _base = (f"http://{_t}/"
                                 if not str(_t).startswith("http") else str(_t))
                        _base = _base if _base.endswith("/") else f"{_base}/"
                        steps_data.insert(2, {
                            "description": ("APPLICATION_DISCOVERY: fetch sitemap.xml "
                                            "to discover application structure and catalog endpoints"),
                            "tool": "curl",
                            "command": f"curl -s {_base}sitemap.xml",
                        })
                elif not _is_osint and target not in ("local_ctf_challenge", "osint_entity") and not _has_asset_discovery:
                    _nmap_host = str(target).split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].strip().strip("`'\"") or "127.0.0.1"
                    steps_data.insert(0, {
                        "description": f"Target Host Reachability and Asset Discovery for {_nmap_host}",
                        "tool": "nmap",
                        "command": f"nmap -sn {shlex.quote(_nmap_host)}",
                    })
            except Exception:
                pass

            # ── ARCHITECTURE (Rule 1/12): every initial-plan step
            # must pass through the admission boundary. We use the
            # synchronous ``admit_candidate`` and append only admitted
            # steps; suppressed steps still appear in the audit log.
            from app.nexus.capability_admission import (
                CapabilityCandidate,
                admit_candidate,
                ensure_admission_state,
            )
            ensure_admission_state(state)
            from app.nexus.validation_intent import rewrite_blocked_http_command
            for i, s in enumerate(steps_data):
                s["id"] = i + 1
                _cmd_str = s.get("command", "")
                if _cmd_str:
                    _cmd_str = normalize_local_http_fetch_command(_cmd_str)
                    _rewritten = rewrite_blocked_http_command(_cmd_str, target)
                    if _rewritten:
                        s["command"] = normalize_local_http_fetch_command(_rewritten)
                        _r_parts = shlex.split(s["command"]) if s["command"] else []
                        s["tool"] = _r_parts[0] if _r_parts else "curl"
                    else:
                        s["command"] = _cmd_str
                step_obj = MissionStep(**s)
                # Build a candidate and run the admission pipeline. The
                # initial plan is generated before any state exists, so
                # no duplicates / cooldowns apply — the admission
                # layer will admit every step here on a fresh state.
                _argv: List[str] = []
                try:
                    if step_obj.command:
                        _argv = shlex.split(step_obj.command)
                except Exception:
                    _argv = []
                _tool = (
                    step_obj.tool or (_argv[0] if _argv else "") or "unknown"
                ).strip()
                _target = ""
                for _tok in _argv:
                    if isinstance(_tok, str) and _tok.startswith(("http://", "https://")):
                        _target = _tok
                        break
                if not _target:
                    _target = target or ""
                # Capability id derived from the description / tool
                # (same heuristic as _admit_step).
                _cid = _tool or "unknown"
                if _tool in {"local_http_fetch", "curl", "wget"}:
                    _cid = "WEB_RECON"
                elif _tool in {"whatweb", "nmap"}:
                    _cid = "APPLICATION_IDENTIFICATION"
                # Check description for explicit capability id (e.g. APPLICATION_DISCOVERY)
                _desc = (step_obj.description or "").upper()
                if "APPLICATION_DISCOVERY" in _desc:
                    _cid = "APPLICATION_DISCOVERY"
                _cand = CapabilityCandidate(
                    tool=_tool,
                    argv=_argv,
                    target=_target,
                    method="GET",
                    technique=(step_obj.description or "unknown")[:120],
                    capability_id=_cid,
                    purpose=step_obj.description or "",
                )
                _admission = admit_candidate(state, _cand)
                is_mem_skip, mem_reason = is_step_skipped_by_memory(state, step_obj)
                if _admission.admitted and not is_mem_skip:
                    state.steps.append(step_obj)
                elif is_mem_skip:
                    logger.info("Initial plan step %s skipped by memory: %s", step_obj.id, mem_reason)
            state.plan_source = "ai"
            state.model_used = model
        except Exception as e:
            from app.services.provider_router import is_fail_closed_routing_error
            if is_fail_closed_routing_error(e):
                raise
            logger.error("AI plan generation failed: %s. Using fallback plan.", e)
            state.plan_source = "fallback"
            state.ai_error = str(e)
            state.model_used = _config.HEXSTRIKE_PRIMARY_MODEL
            await self._emit("planner_fallback_invoked", {
                "primary_planner_failure": str(e),
                "fallback_used": True,
            })
            from app.nexus.router import ProviderTemporaryFailure
            if isinstance(e, ProviderTemporaryFailure):
                from app.nexus.stop_reason import record_actual_stop
                state.stopped_reason = "PROVIDER_TEMPORARY_FAILURE"
                record_actual_stop(state, "PROVIDER_TEMPORARY_FAILURE")
            # ARCHITECTURE (Rule 1/12): the fallback plan also flows
            # through the admission boundary.
            from app.nexus.capability_admission import (
                CapabilityCandidate,
                admit_candidate,
                ensure_admission_state,
            )
            ensure_admission_state(state)
            for s in _generate_fallback_plan(goal, target):
                _step = MissionStep(**s)
                _argv: List[str] = []
                try:
                    if _step.command:
                        _argv = shlex.split(_step.command)
                except Exception:
                    _argv = []
                _tool = (
                    _step.tool or (_argv[0] if _argv else "") or "unknown"
                ).strip()
                _target = ""
                for _tok in _argv:
                    if isinstance(_tok, str) and _tok.startswith(("http://", "https://")):
                        _target = _tok
                        break
                if not _target:
                    _target = target or ""
                _cid = "WEB_RECON" if _tool in {"local_http_fetch", "curl", "wget"} else (
                    "APPLICATION_IDENTIFICATION" if _tool in {"whatweb", "nmap"}
                    else _tool or "unknown")
                _admission = admit_candidate(state, CapabilityCandidate(
                    tool=_tool,
                    argv=_argv,
                    target=_target,
                    method="GET",
                    technique=(_step.description or "unknown")[:120],
                    capability_id=_cid,
                    purpose=_step.description or "",
                ))
                if _admission.admitted:
                    state.steps.append(_step)
            state.initial_plan = [s.model_dump() for s in state.steps]
        return state

    async def _fail_step(self, step: MissionStep, state: MissionState,
                         outcome: ExecutionOutcome, prefix: str = "",
                         terminal_reason: str = "") -> None:
        step.status = "failed"
        from app.nexus.execution_outcome import structured_failure_reason
        s_reason = structured_failure_reason(outcome)
        if terminal_reason:
            step.terminal_reason = terminal_reason
        elif not getattr(step, "terminal_reason", ""):
            step.terminal_reason = s_reason.lower()
        step.outcome = outcome.to_dict()

        if prefix == "[GATE]" or not prefix:
            prefix = f"[GATE:{s_reason}]"
        elif "[GATE]" in prefix:
            prefix = prefix.replace("[GATE]", f"[GATE:{s_reason}]")

        detail = outcome.denial_reason or outcome.stderr or getattr(outcome, "policy_rule", "") or s_reason
        lines = [prefix]
        if detail and detail != s_reason and detail not in prefix:
            lines.append(detail)
        step.output = " ".join(lines).strip() or f"[GATE:{s_reason}]"
        if step.command:
            state.failed_commands.append(step.command)
        state.execution_outcomes.append(outcome.to_dict())
        state.tool_capability_failures_count = getattr(state, "tool_capability_failures_count", 0) + 1
        await self._emit("step_end", {
            "step_id": step.id, "status": step.status, "output": step.output,
            "command": step.command, "outcome": step.outcome,
        })

    def _memory_blocked(self, tool: str, argv: List[str],
                        target: str) -> Optional[ExecutionOutcome]:
        """Reconstruct the blocked outcome from strategy memory when a
        non-retryable strategy for the same tool+target was already tried."""
        probe = ExecutionOutcome(tool=tool, argv=list(argv or []),
                                 target=target or "", success=False,
                                 decision="denied",
                                 failure_type=FailureType.UNKNOWN_FAILURE)
        if not self.failed_memory.repeat_of_any(probe):
            return None
        step_target_key = _target_key(list(argv or []))
        for key, entry in reversed(list(self.failed_memory._entries.items())):
            if entry.get("retryable"):
                continue
            if key[0] == tool and (key[2] == step_target_key
                                   or (not key[2] and not step_target_key)
                                   or not step_target_key):
                ftype = entry.get("failure_type", "UNKNOWN_FAILURE")
                return ExecutionOutcome(
                    tool=tool, argv=list(argv or []),
                    target=entry.get("target") or target or "",
                    success=False, decision="denied",
                    failure_type=FailureType(ftype),
                    policy_rule=entry.get("policy_rule", ""),
                    retryable=False,
                    alternatives=ALTERNATIVES.get(ftype, []),
                )
        return None

    async def execute_step(self, step: MissionStep, state: MissionState):
        if isinstance(step, MissionState):
            step, state = state, step  # type: ignore[assignment]
        is_mem_skip, mem_reason = is_step_skipped_by_memory(state, step)
        if is_mem_skip:
            step.status = "skipped"
            step.output = f"Execution skipped by persistent security memory: {mem_reason}"
            logger.info("Step %s execution skipped by memory: %s", step.id, mem_reason)
            await self._emit("step_end", {
                "step_id": step.id, "status": "skipped", "output": step.output,
                "command": step.command, "reason": mem_reason
            })
            return

        state.status = "executing"
        step.status = "running"
        pf_key = _candidate_key_of_step(state, step)
        if pf_key:
            from app.nexus.validation_controller import transition_validation_state, STATE_VALIDATING
            for pf in getattr(state, "potential_findings", []):
                if f"{pf.category}|{pf.target}" == pf_key:
                    try:
                        transition_validation_state(pf, STATE_VALIDATING, reason="step execution started")
                    except Exception as e:
                        logger.warning("Could not transition candidate %s to VALIDATING: %s", pf.id, e)
                    pf.last_validation_attempt = time.time()
                    from app.nexus.validation import CATEGORY_TO_VALIDATOR_MAP
                    pf.proposed_validator = CATEGORY_TO_VALIDATOR_MAP.get(pf.category, step.tool)
                    state.validator_started_count = getattr(state, "validator_started_count", 0) + 1
                    state.validator_invocations_count = getattr(state, "validator_invocations_count", 0) + 1
                    from app.nexus.validation import emit_validator_lifecycle_event
                    emit_validator_lifecycle_event(
                        state, "STARTED",
                        validator_id=pf.proposed_validator,
                        candidate_id=pf.id,
                        target=pf.target,
                        metadata={"step_id": step.id, "tool": step.tool},
                    )
                    break
        elif step.description and step.description.startswith("validation:"):
            from app.nexus.validation import emit_validator_lifecycle_event
            emit_validator_lifecycle_event(
                state, "STARTED",
                validator_id=step.tool,
                candidate_id="",
                target=state.target or "",
                metadata={"step_id": step.id, "tool": step.tool},
            )
        _rewrite_unobtained_sshpass_password(step, state)
        await self._emit("step_start", {
            "step_id": step.id, "command": step.command, "tool": step.tool})

        if not step.command:
            step.status = "failed"
            step.output = "No command provided for step."
            await self._emit("step_end", {
                "step_id": step.id, "status": step.status, "output": step.output,
                "command": step.command})
            return

        # ── 1) typed argv resolution ──
        if step.command:
            step.command = step.command.strip().rstrip("\\")
            if step.command.startswith("`") and step.command.endswith("`"):
                step.command = step.command[1:-1].strip()
            step.command = re.sub(r"`+", "", step.command)
            step.command = normalize_local_http_fetch_command(step.command)
        argv: Optional[List[str]] = None
        for rederiver in (local_fetch_post_argv, http_request_post_argv):
            try:
                argv = rederiver(step.command)
            except Exception:
                argv = None
            if argv:
                break
        if not argv:
            try:
                argv = rewrite_blocked_http_argv(step.command, state.target or "")
            except Exception:
                argv = None
        if not argv:
            try:
                proposal = proposal_from_command_string(
                    step.command, target=state.target,
                    reason=step.description or f"mission step {step.id}",
                    source="planner")
                argv = proposal.argv
            except GateDenied as e:
                # In explicit blocker-disabled test mode only, allow shlex.split fallback
                if getattr(_config, "AEGISCORE_DISABLE_BLOCKERS", False):
                    try:
                        argv = shlex.split(step.command)
                    except Exception:
                        argv = None
                if not argv:
                    try:
                        _cmd_argv = shlex.split(step.command)
                    except Exception:
                        _cmd_argv = [step.command]
                    try:
                        from app.nexus.tool_failure_learning import record_tool_failure
                        record_tool_failure(state, _cmd_argv[0] if _cmd_argv else "unknown", "DENIED", command_signature=step.command or "")
                    except Exception:
                        pass
                    await self._fail_step(
                        step, state,
                        outcome_from_denial(e, argv=_cmd_argv or ["unknown"],
                                            target=state.target or "", source="planner"),
                        prefix="[GATE]")
                    return

        if not argv:
            step.status = "failed"
            step.output = "[UNPARSEABLE] command produced no argv"
            await self._emit("step_end", {
                "step_id": step.id, "status": step.status, "output": step.output,
                "command": step.command})
            return

        argv = _normalize_mode_subcommand_argv(argv)
        tool = argv[0]
        if tool != step.tool:
            step.tool = tool

        # ── 2) unknown-tool preflight (no validate, no gate) ──
        if not getattr(_config, "AEGISCORE_DISABLE_BLOCKERS", False) and tool not in TOOL_CATEGORIES:
            outcome = ExecutionOutcome(
                tool=tool, argv=list(argv), target=state.target or "",
                success=False, decision="denied",
                failure_type=FailureType.POLICY_DENIED,
                policy_rule="UNKNOWN_TOOL", retryable=False,
                alternatives=ALTERNATIVES.get(FailureType.POLICY_DENIED.value, []))
            self.failed_memory.remember(outcome)
            try:
                from app.nexus.tool_failure_learning import record_tool_failure
                record_tool_failure(state, tool, "UNAVAILABLE", command_signature=step.command or "")
            except Exception:
                pass
            await self._fail_step(step, state, outcome,
                                  prefix=f"[UNKNOWN TOOL] tool '{tool}' is not an approved capability")
            return

        # ── 2b) canonical execution preflight ───────────────────────────
        # Capability-plan filtering catches problems in an initial plan, but
        # reflected/legacy/retry steps reach this method too. Every approved
        # tool therefore receives the same real-environment check before it
        # can reach typed validation or the executor.
        preflight = preflight_check(tool, argv, target=state.target or "")
        if not getattr(_config, "AEGISCORE_DISABLE_BLOCKERS", False) and not preflight.allowed:
            _pf_ftype = (
                FailureType.TOOL_NOT_INSTALLED
                if preflight.reason == "TOOL_MISSING"
                else FailureType.TOOL_USAGE_ERROR
            )
            outcome = ExecutionOutcome(
                tool=tool, argv=list(argv), target=state.target or "",
                success=False, decision="denied",
                failure_type=_pf_ftype,
                policy_rule=preflight.reason,
                retryable=False,
                alternatives=([preflight.alternative]
                              if preflight.alternative else
                              ALTERNATIVES.get(_pf_ftype.value, [])),
            )
            self.failed_memory.remember(outcome)
            await self._fail_step(
                step, state, outcome,
                prefix=f"[PREFLIGHT {preflight.reason}] {preflight.message}")
            return

        # ── 3) per-tool execution cap (pure arithmetic — NO clock reads) ──
        used = float(state.tool_durations.get(tool, 0.0))
        est = estimated_next_step_cost(state, tool)
        if not getattr(_config, "AEGISCORE_DISABLE_BLOCKERS", False) and used + est > TOOL_MAX_EXECUTION_SECONDS:
            outcome = ExecutionOutcome(
                tool=tool, argv=list(argv), target=state.target or "",
                success=False, decision="denied",
                failure_type=FailureType.TIMEOUT,
                policy_rule="TIME_BUDGET", retryable=False,
                alternatives=ALTERNATIVES.get(FailureType.TIMEOUT.value, []))
            self.failed_memory.remember(outcome)
            await self._fail_step(
                step, state, outcome,
                prefix=f"[TIME BUDGET] tool '{tool}' would consume {used + est:.0f}s "
                       f"vs per-tool cap {TOOL_MAX_EXECUTION_SECONDS:.0f}s")
            return

        # ── 3b) P5 browser budget guard (pure arithmetic on mission telemetry) ──
        if tool == "browser_observe" and not getattr(_config, "AEGISCORE_DISABLE_BLOCKERS", False):
            from app.nexus.browser_intelligence import browser_budget_exhausted
            if browser_budget_exhausted(state):
                outcome = ExecutionOutcome(
                    tool=tool, argv=list(argv), target=state.target or "",
                    success=False, decision="denied",
                    failure_type=FailureType.POLICY_DENIED,
                    policy_rule="BROWSER_BUDGET", retryable=False,
                    alternatives=ALTERNATIVES.get(FailureType.POLICY_DENIED.value, []))
                self.failed_memory.remember(outcome)
                await self._fail_step(
                    step, state, outcome,
                    prefix="[BROWSER BUDGET] per-mission browser observation "
                           "budget exhausted")
                return

        # ── 3c) Session lifecycle preflight (unauthenticated remote session guard) ──
        active_sess = getattr(state, "active_session", None)
        if active_sess is not None:
            sess_state = getattr(active_sess, "state", None)
            from app.nexus.session_context import SessionState
            if sess_state in (SessionState.NO_SESSION, SessionState.AUTH_FAILURE):
                canon = getattr(state, "canonical_asset", None)
                is_remote = (canon and getattr(canon, "protocol", "") == "ssh") or getattr(active_sess, "transport", "") == "SSH"
                if is_remote:
                    outcome = ExecutionOutcome(
                        tool=tool, argv=list(argv), target=state.target or "",
                        success=False, decision="denied",
                        failure_type=FailureType.POLICY_DENIED,
                        policy_rule="AUTH_FAILURE", retryable=False,
                        alternatives=ALTERNATIVES.get(FailureType.POLICY_DENIED.value, []))
                    self.failed_memory.remember(outcome)
                    await self._fail_step(
                        step, state, outcome,
                        prefix=f"[AUTH FAILURE] remote capability blocked due to session state {sess_state.value if hasattr(sess_state, 'value') else sess_state}")
                    return

        # ── 4) P3-B strategy-memory preflight (hard block before the gate) ──
        if not getattr(_config, "AEGISCORE_DISABLE_BLOCKERS", False):
            blocked = self._memory_blocked(tool, argv, state.target or "")
            if blocked is not None:
                self.failed_memory.repeat_blocked(blocked)
                await self._fail_step(
                    step, state, blocked,
                    prefix="[STRATEGY BLOCKED] repeat of a previously failed strategy")
                return

        # ── 4b) P16 adaptive suppression preflight ──
        # The same tool against the same path that keeps producing NO value
        # (NO_SIGNAL / DENIED / ERROR) is refused deterministically — this is
        # what previously allowed e.g. an identical failing GET to be
        # proposed three times in a row.
        _surf_supp = None
        if not getattr(_config, "AEGISCORE_DISABLE_BLOCKERS", False):
            from app.nexus.surface_tracker import check_surface_suppression
            _step_p = _step_target_path(step)
            _surf_supp = check_surface_suppression(state, _step_p, host=_mission_hostport(state))
            if (_surf_supp and _surf_supp.suppressed) or _adaptive_suppressed(
                    state, argv, hypothesis_class=_hypothesis_class_of_step(step)):
                outcome = ExecutionOutcome(
                    tool=tool, argv=list(argv), target=state.target or "",
                    success=False, decision="denied",
                    failure_type=FailureType.POLICY_DENIED,
                    policy_rule="ADAPTIVE_SUPPRESSED", retryable=False,
                    alternatives=["this surface returned no new information from "
                                  "this tool recently — pick a different surface "
                                  "or a different tool class"])
                await self._fail_step(step, state, outcome,
                                      prefix="[ADAPTIVE] repeated no-information "
                                             "action on this path")
                return

        exec_request = ExecRequest(
            argv=argv, source="planner", user="planner",
            target=state.target or "",
            reason=step.description or f"mission step {step.id}",
            timeout=_step_budget_seconds(state, tool),
            # This step was admitted by _admit_step before it entered the
            # mission queue.  Preserve that stateful admission decision.
            tags={"admission_checked": True, "mission_id": state.mission_id},
            vault_headers=vault_headers_for(state, argv, state.target or ""),
        )

        # ── 5) typed-argv validation (CommandProposal path) ──
        try:
            validate_exec_request(exec_request)
        except GateDenied as e:
            outcome = outcome_from_denial(e, argv=argv, target=state.target or "",
                                          source="planner")
            if self.failed_memory.repeat_blocked(outcome):
                await self._fail_step(step, state, outcome,
                                      prefix="[STRATEGY BLOCKED] repeat of a denied strategy")
                return
            self.failed_memory.remember(outcome)
            await self._fail_step(step, state, outcome, prefix="[GATE]")
            return

        # ── 6) security gate ──
        result: Dict[str, Any] = {}
        outcome: Optional[ExecutionOutcome] = None
        try:
            async def _tool_stream_cb(event: str, payload: dict) -> None:
                # live output chunks cross a WS boundary BEFORE the capture
                # pass runs for this step — apply the same guards here
                if event == "tool_output":
                    chunk = (payload or {}).get("output", "")
                    from app.nexus.validation import retrieval_step_kind
                    if retrieval_step_kind(state, str(chunk).strip(),
                                           step.description or ""):
                        payload = {"output": "***REDACTED***"}
                    else:
                        payload = {"output": self._redact_mission_text(
                            str(chunk), state)}
                await self._emit(event, payload)
            # ── Phase 2: surface lifecycle (DISCOVERED -> IN_PROGRESS) ──
            # Deterministic, telemetry-only: marks the surface being tested
            # as IN_PROGRESS before execution (no-op for unknown surfaces;
            # never weakens the gate — the step still runs exec_gate below).
            try:
                from app.nexus.surface_tracker import mark_surface_in_progress
                mark_surface_in_progress(state, _step_target_path(step), tool,
                                         host=_mission_hostport(state))
            except Exception:
                pass
            # P17: liveness heartbeat — long silent tools (full-port nmap,
            # java scanners) previously produced WS gaps long enough for any
            # supervisor keepalive to kill the session. A status frame every
            # 60 s keeps the channel provably alive during execution.
            async def _step_heartbeat():
                import asyncio as _aio
                _t0 = time.monotonic()
                while True:
                    await _aio.sleep(60)
                    try:
                        await self._emit("status", {
                            "status": "executing",
                            "message": f"step {step.id} ({tool}) still running "
                                       f"{int(time.monotonic() - _t0)}s"})
                    except Exception:
                        pass

            _is_guided_bench = getattr(state, "benchmark_profile", "") == "juice_shop_10m"
            _reserve_report = 0.0 if _is_guided_bench else float(getattr(_config, "PLAN_REPORT_RESERVE_SECONDS", 45.0) or 45.0)
            _min_tool_duration = float(getattr(_config, "MIN_TOOL_EXECUTION_SECONDS", 2.0) or 2.0)
            _rem_step = remaining_mission_time(state)
            _avail_window = _rem_step - _reserve_report
            if _avail_window < _min_tool_duration:
                logger.warning(
                    "Execution halted: available window (%.1fs) < minimum permitted tool duration (%.1fs) (remaining: %.1fs, reserve: %.1fs)",
                    _avail_window, _min_tool_duration, _rem_step, _reserve_report,
                )
                outcome = outcome_from_result({
                    "status": "cancelled",
                    "returncode": -1,
                    "output": f"Execution halted: available execution window ({_avail_window:.1f}s) is less than minimum tool duration ({_min_tool_duration:.1f}s)",
                    "timed_out": True,
                }, argv=argv, target=state.target or "", risk_class="unknown", source="planner")
                await self._fail_step(step, state, outcome, terminal_reason="timeout: mission_deadline_approaching")
                return outcome

            _nominal_timeout = float(exec_request.timeout or 300)
            _tool_window = min(_nominal_timeout, _avail_window)
            exec_request.timeout = int(max(1, _tool_window))
            _hb = asyncio.create_task(_step_heartbeat())
            try:
                result = await asyncio.wait_for(
                    exec_gate(exec_request, callback=_tool_stream_cb),
                    timeout=_tool_window,
                )
            except asyncio.TimeoutError:
                result = {
                    "status": "timeout",
                    "returncode": -1,
                    "error": f"Tool execution exceeded permitted window ({_tool_window:.1f}s)",
                    "output": f"Tool execution timed out after {_tool_window:.1f}s",
                    "timed_out": True,
                }
            finally:
                _hb.cancel()
            result = result or {}
            outcome = outcome_from_result(result, argv=argv,
                                          target=state.target or "",
                                          risk_class="unknown", source="planner")
        except GateDenied as e:
            outcome = outcome_from_denial(e, argv=argv, target=state.target or "",
                                          source="planner")
            try:
                from app.nexus.tool_failure_learning import record_tool_failure
                record_tool_failure(state, tool, "DENIED", command_signature=step.command or "", target_surface=_step_target_path(step))
            except Exception:
                pass
            if self.failed_memory.repeat_blocked(outcome):
                await self._fail_step(step, state, outcome,
                                      prefix="[STRATEGY BLOCKED]")
                return
            self.failed_memory.remember(outcome)
            await self._fail_step(step, state, outcome, prefix="[GATE]")
            return
        except Exception as e:
            outcome = ExecutionOutcome(
                tool=tool, argv=list(argv), target=state.target or "",
                success=False, decision="denied",
                failure_type=FailureType.UNKNOWN_FAILURE,
                policy_rule="EXECUTION_ERROR", retryable=True,
                alternatives=ALTERNATIVES.get(FailureType.UNKNOWN_FAILURE.value, []))
            result = {"returncode": 1, "stdout": "", "stderr": str(e), "error": str(e)}
            try:
                from app.nexus.tool_failure_learning import record_tool_failure
                record_tool_failure(state, tool, "UNAVAILABLE", command_signature=step.command or "", target_surface=_step_target_path(step))
            except Exception:
                pass

        if not outcome.success:
            self.failed_memory.remember(outcome)

        output = (result.get("stdout") or result.get("output")
                  or result.get("stderr") or "")
        step.status = "done" if outcome.success else "failed"
        step.output = output or ""
        step.outcome = outcome.to_dict()
        if result.get("http_status") is not None:
            step.outcome["http_status"] = result["http_status"]
        if isinstance(result.get("headers"), dict):
            # Preserve only response-header names for validator proof. Values
            # can contain session material and are not required to prove an
            # absent hardening header.
            step.outcome["response_header_names"] = sorted(
                str(name).strip().lower() for name in result["headers"]
            )
        state.execution_outcomes.append(outcome.to_dict())
        if not outcome.success:
            state.failed_commands.append(step.command)

        # ── ARCHITECTURE (RULE 6): single authoritative score entry point ──
        # Every step's tool outcome is forwarded to apply_outcome so the
        # benchmark can prove which production event moved which score.
        # Negative-polarity observations cannot move exploitation or
        # validation; recon-only tools cannot move exploitation.
        try:
            from app.nexus.objective_score_updater import apply_outcome
            apply_outcome(state, outcome,
                          evidence_refs=[f"step-{step.id}"])
        except Exception as _e:
            logger.warning(f"apply_outcome failed: {_e}")

        # ── ARCHITECTURE (RULE 7/8): persist semantic task outcome ──
        # The mission task ledger is the durable source of truth for
        # "already attempted" work. The planner consults it before
        # enqueueing so a successful/negatively-evidenced/abandoned
        # task is not re-enqueued blindly. Outcome class drives
        # bounded retry policy.
        try:
            from app.nexus.task_state import register_outcome
            _sk = ""
            try:
                from app.nexus.mission_queue import MissionQueue
                _sk = MissionQueue.semantic_key(
                    tool, argv, state.target or "",
                    method=argv[1] if len(argv) > 1 else "GET",
                    technique=step.description or "unknown",
                    normalized_input=step.command or "",
                )
            except Exception:
                _sk = f"planner:{step.id}"
            if _sk:
                register_outcome(state, semantic_key=_sk, outcome=outcome)
        except Exception as _e:
            logger.warning(f"register_outcome failed: {_e}")

        # ── ARCHITECTURE (Rule 7): capability cooldowns ──
        # A repeat ``TOOL_POLICY_DENIED`` for the same (capability,
        # surface) hard-cools the pair; ``TOOL_RUNTIME_ERROR`` and
        # ``TOOL_USAGE_ERROR`` apply softer cooldowns so the planner
        # either picks an alternative or repairs the invocation.
        try:
            from app.nexus.capability_admission import (
                CapabilityCandidate,
                record_capability_cooldown,
            )
            from app.nexus.outcome_taxonomy import classify_outcome_strict
            klass = classify_outcome_strict(
                {"failure_type": outcome.failure_type,
                 "success": outcome.success,
                 "decision": outcome.decision}
            )
            _cap_id = (step.admission_capability_id
                       if hasattr(step, "admission_capability_id")
                       else "") or (
                step.description or tool or "unknown"
            )
            cd_candidate = CapabilityCandidate(
                tool=tool,
                argv=list(argv),
                target=state.target or "",
                method=argv[1] if len(argv) > 1 and argv[1].upper() in {
                    "GET", "POST", "PUT", "DELETE", "PATCH",
                } else "GET",
                technique=step.description or "unknown",
                capability_id=_cap_id,
                purpose=step.description or "",
            )
            record_capability_cooldown(
                state, candidate=cd_candidate,
                outcome_class=klass.value,
                reason=(outcome.denial_reason or outcome.stderr or "")[:200],
            )
        except Exception as _e:
            logger.warning(f"cooldown recording failed: {_e}")

        # probe/validation dedup bookkeeping
        if outcome.success and tool == "local_http_fetch":
            from app.nexus.validation_control import canonical_target as _canon_u
            url = argv[-1] if argv else ""
            if "POST" in argv and ("-m" in argv or "--method" in argv):
                entry = f"POST:{_canon_u(url)}"
            else:
                entry = _canon_u(url)
            if entry not in state.probed_urls:
                state.probed_urls.append(entry)
            # Phase 7 fix: a completed fetch of a .js entry bundle counts as
            # mined (bounded per mission) regardless of outcome — no refetch.
            if url.lower().endswith(".js") and url not in getattr(
                    state, "js_bundles_mined", []):
                state.js_bundles_mined.append(url)

        exec_time = float(result.get("execution_time") or result.get("duration") or 0.0)
        # P17: vault capture from successful auth-style responses (same-host
        # session material; excluded from all serialization).
        try:
            _cap_url = next((a for a in argv[1:] if a.startswith("http")),
                            state.target or "")
            _cap_status = int(result.get("http_status")
                              or result.get("status_code") or (200 if outcome and outcome.success else 0))
            if vault_capture(state, _cap_url, output, _cap_status, step_id=step.id):
                await self._emit_status(
                    "objective", "Session token captured into vault "
                    "(same-host authenticated requests enabled)")
            else:
                # Fix #6: Evict tokens if server returned 401/403 on authenticated request
                from app.nexus.auth_context import record_auth_outcome
                was_auth = bool(exec_request.vault_headers)
                record_auth_outcome(state, _cap_url, _cap_status, was_authenticated=was_auth)
        except Exception as e:
            logger.warning(f"vault capture failed: {e}")
        state.tool_attempts[tool] = state.tool_attempts.get(tool, 0) + 1
        state.tool_durations[tool] = state.tool_durations.get(tool, 0.0) + exec_time
        state.phase_times[state.objective_phase] = (
            state.phase_times.get(state.objective_phase, 0.0) + exec_time)

        # capture retrieved credentials BEFORE any event may serialize the
        # output, so every boundary (step_end, findings, outcome) redacts the
        # just-retrieved value
        retrieved = capture_retrieved_credentials(
            state, output, step.id, tool,
            step_description=step.description or "")
        if retrieved:
            await self._emit_status(
                "objective", f"Retrieved {retrieved} credential/answer value(s)")

        await self._emit("step_end", {
            "step_id": step.id, "status": step.status,
            "output": self._redact_mission_text(step.output, state),
            "command": step.command,
            "outcome": self._redact_outcome_payload(step.outcome, state)})

        # ── 7) observe + evidence + findings ──
        state.status = "observing"
        await self._emit_status("observing")
        findings: List[str] = []
        _is_tool_err = False
        if step.output:
            from app.nexus.error_classifier import is_tool_or_runtime_error, classify_execution_error
            from app.nexus.tool_failure_learning import record_tool_failure
            _retcode = int((result or {}).get("returncode", 0) or (result or {}).get("status_code", 0) if (outcome and not outcome.success) else 0)
            if is_tool_or_runtime_error(step.output, _retcode):
                _is_tool_err = True
                _err_type = classify_execution_error(_retcode, stdout=step.output, stderr=(result or {}).get("stderr", ""), tool=tool)
                record_tool_failure(state, tool, _err_type, command_signature=step.command or "", target_surface=_step_target_path(step))
                findings = []
            else:
                _obs_kwargs = {}
                if getattr(state, "mission_id", ""):
                    _obs_kwargs["mission_id"] = state.mission_id
                from app.nexus.benchmark import is_benchmark_mode as _is_bench_fn
                from app.nexus.router import optional_strict_kwargs as _opt_strict
                _obs_strict_kwargs = _opt_strict(
                    observe,
                    True if _is_bench_fn(state) else None,
                )
                try:
                    findings = list(await observe(
                        step.id, tool or "unknown", step.command or "",
                        step.output, outcome, **_obs_kwargs, **_obs_strict_kwargs) or [])
                except TypeError:
                    # Legacy observe() implementations (test doubles) predate the
                    # mission_id / strict_model parameters — retry without them.
                    try:
                        findings = list(await observe(
                            step.id, tool or "unknown", step.command or "",
                            step.output, outcome, **_obs_kwargs) or [])
                    except TypeError:
                        findings = list(await observe(
                            step.id, tool or "unknown", step.command or "",
                            step.output, outcome) or [])
            step.findings = findings
            state.evidence.extend(findings)
            await self._emit("findings", {
                "step_id": step.id,
                "findings": [self._redact_mission_text(f, state)
                             for f in findings]})

        observations = list(findings)
        if not _is_tool_err:
            observations.extend(extract_endpoint_facts(output, tool))
            # Process scanner output file artifacts (Dirsearch, FFuf, Gobuster, Nmap)
            if step.output:
                try:
                    from app.nexus.scanner_artifacts import process_scanner_artifacts
                    art_findings, art_rec = process_scanner_artifacts(
                        step, state, step.output, tool or "", step.command or ""
                    )
                    if art_findings:
                        findings.extend(art_findings)
                        observations.extend(art_findings)
                        state.evidence.extend(art_findings)
                except Exception as _e_art:
                    logger.warning(f"process_scanner_artifacts error: {_e_art}")
        # P15: the deterministic injected-credential login POST is the one
        # probe whose differential response can constitute structural proof
        # (200 + credential material where anonymous access was refused).
        # P18 (C2): recognize ANY injected-credential POST to an auth path —
        # the previous predicate matched only the legacy "1'='1" payload, so
        # correct bypass probes (e.g. "' OR true--") were never verified.
        try:
            from app.nexus.validation import _auth_path as _is_auth_path
            _probe_url = next((a for a in argv if a.startswith("http")), "")
            _auth_probe = bool(
                tool == "local_http_fetch" and argv
                and ("-m" in argv or "--method" in argv) and "--data" in argv
                and _is_auth_path(_probe_url))
        except Exception:
            _auth_probe = bool(
                tool == "local_http_fetch" and argv
                and ("-m" in argv or "--method" in argv) and "--data" in argv
                and any("1'='1" in a for a in argv))
        _probe_status = int((result or {}).get("http_status")
                            or (result or {}).get("status_code")
                            or (200 if (outcome and outcome.success) else 0))
        if not _is_tool_err:
            for rec in validation_result_facts(output, tool,
                                               evidence_ref=str(step.id),
                                               auth_bypass_probe=_auth_probe,
                                               target_url=_probe_url,
                                               http_status=_probe_status,
                                               response_headers=(result or {}).get("headers"),
                                               command=step.command or "",
                                               state=state):
                state.validation_results.append(rec)
                observations.append(rec.get("fact", ""))
                # RULE 3 / RULE 13: an auth-bypass differential is the canonical
                # example of a structural validator result. Wire it through the
                # authoritative register so the score and finding promotion both
                # flow through the single official path.
                # Register validator results for ALL confirmed proof types,
                # not just auth_bypass and flag_capture.
                _CONFIRMED_FACT_TYPES = {
                    "auth_bypass_confirmed", "flag_captured",
                    "sqli_error_confirmed", "misconfig_confirmed",
                    "sensitive_exposure_confirmed", "path_traversal_confirmed",
                    "idor_confirmed", "redirect_confirmed", "dom_xss_confirmed",
                    "reflected_xss_confirmed", "header_xss_confirmed", "persisted_xss_confirmed", "csp_bypass_confirmed",
                    "jwt_confirmed", "jwt_none_confirmed", "jwt_weak_secret_confirmed",
                    "business_logic_confirmed",
                    "nosql_confirmed",
                    "ssrf_confirmed",
                    "csrf_confirmed",
                    "component_confirmed",
                    "crypto_easter_egg_confirmed",
                    "crypto_paywall_confirmed",
                    "crypto_continue_code_confirmed",
                    "crypto_coupon_confirmed",
                    "crypto_credential_leak_confirmed",
                }
                if rec.get("result_class") == "CONFIRMED" or rec.get("type") in _CONFIRMED_FACT_TYPES:
                    try:
                        from app.nexus.validation import register_validator_result
                        target_url = rec.get("target", "") or _probe_url
                        base_tgt = target_url.split("?")[0].rstrip("/")
                        cand_id = None
                        from app.nexus.validation import _normalize_target_url
                        norm_base = _normalize_target_url(base_tgt)
                        # Priority 1: exact target match
                        for pf in (getattr(state, "potential_findings", []) or []):
                            pf_tgt = _normalize_target_url(getattr(pf, "target", "") or "").split("?")[0].rstrip("/")
                            if pf_tgt and pf_tgt == norm_base:
                                cand_id = pf.id
                                break
                        # Priority 2: path-specific match (never bare host root)
                        if not cand_id:
                            import urllib.parse
                            req_p = urllib.parse.urlsplit(norm_base).path.rstrip("/")
                            if req_p:
                                for pf in (getattr(state, "potential_findings", []) or []):
                                    pf_tgt = _normalize_target_url(getattr(pf, "target", "") or "").split("?")[0].rstrip("/")
                                    pf_p = urllib.parse.urlsplit(pf_tgt).path.rstrip("/")
                                    if pf_p and (pf_p == req_p or pf_p in req_p or req_p in pf_p):
                                        cand_id = pf.id
                                        break
                        v_id = rec.get("validator_id", "")
                        if not v_id:
                            # Derive validator_id from the fact type
                            _TYPE_TO_VALIDATOR = {
                                "flag_captured": "flag_capture",
                                "auth_bypass_confirmed": "auth_bypass_probe",
                                "sqli_error_confirmed": "sqli_error_oracle",
                                "misconfig_confirmed": "misconfig_probe",
                                "sensitive_exposure_confirmed": "sensitive_exposure_probe",
                                "path_traversal_confirmed": "path_traversal_probe",
                                "idor_confirmed": "idor_probe",
                                "redirect_confirmed": "redirect_probe",
                                "dom_xss_confirmed": "xss_reflection",
                                "reflected_xss_confirmed": "xss_reflection",
                                "header_xss_confirmed": "xss_reflection",
                                "persisted_xss_confirmed": "xss_reflection",
                                "csp_bypass_confirmed": "xss_reflection",
                                "jwt_confirmed": "jwt_probe",
                                "jwt_none_confirmed": "jwt_probe",
                                "jwt_weak_secret_confirmed": "jwt_probe",
                                "business_logic_confirmed": "business_logic_probe",
                                "nosql_confirmed": "nosql_probe",
                                "ssrf_confirmed": "ssrf_self_reference",
                                "csrf_confirmed": "csrf_probe",
                                "component_confirmed": "vulnerable_component_probe",
                                "crypto_easter_egg_confirmed": "crypto_storage_probe",
                                "crypto_paywall_confirmed": "crypto_storage_probe",
                                "crypto_continue_code_confirmed": "crypto_storage_probe",
                                "crypto_coupon_confirmed": "crypto_storage_probe",
                                "crypto_credential_leak_confirmed": "crypto_storage_probe",
                                "file_upload_confirmed": "file_integrity_probe",
                                "file_static_leak_confirmed": "file_integrity_probe",
                                "file_data_export_confirmed": "file_integrity_probe",
                                "file_deluxe_membership_confirmed": "file_integrity_probe",
                                "file_product_tampering_confirmed": "file_integrity_probe",
                            }
                            v_id = _TYPE_TO_VALIDATOR.get(rec.get("type", ""), "auth_bypass_probe")
                        _reg_res = register_validator_result(
                            state,
                            validator_id=v_id,
                            target=base_tgt,
                            fact=rec.get("fact", "validation succeeded"),
                            evidence_refs=[f"step-{step.id}"],
                            result_class="CONFIRMED",
                            tool=tool,
                            candidate_id=cand_id,
                            vulnerability_class=rec.get("vulnerability_class", ""),
                        )
                        if not _reg_res.get("accepted"):
                            logger.warning(f"stage 1 validator registration refused for {v_id} on {base_tgt}: {_reg_res.get('reason')}")
                    except Exception as exc:
                        logger.warning(f"stage 1 validator registration failed: {exc}")
        # ── Stage 2: marker-gated payload-probe facts (XSS reflection /
        # SQL error signature / SSRF self-reference). Deterministic; fires
        # only on our own marked probe commands.
        try:
            from app.nexus.validation import detect_payload_probe_facts
            _probe_facts = detect_payload_probe_facts(
                step.command or "", output,
                int((result or {}).get("http_status")
                    or (result or {}).get("status_code") or 0),
                state.target or "")
            observations.extend(_probe_facts)
        except Exception as e:
            logger.warning(f"payload-probe detection failed: {e}")
        try:
            append_sqli_confirmation(
                state, step, output,
                status_code=int((result or {}).get("http_status")
                                or (result or {}).get("status_code") or 200),
                observations=observations)
        except Exception as e:
            logger.warning(f"sqli confirmation check failed: {e}")
        # P15: sensitive-artifact milestone (progress only — never proof)
        try:
            from app.nexus.validation import artifact_retrieval_record
            _art = artifact_retrieval_record(
                argv[-1] if argv else "",
                int((result or {}).get("http_status")
                    or (result or {}).get("status_code") or 0),
                output)
            if _art is not None:
                state.validation_results.append(_art)
                observations.append(_art["fact"])
        except Exception as e:
            logger.warning(f"artifact record failed: {e}")
        # Extract HTTP metadata & bind observations to request identity
        import hashlib
        from urllib.parse import urlsplit
        from app.nexus.models import HttpRequestIdentity
        from app.nexus.soft404_detector import record_spa_shell, is_spa_fallback_response

        _resp_status = int((result or {}).get("http_status")
                           or (result or {}).get("status_code")
                           or (200 if (outcome and outcome.success) else 0))
        _content_type = (result or {}).get("content_type", "")
        _resp_hash = (result or {}).get("response_hash", "")
        if not _resp_hash and output:
            _resp_hash = hashlib.sha256(" ".join(output.split()).encode("utf-8", errors="replace")).hexdigest()[:16]

        # Stage 1: bind observations to the REQUEST that produced them
        _req_url, _req_method = _request_binding_from_argv(argv, tool)
        _step_host = ""
        if _req_url:
            try:
                _step_host = urlsplit(_req_url).netloc
            except Exception:
                pass
        if not _step_host:
            _step_host = _mission_hostport(state)

        # Bounded content analysis: response hashing & encoding recognition
        from app.nexus.evidence import analyze_response_content
        _resp_analysis = analyze_response_content(
            output, status_code=_resp_status, content_type=_content_type,
            request_url=_req_url, state=state
        )
        if _resp_analysis.get("full_hash"):
            _resp_hash = _resp_analysis["full_hash"][:16]
        if _resp_analysis.get("is_duplicate_response") and _resp_status in (404, 403, 500):
            observations.append(
                f"Repeated response signature ({_resp_analysis['full_hash'][:12]}) on {_req_url}: {_resp_analysis['shared_pattern_summary']}"
            )
        elif _resp_analysis.get("is_encoded") and _resp_analysis.get("decoded_content"):
            _dec = _resp_analysis["decoded_content"].strip()
            observations.append(
                f"Bounded content analysis: response contains {_resp_analysis['encoding']} encoded text: '{_dec[:100]}'"
            )

        # SPA shell baseline recording on root target
        _is_root_fetch = False
        if _req_url:
            try:
                _p = urlsplit(_req_url).path
                if _p in ("", "/") and _resp_status == 200:
                    _is_root_fetch = True
            except Exception:
                pass
        if _is_root_fetch and output:
            record_spa_shell(state, _step_host, output, status_code=_resp_status, content_type=_content_type)

        # SPA fallback detection: test unknown frontend paths against the known SPA shell
        _is_spa_fallback = False
        if not _is_root_fetch and output and _resp_status == 200:
            _is_spa_fallback = is_spa_fallback_response(
                state, _req_url, _resp_status, output,
                content_type=_content_type, response_hash=_resp_hash
            )
            if _is_spa_fallback:
                observations.append(f"likely frontend fallback: {_req_url} matches SPA shell fallback (not a distinct API endpoint)")

        req_identity = HttpRequestIdentity(
            method=(_req_method or "GET").upper(),
            normalized_url=_req_url or state.target or "",
            target=state.target or "",
            mission_id=getattr(state, "mission_id", "") or "",
            execution_context={
                "step_id": step.id,
                "tool": tool,
                "command": step.command or "",
            },
            response_status=_resp_status,
            content_type=_content_type,
            response_hash=_resp_hash,
        )

        new_items, new_facts = self.evidence_store.add(
            str(step.id), tool, state.target or "", observations,
            request_url=_req_url, method=_req_method, state=state,
            request_identity=req_identity, content_type=_content_type,
            response_hash=_resp_hash, status_code=_resp_status)
        sync_state_evidence(state, self.evidence_store)
        # Wire validator provenance from any registered results into newly synced evidence items
        for vr in (getattr(state, "validator_results", []) or []):
            if vr.get("result_class") == "CONFIRMED" or vr.get("validator_id"):
                v_id = vr.get("validator_id")
                v_fact = vr.get("fact", "")
                v_refs = set(vr.get("evidence_refs", []))
                v_target = str(vr.get("target", "")).split("?")[0].rstrip("/")
                for it in (getattr(state, "evidence_items", []) or []):
                    if (str(it.id) in v_refs
                            or any(r in v_refs for r in (getattr(it, "references", []) or []))
                            or (v_target and getattr(it, "request_url", "").split("?")[0].rstrip("/") == v_target)
                            or (v_fact and it.normalized_fact == v_fact)):
                        it.validator_id = v_id
                        it.validation_result = v_fact
                        it.validation_timestamp = vr.get("timestamp", time.time())
        # Stage 4: record explicit contradiction relations between positive
        # observations and authoritative negatives on the SAME cell — both
        # survive; neither erases the other.
        try:
            from app.nexus.evidence import relate_contradictions
            relate_contradictions(self.evidence_store)
            sync_state_evidence(state, self.evidence_store)
        except Exception as e:
            logger.warning(f"contradiction relation failed: {e}")
        # ── ARCHITECTURE (RULE 6): forward new evidence items to the
        # authoritative score updater. Negative-polarity items are
        # silently dropped (no exploitation/validation bump) per RULE 2.
        try:
            from app.nexus.objective_score_updater import apply_evidence
            for _ni in new_items:
                apply_evidence(state, _ni)
        except Exception as _e:
            logger.warning(f"apply_evidence failed: {_e}")

        # ── Multi-Port Service Discovery & Target Expansion ──
        try:
            from app.nexus.capabilities import extract_service_hints
            from app.nexus.service_inventory import extract_services_from_scan, record_service, mark_service_assessed
            from app.nexus.surface_tracker import register_surfaces
            _raw_target = _mission_hostport(state).split(":")[0] or state.target or "127.0.0.1"

            # Parse structured scan outputs (e.g. Nmap)
            _scanned_svcs = extract_services_from_scan(output, default_target=_raw_target)
            for _sc in _scanned_svcs:
                record_service(
                    state,
                    target=_sc["target"],
                    port=_sc["port"],
                    transport=_sc.get("transport_protocol", "tcp"),
                    app_proto=_sc.get("application_protocol", "unknown"),
                    raw_evidence=_sc.get("raw_evidence", ""),
                    banner=_sc.get("banner", ""),
                    verified=_sc.get("verified", False),
                )
                if _sc["port"] != 22 and _sc.get("application_protocol") in ("http", "https", "unknown"):
                    try:
                        register_surfaces(
                            state, [("/", 200)],
                            source_tool=tool,
                            evidence_ref=str(step.id),
                            host=f"{_sc['target']}:{_sc['port']}",
                        )
                    except Exception:
                        pass

            _curr_ports = set()
            for _svc in (getattr(state, "discovered_services", []) or []):
                if ":" in _svc:
                    try:
                        _curr_ports.add(int(_svc.split(":")[-1]))
                    except Exception:
                        pass
            _svc_hints = extract_service_hints(output, _curr_ports, host=_raw_target)
            if _svc_hints:
                for _sh in _svc_hints:
                    _port_str = _sh.split(":")[-1] if ":" in _sh else ""
                    _host_str = _sh.split(":")[0] if ":" in _sh else _sh
                    _port_int = int(_port_str) if _port_str.isdigit() else 80
                    record_service(
                        state,
                        target=_host_str,
                        port=_port_int,
                        transport="tcp",
                        app_proto="ssh" if _port_int == 22 else "http",
                        raw_evidence=f"Discovered port {_port_int} on {_host_str}",
                    )
                    # Register root surface for newly discovered service (skip ssh/22 for HTTP surface)
                    if _port_str != "22":
                        try:
                            register_surfaces(
                                state, [("/", 200)],
                                source_tool=tool,
                                evidence_ref=str(step.id),
                                host=_sh,
                            )
                        except Exception as _rse:
                            logger.warning(f"register_surfaces failed for {_sh}: {_rse}")
                    await self._emit_status(
                        "objective",
                        f"Discovered network service endpoint on {_sh}; registered for multi-port assessment."
                    )

            # Mark service assessed if step executed against it
            if step.command:
                from urllib.parse import urlsplit
                _cmd_str = step.command
                _u_m = re.search(r"https?://([^\s/]+)", _cmd_str)
                if _u_m:
                    _netloc = _u_m.group(1)
                    _p = int(_netloc.split(":")[-1]) if ":" in _netloc else (443 if "https://" in _cmd_str else 80)
                    _h = _netloc.split(":")[0]
                    mark_service_assessed(state, _h, _p)
                elif "rsync" in tool and "rsync://" in _cmd_str:
                    _rs_m = re.search(r"rsync://([^\s/]+)", _cmd_str)
                    if _rs_m:
                        _rnet = _rs_m.group(1)
                        _p = int(_rnet.split(":")[-1]) if ":" in _rnet else 873
                        _h = _rnet.split(":")[0]
                        mark_service_assessed(state, _h, _p)
                elif "ssh" in tool:
                    _p_m = re.search(r"-p\s*(\d+)", _cmd_str)
                    _sp = int(_p_m.group(1)) if _p_m else 22
                    mark_service_assessed(state, _raw_target, _sp)
                elif tool in ("tcp_interact", "nc", "ncat", "socat") or "nc " in _cmd_str:
                    _tcp_m = re.search(r"(?:nc|ncat|socat|tcp_interact)\s+(?:-[a-zA-Z0-9_-]+\s+)*([^\s]+)\s+(\d+)", _cmd_str)
                    if _tcp_m:
                        _th = _tcp_m.group(1)
                        _tp = int(_tcp_m.group(2))
                        from app.nexus.service_inventory import mark_service_transport_connected
                        mark_service_transport_connected(state, _th, _tp)
        except Exception as _e:
            logger.warning(f"service hints extraction failed: {_e}")

        # ── P9: surface registry + structured application facts ──
        # Deterministic extraction (no LLM): every link/form/robots path/
        # header hint/scanner result in the tool output registers surfaces,
        # and the structured application facts feed the P6-B/P6-LFI candidate
        # branches (previously never populated — dead code). Surface state is
        # emitted as telemetry on change only (bounded).
        from app.nexus.application_facts import extract_application_facts
        from app.nexus.surface_tracker import (
            extract_surface_hints,
            mark_surface_activity,
            register_surfaces,
            render_surface_inventory,
            surface_key,
        )
        _af = extract_application_facts(output, tool)
        if _af.to_dict():
            # P9: key by the EVIDENCE ITEM id (e.g. "e1"), which is what the
            # candidate-generation consumers look up — keying by the step id
            # made the P6-B/P6-LFI structural branches unreachable.
            for _ni in new_items:
                if getattr(_ni, "observation_kind", "") == "BENCHMARK_METADATA":
                    continue
                state.application_facts[_ni.id] = _af.to_dict()
        # P42 F-04: surface registry is now fed by application_facts too.
        # Without this hook the structured facts only informed
        # ``_candidate_from_item``, ``_surface_candidate``, ``target_profile``,
        # ``capability_ranking``, and ``strategy_engine``. The endpoint /
        # object_refs / parameters structure is registered as first-class
        # surfaces so the planner can target them for follow-up probes.
        try:
            from app.nexus.surface_tracker import (
                register_surfaces_from_application_facts,
            )
            _eid = (new_items[0].id if new_items else "")
            _host = _step_host or _mission_hostport(state)
            register_surfaces_from_application_facts(
                state,
                getattr(state, "application_facts", {}) or {},
                host=_host,
                evidence_ref=_eid,
            )
        except Exception:
            pass

        # P42 F-01 / F-02: ingest the Juice Shop /api/Challenges response
        # into ``state.challenge_state`` whenever the planner fires a
        # local_http_fetch against a challenges-shaped URL. The
        # ingestion is idempotent (multiple fetches / notifications do
        # not duplicate logical challenges). The trigger is keyed on
        # the parsed URL so we don't depend on a hard-coded catalog
        # filename.
        try:
            from app.nexus.benchmark import is_benchmark_mode
            if not is_benchmark_mode(state):
                from app.nexus.challenge_ingestion import (
                    ingest_challenge_catalog,
                    looks_like_challenges_payload,
                )
                _cmd = (step.command or "")
                _is_challenges_url = (
                    "challenges" in _cmd.lower()
                    and ("local_http_fetch" in _cmd or tool == "local_http_fetch"
                         or tool == "curl" or tool == "wget")
                )
                if _is_challenges_url or looks_like_challenges_payload(output or ""):
                    _eid = new_items[0].id if new_items else ""
                    _src = "/api/Challenges"
                    try:
                        import re as _re
                        _m = _re.search(r"(https?://\S+(?:api/challenges|challenges/?)\S*)",
                                        _cmd)
                        if _m:
                            _src = _m.group(1).rstrip("'\"")
                    except Exception:
                        pass
                    ingest_challenge_catalog(state, output or "",
                                              source_url=_src,
                                              evidence_id=_eid)
        except Exception:
            pass
        # ── Phase 7 fix: SOFT_200_DETECTED behavioral signal ──
        # Wordlist-scanner output dominated by one identical
        # (status, size) fingerprint is recorded once on the state; the
        # validation chain then suspends directory enumeration for this host
        # and the reflection prompt steers the LLM to structure-aware
        # discovery (JS bundles, API routes, auth surfaces).
        try:
            from app.nexus.surface_tracker import record_soft200_signal
            if record_soft200_signal(state, output, tool,
                                     host=_mission_hostport(state)):
                await self._emit_status(
                    "objective",
                    "SOFT_200_DETECTED: wordlist scanners suspended for this "
                    "target (uniform responses); switching to structure-aware "
                    "discovery")
        except Exception as e:
            logger.warning(f"soft-200 signal recording failed: {e}")
        # ── Phase 1: incremental evidence-derived target profile ──
        # Deterministic, provenance-bound, mission-isolated (no I/O, no LLM,
        # no execution path). Merges only the newly added evidence items and
        # their structured application facts into the cached profile.
        from app.nexus.target_profile import update_target_profile
        update_target_profile(state, new_items)
        _before = set(state.surfaces.keys())
        _new_surfaces = register_surfaces(
            state, extract_surface_hints(
                output, tool, state=state, host=_step_host or _mission_hostport(state),
                target_url=_req_url, status_code=_resp_status,
                content_type=_content_type, response_hash=_resp_hash
            ), tool,
            evidence_ref=str(step.id), host=_step_host or _mission_hostport(state),
            parent_path=_step_target_of(state, step))
        try:
            from app.nexus.dynamic_crawler import DynamicCrawler
            DynamicCrawler.process_http_response(
                state,
                url=_req_url or f"http://{_step_host or _mission_hostport(state)}/",
                status_code=_resp_status or 200,
                headers={"content-type": _content_type} if _content_type else {},
                body=output,
            )
        except Exception as _dce:
            logger.debug(f"DynamicCrawler processing ignored: {_dce}")
        _rc = ("DENIED" if not outcome.success and (
                   getattr(outcome, "decision", "") in ("denied", "blocked")
                   or getattr(outcome, "policy_rule", "UNKNOWN") != "UNKNOWN"
                   or not getattr(outcome, "retryable", True))
               else "ERROR" if not outcome.success
               else "INFORMATIVE" if new_facts > 0 else "NO_SIGNAL")
        # P16: feed the adaptive per-(tool,path) suppression streak — a
        # valuable (net-new-evidence) result resets it.
        try:
            _record_tool_path_result(
                state, argv, valuable=(_rc == "INFORMATIVE"),
                hypothesis_class=_hypothesis_class_of_step(step),
                was_denied=(_rc == "DENIED"))
        except Exception as e:
            logger.warning(f"adaptive streak update failed: {e}")
        _pol = "POSITIVE" if _rc == "INFORMATIVE" else "NEUTRAL"
        for _it in new_items:
            if getattr(_it, "polarity", "").upper() == "POSITIVE":
                _pol = "POSITIVE"
                break
            elif getattr(_it, "polarity", "").upper() == "NEGATIVE":
                _pol = "NEGATIVE"
        mark_surface_activity(state, _step_target_path(step), tool, _rc,
                              host=_step_host or _mission_hostport(state),
                              status_code=_resp_status,
                              response_hash=_resp_hash,
                              evidence_polarity=_pol)
        if _new_surfaces or set(state.surfaces.keys()) != _before:
            await self._emit("surface_updated", {
                "step_id": step.id,
                "new_surfaces": _new_surfaces,
                "surface_count": len(state.surfaces),
                "inventory": self._redact_mission_text(
                    render_surface_inventory(state), state),
            })

        captured = capture_flags(state, output)
        if captured:
            await self._emit_status("objective", f"Captured {captured} flag token(s)")

        if not step.command or step.output == "No command provided for step.":
            # Missing or unprovided command does not increment plateau streak
            pass
        elif new_facts == 0:
            state.plateau_streak += 1
        else:
            state.plateau_streak = 0

        # ── 8) P5 browser observation ingestion (budget + telemetry) ──
        if tool == "browser_observe":
            try:
                from app.nexus.browser_intelligence import ingest_browser_step
                ingest_browser_step(state, step)
            except Exception:
                pass

        update_potential_findings(state)
        update_objective_phase(state)

        # cross-mission technique memory (module-attribute access for tests)
        try:
            from app.nexus import memory
            memory.store_technique(
                challenge_name=(state.goal or "")[:100],
                vulnerability_type="unknown",
                tools_used=[tool],
                exploit_pattern=f"mission step {step.id}",
                commands=[step.command],
                success=outcome.success,
            )
        except Exception:
            pass

    # ── plan/step insertion ───────────────────────────────────────────────────
    async def _insert_probe(self, state: MissionState, step: MissionStep,
                            reason: str = "validation"):
        """Insert a deterministic probe/validation step at the current
        position so it executes next (P4-C.2), announcing the plan update.

        ALL step insertions flow through :func:`admit_candidate` so the
        planner cannot bypass the architectural admission boundary.
        """
        if getattr(state, "benchmark_profile", "") == "juice_shop_10m":
            from app.nexus.benchmark import is_low_value_static_asset_command
            if is_low_value_static_asset_command(getattr(step, "command", "") or ""):
                logger.info("Suppressing low-value static asset probe in guided benchmark: %s", (step.command or "")[:120])
                return None
        admitted = _admit_step(state, step, source=reason)
        if not admitted:
            return None
        idx = min(state.current_step, len(state.steps))
        state.steps.insert(idx, step)
        for i, s in enumerate(state.steps):
            s.id = i + 1
        if step.description and step.description.startswith("validation:"):
            from app.nexus.validation import emit_validator_lifecycle_event
            pf_key = _candidate_key_of_step(state, step)
            cand = None
            if pf_key:
                cand = next((p for p in getattr(state, "potential_findings", []) if f"{p.category}|{p.target}" == pf_key), None)
            v_id = getattr(cand, "proposed_validator", "") or step.tool
            c_id = getattr(cand, "id", "")
            tgt = getattr(cand, "target", "") or state.target or ""
            emit_validator_lifecycle_event(
                state, "DISPATCHED",
                validator_id=v_id,
                candidate_id=c_id,
                target=tgt,
                metadata={"step_id": step.id, "tool": step.tool, "reason": reason},
            )
        if hasattr(state, "plan_adaptations"):
            novelty = (
                "VALIDATION_DISPATCH" if (step.description and "validation" in step.description.lower())
                else "NEW_SURFACE" if "surface" in reason.lower()
                else "NEW_PARAMETER" if "parameter" in reason.lower()
                else "RECON_EXPANSION" if "recon" in reason.lower()
                else "STRATEGY_ADAPTATION"
            )
            _step_target_svc = ""
            if step.command:
                from urllib.parse import urlsplit as _us
                try:
                    for _part in step.command.split():
                        if _part.startswith("http"):
                            _step_target_svc = _us(_part).netloc
                            break
                except Exception:
                    pass
            if not _step_target_svc:
                _step_target_svc = _mission_hostport(state)
            _hyp_id = getattr(step, "admission_capability_id", "") or (step.description or "")[:40]

            ev_ref = getattr(step, "required_evidence", "") or (step.evidence_refs[0] if getattr(step, "evidence_refs", None) else "")
            state.plan_adaptations.append({
                "iteration": getattr(state, "iteration", 0),
                "action": "inserted_probe",
                "step_id": step.id,
                "tool": step.tool or "",
                "command": step.command or "",
                "description": step.description or "",
                "reason": reason,
                "novelty": novelty,
                "new_evidence_ref": ev_ref,
                "concrete_reason": f"{reason}: {step.description or step.command}",
                "target_service_id": _step_target_svc,
                "hypothesis_id": _hyp_id,
                "timestamp": time.time(),
            })
        await self._emit("plan_updated", {
            "new_steps": [step.model_dump()], "reason": reason})
        return step

    async def _append_step(self, state: MissionState, step: MissionStep,
                           reason: str = "reflection"):
        """Append a step at the end of the plan.

        ALL step insertions flow through :func:`admit_candidate` so the
        planner cannot bypass the architectural admission boundary. A
        rejected step is dropped (with telemetry) and the caller is
        free to propose an alternative.
        """
        if getattr(state, "benchmark_profile", "") == "juice_shop_10m":
            from app.nexus.benchmark import is_low_value_static_asset_command
            if is_low_value_static_asset_command(getattr(step, "command", "") or ""):
                logger.info("Suppressing low-value static asset probe in guided benchmark: %s", (step.command or "")[:120])
                return None
        admitted = _admit_step(state, step, source=reason)
        if not admitted:
            return None
        state.steps.append(step)
        for i, s in enumerate(state.steps):
            s.id = i + 1
        if step.description and step.description.startswith("validation:"):
            from app.nexus.validation import emit_validator_lifecycle_event
            pf_key = _candidate_key_of_step(state, step)
            cand = None
            if pf_key:
                cand = next((p for p in getattr(state, "potential_findings", []) if f"{p.category}|{p.target}" == pf_key), None)
            v_id = getattr(cand, "proposed_validator", "") or step.tool
            c_id = getattr(cand, "id", "")
            tgt = getattr(cand, "target", "") or state.target or ""
            emit_validator_lifecycle_event(
                state, "DISPATCHED",
                validator_id=v_id,
                candidate_id=c_id,
                target=tgt,
                metadata={"step_id": step.id, "tool": step.tool, "reason": reason},
            )
        if hasattr(state, "plan_adaptations"):
            novelty = (
                "VALIDATION_DISPATCH" if (step.description and "validation" in step.description.lower())
                else "NEW_SURFACE" if "surface" in reason.lower()
                else "NEW_PARAMETER" if "parameter" in reason.lower()
                else "RECON_EXPANSION" if "recon" in reason.lower()
                else "STRATEGY_ADAPTATION"
            )
            _step_target_svc = ""
            if step.command:
                from urllib.parse import urlsplit as _us
                try:
                    for _part in step.command.split():
                        if _part.startswith("http"):
                            _step_target_svc = _us(_part).netloc
                            break
                except Exception:
                    pass
            if not _step_target_svc:
                _step_target_svc = _mission_hostport(state)
            _hyp_id = getattr(step, "admission_capability_id", "") or (step.description or "")[:40]

            ev_ref = getattr(step, "required_evidence", "") or (step.evidence_refs[0] if getattr(step, "evidence_refs", None) else "")
            state.plan_adaptations.append({
                "iteration": getattr(state, "iteration", 0),
                "action": "appended_step",
                "step_id": step.id,
                "tool": step.tool or "",
                "command": step.command or "",
                "description": step.description or "",
                "reason": reason,
                "novelty": novelty,
                "new_evidence_ref": ev_ref,
                "concrete_reason": f"{reason}: {step.description or step.command}",
                "target_service_id": _step_target_svc,
                "hypothesis_id": _hyp_id,
                "timestamp": time.time(),
            })
        await self._emit("plan_updated", {
            "new_steps": [step.model_dump()], "reason": reason})
        return step

    async def reflect(self, state: MissionState) -> bool:
        state.status = "reflecting"
        await self._emit_status("reflecting")
        steps_before = len(state.steps)

        if confirmed_vulnerability(state) is not None:
            update_objective_phase(state)
            reassess_after_discovery(state, self, event_kind="reflect_confirmed")
            if is_full_pentest_mission(state):
                if should_continue_assessment(state) and state.iteration < getattr(_config, "NEXUS_MAX_ITERATIONS", 25):
                    # Multi-finding pentest mode: continue to find more vulnerabilities
                    pass
                else:
                    state.status = "complete"
                    state.stopped_reason = "vulnerability_confirmed"
                    return True
            else:
                state.status = "complete"
                state.stopped_reason = "vulnerability_confirmed"
                return True


        # Fix #4: MANDATORY VALIDATION PREEMPTION (Deterministic Scheduler Rule)
        # If any candidate is in or can reach VALIDATION_READY, validation takes absolute precedence.
        # Do not ask the LLM for another recon decision.
        update_potential_findings(state)
        pending_hyps = pending_validation_candidates(state)
        from app.nexus.validation_controller import (
            STATE_VALIDATION_READY,
            STATE_VALIDATING,
            transition_validation_state,
            evaluate_candidate_readiness,
        )

        ready_candidates = []
        for p in pending_hyps:
            st = getattr(p, "validation_state", "")
            if st == STATE_VALIDATION_READY:
                ready_candidates.append(p)
            elif st in ("UNTESTED", "CANDIDATE"):
                new_st, _ = evaluate_candidate_readiness(state, p)
                if new_st == STATE_VALIDATION_READY:
                    ready_candidates.append(p)

        if ready_candidates:
            for hv in ready_candidates:
                vs = next_validation_step(state, hv)
                if vs is not None:
                    try:
                        transition_validation_state(hv, STATE_VALIDATING, reason="preempting recon for validation")
                    except Exception as e:
                        logger.warning("Could not transition candidate %s to VALIDATING: %s", hv.id, e)
                    hv.retry_count = getattr(hv, "retry_count", 0) + 1
                    hv.last_validation_attempt = time.time()
                    from app.nexus.validation import CATEGORY_TO_VALIDATOR_MAP
                    hv.proposed_validator = CATEGORY_TO_VALIDATOR_MAP.get(hv.category, vs.tool)
                    state.validators_selected_count = getattr(state, "validators_selected_count", 0) + 1
                    from app.nexus.validation import emit_validator_lifecycle_event
                    emit_validator_lifecycle_event(
                        state, "SELECTED",
                        validator_id=hv.proposed_validator,
                        candidate_id=hv.id,
                        target=hv.target,
                        metadata={"category": hv.category},
                    )

                    # Fix #5: Retire competing obsolete reconnaissance tasks
                    curr_idx = state.current_step
                    for step_idx in range(curr_idx, len(state.steps)):
                        p_step = state.steps[step_idx]
                        if getattr(p_step, "status", "pending") == "pending":
                            if not (p_step.description and p_step.description.startswith("validation:")):
                                p_step.status = "cancelled"
                                p_step.terminal_reason = "cancelled: superseded_by_validation"

                    inserted = await self._insert_probe(state, vs, reason="validation-preemption")
                    if inserted is not None:
                        state.objective_phase = "VALIDATION"
                        await self._emit_status(
                            "objective",
                            f"Preempting recon to validate candidate: {hv.category} on {hv.target}",
                        )
                        return False
                    break

        update_potential_findings(state)
        update_objective_phase(state)

        _tgt_scheme = state.target if (state.target or "").startswith(("http://", "https://")) else f"http://{state.target or '127.0.0.1:3000'}"
        last_step = (
            state.steps[state.current_step]
            if (state.steps and state.current_step < len(state.steps))
            else (state.steps[-1] if state.steps else MissionStep(
                id=0, description="initial probe", tool="curl", command=f"curl -s -i {_tgt_scheme}"))
        )
        evidence_list = state.evidence[-10:] if len(state.evidence) > 10 else state.evidence
        evidence_text = "\n".join(evidence_list) if evidence_list else "None"
        # Credential values are not needed in reflection: redact them from the
        # prompt so the model only ever saw them in the raw step output that
        # retrieved them (necessary context), never in synthesized prompts.
        evidence_text = self._redact_mission_text(evidence_text, state)
        from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint

        if len(evidence_text) > 4000:
            try:
                evidence_text = await self.memory_compressor.acompress_text(
                    evidence_text,
                    max_tokens=2000,
                    strict_model=is_benchmark_mode(state),
                )
            except Exception as comp_exc:
                from app.services.provider_router import is_fail_closed_routing_error
                if is_fail_closed_routing_error(comp_exc):
                    raise
                evidence_text = evidence_text[-3000:]

        _is_step_bench_meta = is_benchmark_mode(state) and (
            is_benchmark_metadata_endpoint(getattr(last_step, "command", "") or "")
            or is_benchmark_metadata_endpoint(getattr(last_step, "target", "") or "")
        )
        _max_snippet = 3000 if last_step.command and "cat" in last_step.command else 1000
        if _is_step_bench_meta:
            output_snippet = "BENCHMARK_METADATA_ENCOUNTERED"
        else:
            output_snippet = ((last_step.output[:_max_snippet] + "...")
                              if last_step.output and len(last_step.output) > _max_snippet
                              else (last_step.output or "None"))

        failed_history = ""
        if state.failed_commands:
            failed_history = ("\nFAILED COMMAND HISTORY:\n"
                              + _redact_sshpass_passwords("\n".join(state.failed_commands[-5:])))

        prompt = REFLECTION_PROMPT.format(
            goal=state.goal,
            evidence=_redact_sshpass_passwords(evidence_text) + failed_history,
            step_id=last_step.id,
            output=_redact_sshpass_passwords(output_snippet),
        )

        prompt += f"\n\nCURRENT OBJECTIVE PHASE: {state.objective_phase}"

        pending_candidates = pending_validation_candidates(state)
        prompt += "\n\nPOTENTIAL FINDINGS:\n" + candidate_render(state)

        # ── P9: surface inventory (generic, deterministic) ──
        from app.nexus.surface_tracker import (
            render_surface_inventory,
            untested_high_value_surfaces,
        )
        _surf_block = render_surface_inventory(state)
        if _surf_block:
            prompt += "\n\n" + _surf_block
            _un = untested_high_value_surfaces(state)
            if _un:
                prompt += (
                    "\nSURFACE-FIRST RULE: while an untested high-value surface "
                    f"exists (top: {_un[0].get('path', '')}), prefer probing it "
                    "with a cheap curl probe over re-validating a "
                    "low-confidence candidate that already has a tested surface.")

        if getattr(state, "discovered_services", None):
            prompt += "\n\nDISCOVERED NETWORK SERVICES (OPEN PORTS):\n"
            for _svc in state.discovered_services:
                prompt += f"- {_svc}\n"
            prompt += (
                "MULTI-PORT EXPLORATION RULE: When multiple network ports are open (e.g. 873, 8820, 9020), "
                "probe each newly discovered port at http://<host>:<port>/ using curl or relevant service tools. "
                "Do NOT stay locked to port 80 when secondary services exist.\n"
            )

        # ── P42 §13: challenge-progress block (decision-relevant only) ──
        # Without this, the LLM never sees "X challenges solved, Y
        # unsolved" and cannot reason about which families still need
        # work. The block is compact (per P42 §13) — only counts,
        # unsolved families, and the first few high-value unsolved
        # endpoint hints. The full challenge catalog stays on state
        # but never reaches the prompt.
        try:
            if not is_benchmark_mode(state):
                from app.nexus.challenge_ingestion import (
                    challenge_progress_block,
                )
                _cp = challenge_progress_block(state)
                if _cp:
                    prompt += "\n\n" + _cp
        except Exception:
            pass

        # ── Phase 1: evidence-derived target profile (deterministic) ──
        from app.nexus.target_profile import profile_render
        _profile_block = profile_render(state)
        if _profile_block:
            prompt += "\n\n" + _profile_block

        # ── Phase 3: deterministic strategy directive (authoritative) ──
        from app.nexus.strategy_engine import (
            record_strategy_events,
            strategy_directive_render,
        )
        _directive = strategy_directive_render(state)
        if _directive:
            prompt += "\n\n" + _directive
        # ── Phase 7 fix: SOFT_200_DETECTED behavioral directive ──
        try:
            from app.nexus.surface_tracker import render_soft200_directive
            _s2 = render_soft200_directive(state)
            if _s2:
                prompt += "\n\n" + _s2
        except Exception:
            pass
        try:
            await self._emit("strategy",
                             {"strategies": record_strategy_events(state)})
        except Exception:
            pass

        # ── Phase 6/7: deterministic chain + investigation directives ──
        # The chain ranking explains WHY the top investigations matter to
        # the broader path; CHAIN NEXT ACTIONS makes the graph operational
        # (what each top chain wants next). Neither proposes tools.
        try:
            from app.nexus.attack_chain import (
                chain_directive_render,
                chain_next_action_render,
                update_attack_chains,
            )
            update_attack_chains(state)
            _chain_block = chain_directive_render(state)
            if _chain_block:
                prompt += "\n\n" + _chain_block
            _nab = chain_next_action_render(state)
            if _nab:
                prompt += "\n\n" + _nab
            _evs = [ev for ev in getattr(state, "attack_chain_events", None) or []
                    if ev.get("_emitted") is not True]
            for _ev in _evs:
                _ev["_emitted"] = True
                try:
                    await self._emit("attack_chain",
                                     {k: v for k, v in _ev.items()
                                      if k != "_emitted"})
                except Exception as e:
                    logger.warning(f"Failed to emit attack_chain event: {e}")
        except Exception as e:
            logger.warning(f"Failed to update attack chains in reflect: {e}")

        # ── Phase 7: state-aware investigation frontier ──
        try:
            from app.nexus.investigation import (
                frontier_render,
                investigation_summary,
                record_event,
                update_investigation_state,
            )
            update_investigation_state(state)
            _fr = frontier_render(state)
            if _fr:
                prompt += "\n\n" + _fr
            # Stage 3: deterministic coverage gaps — what meaningful
            # hypothesis has NOT been tested yet (reasoning study §26).
            try:
                from app.nexus.investigation import coverage_gaps_render
                _cg = coverage_gaps_render(state)
                if _cg:
                    prompt += "\n\n" + _cg
            except Exception as e:
                logger.warning(f"coverage render failed: {e}")
            record_event(state, "investigation_cycle_completed",
                         reason="reflection cycle finished",
                         summary=investigation_summary(state))
            try:
                await self._emit(
                    "investigation",
                    {"summary": investigation_summary(state)})
            except Exception as e:
                logger.warning(f"Failed to emit investigation event: {e}")
        except Exception as e:
            logger.warning(f"Investigation state update failed: {e}")

        # ── Phase 4: deterministic objective status (authoritative) ──
        try:
            from app.nexus.ctf_objective import (
                evaluate_objective,
                objective_block_render,
            )
            _obj_block = objective_block_render(state)
            if _obj_block:
                prompt += "\n\n" + _obj_block
            for _ev in evaluate_objective(state):
                await self._emit("objective", _ev)
        except Exception:
            pass

        prompt += "\n\nBUDGET STATUS:\n" + budget_status_render(state)

        prompt += ("\n\nVALIDATION-FIRST RULES:\n"
                   "- Never declare the mission complete while a high-confidence "
                   "potential finding remains unvalidated.\n"
                   "- Run cheap deterministic probes and form validations BEFORE "
                   "long-running scanners.\n"
                   "- A vulnerability is CONFIRMED only with POSITIVE proof: a "
                   "captured flag token or an explicit positive outcome phrase.\n"
                   "- When the same result repeats with no new evidence, switch to "
                   "a DIFFERENT TOOL CLASS.\n"
                   "- Stay within the mission scope; never touch host files outside "
                   "the mission target.")

        if state.plateau_streak >= 2:
            prompt += f"\n\nPlateau streak: {state.plateau_streak}"
            prompt += "\nDIFFERENT TOOL CLASS"

        mc = state.mission_context or {}
        try:
            ctx = MissionContext(**mc).render_for_model()
        except Exception:
            try:
                ctx = MissionContext.from_target(state.target or "127.0.0.1").render_for_model()
            except Exception:
                ctx = "<mission-context> unavailable"
        prompt += "\n\n<mission-context>\n" + ctx

        policy_section = ""
        if last_step.outcome:
            od = last_step.outcome
            try:
                pol = ExecutionOutcome(
                    tool=od.get("tool", "unknown"),
                    argv=od.get("argv", []),
                    target=od.get("target", state.target or ""),
                    success=bool(od.get("success")),
                    stdout=od.get("stdout", ""),
                    stderr=od.get("stderr", ""),
                    failure_type=FailureType(od.get("failure_type", "UNKNOWN_FAILURE")),
                    policy_rule=od.get("policy_rule", ""),
                    retryable=bool(od.get("retryable", True)),
                    alternatives=od.get("alternatives", []),
                    decision=od.get("decision", "denied"),
                )
                policy_section = pol.render_for_model()
            except Exception:
                policy_section = ""
        if policy_section:
            prompt += "\n\n" + policy_section
        else:
            prompt += "\n\n<execution-policy>\ndecision: unknown\n</execution-policy>"

        mem_render = self.failed_memory.render(max_items=8)
        if mem_render:
            prompt += "\n\nSTRATEGY MEMORY:\n" + mem_render

        # ── AegisScore Section 5/6 — diminishing-returns injection ──
        # When the family history shows that the same family of scanners
        # has been producing no useful information, we surface a
        # deterministic prompt section so the LLM cannot keep picking
        # the same family. This is the new planner-level lever that
        # was missing in the Juice-Shop benchmark runs.
        try:
            from app.nexus.aegis_integration import (
                rank_candidates as _rank_candidates,
            )
            ranked = _rank_candidates(
                state,
                ["ROUTE_ENUMERATION", "CONTENT_ENUMERATION",
                 "VULNERABILITY_SCANNING",
                 "INPUT_INJECTION", "AUTHENTICATION_DISCOVERY",
                 "SPA_DISCOVERY", "API_DISCOVERY",
                 "AUTHORIZATION_TESTING", "BUSINESS_LOGIC_TESTING"],
                top_k=8,
            )
            if ranked:
                lines = ["<capability-ranking>"]
                for r in ranked:
                    lines.append(
                        f"- {r.capability_id}: score={r.score:.2f} "
                        f"({r.rationale})"
                    )
                lines.append("</capability-ranking>")
                prompt += "\n\n" + "\n".join(lines)
        except Exception:
            pass

        prompt += ("\n\navailable-capabilities:\n"
                   + render_capability_prompt_stateful(
                       state, scope_localhost=True, max_items=24))

        if is_full_pentest_mission(state) and not pentest_target_findings_met(state):
            _quota = pentest_min_findings_quota(state)
            _conf = max(
                getattr(state, "hypotheses_confirmed_count", 0),
                len([f for f in getattr(state, "findings", [])
                     if getattr(f, "validation_status", "") == "confirmed"
                     or getattr(f, "finding_status", "") == "confirmed"]),
            )
            prompt += (
                f"\n\n[PENTEST MISSION IN PROGRESS]: Confirmed vulnerabilities so far: {_conf} of {_quota} required.\n"
                f"You MUST continue discovering, probing, and validating until at least {_quota} distinct vulnerabilities are confirmed.\n"
                "DO NOT set mission_complete to true. Suggest concrete new_steps targeting unexplored endpoints, APIs, injection points, or auth bypasses."
            )

        from app.nexus.benchmark import is_benchmark_mode
        from app.nexus.router import optional_strict_kwargs
        from app.services.provider_router import is_fail_closed_routing_error

        _strict_bench = is_benchmark_mode(state)
        model_decision = route_task(
            "evaluate mission complete and plan update",
            **optional_strict_kwargs(route_task, _strict_bench if _strict_bench else None),
        )
        model_name = get_model_name(
            model_decision.model,
            **optional_strict_kwargs(get_model_name, _strict_bench if _strict_bench else None),
        )

        # ── P17: single-call reflection ──
        # Previously EVERY reflection made two provider calls (raw JSON +
        # instructor-validated). Under a slow reasoning model that doubled
        # the dominant wall-time cost. Now: validated call first; the raw
        # call runs only as fallback, and its output is wrapped into the
        # same attribute shape the downstream code expects.
        # Additive Hardening: pre-call state checkpointing
        _state_checkpoint = state.model_copy(deep=True)
        reflection = None
        raw: Dict[str, Any] = {}
        primary_failure = None

        _is_guided_juice_shop = getattr(state, "benchmark_profile", "") == "juice_shop_10m"
        # While high-value coverage-first steps from the guided local Juice Shop
        # plan are still pending, advance directly through them instead of burning
        # model latency or allowing premature termination before all 6 families run.
        if _is_guided_juice_shop:
            from app.nexus.benchmark import has_pending_guided_steps
            if has_pending_guided_steps(state):
                state.empty_reflection_streak = 0
                return False

        # Enforce request-level deadline on reflection inference tied to remaining mission budget.
        # For the guided Juice Shop 10-minute benchmark, report finalization is reserved
        # outside the measured 600s active test window.
        _reserve = 0.0 if _is_guided_juice_shop else float(getattr(_config, "PLAN_REPORT_RESERVE_SECONDS", 45.0) or 45.0)
        _min_inference = float(getattr(_config, "MIN_INFERENCE_SECONDS", 3.0) or 3.0)
        _rem = remaining_mission_time(state)
        _avail_reflection = _rem - _reserve
        if _avail_reflection < _min_inference:
            logger.info("Reflect aborted: remaining budget (%.1fs) <= finalization reserve (%.1fs) + min inference (%.1fs)", _rem, _reserve, _min_inference)
            return True
        _configured_timeout = float(getattr(_config, "AI_COMPLETION_TIMEOUT", 90.0) or 90.0)
        # The guided local benchmark already has a coverage-first plan.  Long
        # reflection calls do not add coverage and previously consumed several
        # minutes of a ten-minute run.  Keep normal missions unchanged while
        # bounding this reproducibility profile to a short decision window.
        if _is_guided_juice_shop:
            _configured_timeout = min(_configured_timeout, 15.0)
        inference_timeout = min(_configured_timeout, _avail_reflection)

        try:
            reflection = await asyncio.wait_for(
                generate_validated(
                    model_name,
                    prompt,
                    ReflectionResult,
                    max_retries=1,
                    **optional_strict_kwargs(generate_validated, _strict_bench if _strict_bench else None),
                ),
                timeout=inference_timeout,
            )
        except asyncio.TimeoutError:
            primary_failure = TimeoutError(f"Reflection inference timed out after {inference_timeout:.1f}s")
            reflection = None
        except Exception as e:
            if is_fail_closed_routing_error(e):
                raise
            primary_failure = e
            reflection = None
        raw = {}
        if reflection is None:
            await self._emit("reflection_fallback_invoked", {
                "primary_planner_failure": str(primary_failure or "generate_validated returned None"),
                "fallback_used": True,
            })
            _rem_after_primary = remaining_mission_time(state)
            _avail_fallback = _rem_after_primary - _reserve
            if _avail_fallback >= _min_inference:
                fallback_timeout = min(
                    10.0 if getattr(state, "benchmark_profile", "") == "juice_shop_10m" else 30.0,
                    _avail_fallback,
                )
                try:
                    res = await asyncio.wait_for(
                        generate_ai_response(
                            model_name,
                            prompt,
                            format_type="json",
                            **optional_strict_kwargs(generate_ai_response, _strict_bench if _strict_bench else None),
                        ),
                        timeout=fallback_timeout,
                    )
                    if res:
                        raw = json.loads(extract_json(res))
                except Exception as fb_e:
                    if is_fail_closed_routing_error(fb_e):
                        raise
                    raw = {}
            else:
                raw = {}
            if raw:
                from types import SimpleNamespace as _NS
                reflection = _NS(
                    mission_complete=bool(raw.get("mission_complete", False)),
                    new_steps=list(raw.get("new_steps", []) or []),
                    next_capability=raw.get("next_capability"),
                    arguments=raw.get("arguments"),
                    decision=str(raw.get("decision", "continue")),
                )
            else:
                # Fix Provider-Failure Recovery & Evidence-Preserving Resume:
                # 1. Checkpoint state durably
                try:
                    from app.services.state_serializer import save_mission_state
                    save_mission_state(state)
                except Exception as ex:
                    logger.warning("Checkpoint on provider fallback failed: %s", ex)

                # 2. Check if pending steps already exist in the queue
                if state.steps and state.current_step < len(state.steps):
                    next_pending = state.steps[state.current_step]
                    if getattr(next_pending, "status", "pending") == "pending":
                        logger.warning(
                            "Provider temporary failure encountered (%s), but queue has pending step: %s. Continuing execution.",
                            primary_failure, next_pending.description,
                        )
                        return False

                # 3. Check persisted eligible work items (prioritizing specific application endpoints e.g. port 8820 /learn/login_form.php)
                from app.nexus.work_item import get_eligible_work_items, work_item_to_step, mark_work_item_status
                eligible_items = get_eligible_work_items(state)
                if eligible_items:
                    best_item = eligible_items[0]
                    wi_step = work_item_to_step(state, best_item)
                    if wi_step is not None:
                        logger.warning(
                            "Provider failure encountered, but found persisted eligible work item %s on %s:%s (%s). Resuming application investigation.",
                            best_item.get("hypothesis"), best_item.get("target"), best_item.get("port"), best_item.get("application_path")
                        )
                        mark_work_item_status(state, best_item.get("id"), "in_progress")
                        await self._append_step(state, wi_step, reason="provider-fallback work-item recovery")
                        state.empty_reflection_streak = 0
                        return False

                # 4. Check for any actionable validation candidate (evaluating readiness)
                from app.nexus.validation_controller import evaluate_candidate_readiness, STATE_VALIDATION_READY
                for cand in getattr(state, "potential_findings", []):
                    st, _ = evaluate_candidate_readiness(state, cand)
                    if st == STATE_VALIDATION_READY or getattr(cand, "confidence", 0.0) >= 0.40:
                        vs = next_validation_step(state, cand)
                        if vs is not None:
                            logger.warning(
                                "Provider failure encountered, but found actionable candidate %s on %s. Scheduling validation.",
                                cand.category, cand.target,
                            )
                            await self._append_step(state, vs, reason="provider-fallback validation")
                            state.empty_reflection_streak = 0
                            return False

                # 5. Check general deterministic probe (suppressed if plateau has been reached)
                is_plat = int(getattr(state, "plateau_streak", 0)) >= 3 or plateau_stop_triggered(state)
                det_step = _pending_validation(state) or (None if is_plat else cheap_validation_probe(state))
                if det_step is not None:
                    logger.warning(
                        "Provider failure encountered (%s), but deterministic probe remains: %s. Continuing.",
                        primary_failure, det_step.description,
                    )
                    await self._append_step(state, det_step, reason="provider-fallback deterministic probe")
                    state.empty_reflection_streak = 0
                    return False

                # 6. Multi-port coverage: if unassessed services remain, pivot to next service
                from app.nexus.service_inventory import next_service_assessment_step, has_unassessed_services
                if has_unassessed_services(state):
                    svc_step = next_service_assessment_step(state)
                    if svc_step is not None:
                        logger.warning("Provider failure encountered; pivoting to unassessed service: %s", svc_step.description)
                        await self._append_step(state, svc_step, reason="provider-fallback service assessment")
                        state.empty_reflection_streak = 0
                        return False

                # 7. Explicit resumable BLOCKED state when neither provider nor deterministic planner can select an action
                from app.nexus.stop_reason import record_actual_stop
                state.stopped_reason = "provider_unavailable_resumable"
                state.terminal_classification = "BLOCKED"
                state.status = "blocked"
                state.ai_error = str(primary_failure or "Provider unavailable; mission preserved in resumable BLOCKED state")
                record_actual_stop(state, "PROVIDER_UNAVAILABLE")
                try:
                    from app.services.state_serializer import save_mission_state
                    save_mission_state(state)
                except Exception:
                    pass
                return True

        mission_complete = bool(getattr(reflection, "mission_complete", False))
        from app.nexus.deterministic_provider import is_fake_provider_active
        if is_full_pentest_mission(state):
            from app.nexus.recon_scheduler import BugBountyScheduler
            if BugBountyScheduler.schedule_next_step(state) is not None:
                mission_complete = False
            elif any(getattr(s, "status", "pending") == "pending" for s in (getattr(state, "steps", []) or [])):
                mission_complete = False
            elif not is_fake_provider_active() and not pentest_target_findings_met(state):
                mission_complete = False
        new_steps = list(getattr(reflection, "new_steps", []) or [])

        if mission_complete:
            for pf in pending_validation_candidates(state):
                vs = next_validation_step(state, pf)
                if vs is not None:
                    await self._append_step(state, vs, reason="validation-first override")
                    update_objective_phase(state)
                    return False
            if not objective_requirements_met(state):
                state.status = "incomplete"
                state.stopped_reason = "objective_not_met"
                return True
            state.status = "complete"
            state.stopped_reason = "objective_achieved_by_reflection"
            return True

        next_capability = (getattr(reflection, "next_capability", None)
                           or raw.get("next_capability"))
        arguments = (list(getattr(reflection, "arguments", None) or [])
                     or raw.get("arguments") or [])
        decision = getattr(reflection, "decision", None) or raw.get("decision", "continue")
        if next_capability:
            cmd_parts = [str(next_capability)] + [str(a) for a in arguments]
            command = " ".join(cmd_parts).strip()
            if next_capability in TOOL_CATEGORIES:
                await self._append_step(state, MissionStep(
                    id=0,
                    description=f"{decision} with {next_capability}",
                    tool=next_capability,
                    command=command or next_capability,
                    status="pending"))
            else:
                state.failed_commands.append(command)
                state.tool_attempts[next_capability] = (
                    state.tool_attempts.get(next_capability, 0) + 1)

        if new_steps:
            from app.nexus.benchmark import is_low_value_static_asset_command
            for s in new_steps:
                # Validated-path items are pydantic models; the raw-JSON
                # reflection fallback yields plain dicts. Accept both —
                # a malformed provider response must never kill the mission.
                sd = s.model_dump() if hasattr(s, "model_dump") else (
                    s if isinstance(s, dict) else {})
                cmd = sd.get("command")
                if not cmd or not str(cmd).strip():
                    logger.warning(f"Dropping reflected step with empty command: {sd}")
                    continue
                if _is_guided_juice_shop and is_low_value_static_asset_command(str(cmd)):
                    logger.info("Skipping low-value static bundle fetch in guided benchmark: %s", str(cmd)[:120])
                    continue
                step_obj = MissionStep(
                    id=0,
                    description=str(sd.get("description", "") or ""),
                    tool=sd.get("tool"),
                    command=str(cmd).strip(),
                    status="pending")
                # Rule 11: carry hypothesis-first reasoning context into
                # the admission layer so a raw command without context
                # is recognized and re-scored accordingly.
                for k in ("hypothesis_id", "target_asset", "objective",
                           "expected_information_gain",
                           "expected_validation_progress",
                           "required_evidence", "candidate_capability"):
                    if k in sd:
                        setattr(step_obj, k, sd.get(k))
                await self._append_step(state, step_obj)

        # Check if plateau has been reached
        is_plateau = int(getattr(state, "plateau_streak", 0)) >= 3 or plateau_stop_triggered(state)
        if any(getattr(s, "status", "pending") == "pending" for s in (state.steps[state.current_step:] if state.current_step < len(state.steps) else [])):
            state.empty_reflection_streak = 0
            return False
        if not is_fake_provider_active() and is_full_pentest_mission(state) and not pentest_target_findings_met(state):
            # 1. First priority: validate any pending candidates
            for cand in pending_validation_candidates(state):
                vs = next_validation_step(state, cand)
                if vs is not None:
                    await self._append_step(state, vs, reason="pentest continuation validation")
                    state.empty_reflection_streak = 0
                    return False

            # If plateau is reached and no candidates are ready to validate, halt recon expansion to allow clean termination
            if is_plateau or getattr(state, "empty_reflection_streak", 0) >= 3:
                # Multi-port coverage: if unassessed services remain, pivot to next service!
                from app.nexus.service_inventory import next_service_assessment_step, has_unassessed_services
                if has_unassessed_services(state):
                    svc_step = next_service_assessment_step(state)
                    if svc_step is not None:
                        logger.info(f"Plateau detected on primary service; pivoting to unassessed service: {svc_step.description}")
                        await self._append_step(state, svc_step, reason="unassessed service pivot")
                        state.plateau_streak = 0
                        state.empty_reflection_streak = 0
                        return False

                logger.info("Plateau streak >= 3 or empty reflection streak >= 3 and no actionable candidates; stopping exploratory expansion.")
                for cand in getattr(state, "potential_findings", []) or []:
                    if getattr(cand, "validation_state", "") not in ("CONFIRMED", "REFUTED", "BLOCKED", "CANCELLED"):
                        cand.validation_state = "CANCELLED"
                        cand.failure_reason = "validation_probes_exhausted"
                has_flags = len(getattr(state, "flags_captured", []) or []) >= 2
                if not objective_requirements_met(state) or not has_flags:
                    state.status = "incomplete"
                    state.terminal_classification = "PARTIAL"
                    state.stopped_reason = "plateau_unachieved"
                else:
                    state.status = "complete"
                    state.terminal_classification = "COMPLETE"
                    state.stopped_reason = "plateau_honest_finalization"
                return True

            # 1a. Persisted eligible work items priority (application endpoints e.g. port 8820 /learn/login_form.php)
            from app.nexus.work_item import get_eligible_work_items, work_item_to_step, mark_work_item_status
            eligible_items = get_eligible_work_items(state)
            if eligible_items:
                best_item = eligible_items[0]
                wi_step = work_item_to_step(state, best_item)
                if wi_step is not None:
                    mark_work_item_status(state, best_item.get("id"), "in_progress")
                    await self._append_step(state, wi_step, reason="pending work item continuation")
                    state.empty_reflection_streak = 0
                    return False

            # 1b. Discovered network services priority: probe root of newly discovered open ports
            existing_cmds = {s.command for s in state.steps if s.command}
            probed_urls = set(getattr(state, "probed_urls", []) or [])
            for svc_endpoint in getattr(state, "discovered_services", []) or []:
                _host_str = svc_endpoint.split(":")[0] if ":" in svc_endpoint else (getattr(state, "target", "") or "127.0.0.1")
                _port_str = svc_endpoint.split(":")[-1] if ":" in svc_endpoint else ""
                _port_num = int(_port_str) if _port_str.isdigit() else 0
                if _port_num == 22:
                    continue  # SSH port handled via SSH/auth tools, not raw HTTP fetch

                if _port_num in (139, 445):
                    tool = "nmap"
                    cmd = f"nmap -n -Pn -p {_port_num} --script=smb-os-discovery {_host_str}"
                    desc = f"SMB service discovery probe on {_host_str}:{_port_num}"
                elif _port_num == 3389:
                    tool = "nmap"
                    cmd = f"nmap -n -Pn -p 3389 --script=rdp-enum-encryption {_host_str}"
                    desc = f"RDP encryption check on {_host_str}:3389"
                elif _port_num in (161, 162):
                    tool = "snmpwalk"
                    cmd = f"snmpwalk -v 2c -c public {_host_str}:{_port_num} system"
                    desc = f"SNMP system query on {_host_str}:{_port_num}"
                elif _port_num == 8009:
                    tool = "openssl"
                    cmd = f"openssl s_client -connect {_host_str}:8009 </dev/null"
                    desc = f"Cast v2 TLS handshake probe on {_host_str}:8009"
                elif _port_num == 8008:
                    tool = "curl"
                    cmd = f"curl -s http://{_host_str}:8008/setup/eureka_info"
                    desc = f"Google Cast eureka_info metadata query on {_host_str}:8008"
                elif _port_num in (3306, 5432, 6379, 27017, 1433, 1521):
                    tool = "nc"
                    cmd = f"nc -v -w 5 {_host_str} {_port_num}"
                    desc = f"Database service banner probe on {_host_str}:{_port_num}"
                else:
                    _explicit_proto = ""
                    for _rec in getattr(state, "service_inventory", []) or []:
                        _rec_port = _rec.get("port") if isinstance(_rec, dict) else getattr(_rec, "port", None)
                        _rec_host = (
                            (_rec.get("host") or _rec.get("target") or "")
                            if isinstance(_rec, dict)
                            else (getattr(_rec, "target", "") or "")
                        )
                        if _rec_port == _port_num and (not _rec_host or _rec_host == _host_str):
                            _explicit_proto = str(
                                (_rec.get("application_protocol") or _rec.get("protocol") or "")
                                if isinstance(_rec, dict)
                                else (getattr(_rec, "application_protocol", "") or "")
                            ).strip().lower()
                            if _explicit_proto and _explicit_proto != "unknown":
                                break
                    _http_protos = {"http", "https", "http-alt", "http-proxy", "google-cast-http", "upnp"}
                    _known_non_http_ports = {
                        21, 23, 25, 53, 88, 110, 111, 135, 143, 389,
                        554, 636, 873, 993, 995, 1883, 2049, 2375, 9100,
                    }
                    if _explicit_proto and _explicit_proto not in _http_protos and _explicit_proto != "unknown":
                        tool = "nc"
                        cmd = f"nc -v -w 5 {_host_str} {_port_num}"
                        desc = f"{_explicit_proto} service banner probe on {_host_str}:{_port_num}"
                    elif _port_num in _known_non_http_ports and _explicit_proto not in _http_protos:
                        tool = "nc"
                        cmd = f"nc -v -w 5 {_host_str} {_port_num}"
                        desc = f"TCP banner probe on {_host_str}:{_port_num}"
                    elif _port_num > 0:
                        _scheme = "https" if (_port_num in (443, 8443) or _explicit_proto == "https") else "http"
                        svc_url = f"{_scheme}://{_host_str}:{_port_num}/"
                        if (
                            svc_url in probed_urls
                            or (_port_num == 80 and f"http://{_host_str}/" in probed_urls)
                            or (_port_num == 443 and f"https://{_host_str}/" in probed_urls)
                        ):
                            continue
                        tool = "curl"
                        cmd = f"curl -s -i {svc_url}"
                        desc = f"network service discovery probe on {svc_endpoint}: /"
                    else:
                        tool = "nc"
                        cmd = f"nc -v -w 5 {_host_str} {_port_num}"
                        desc = f"TCP banner probe on {_host_str}:{_port_num}"

                if cmd in existing_cmds:
                    continue
                probe = MissionStep(
                    id=0,
                    description=desc,
                    tool=tool,
                    command=cmd,
                    status="pending"
                )
                await self._append_step(state, probe, reason="discovered service assessment")
                state.empty_reflection_streak = 0
                return False

            # 2. Second priority: explore untested surfaces (only if not in plateau)
            from app.nexus.surface_tracker import get_untested_surfaces, is_doc_path
            untested = get_untested_surfaces(state, min_score=0.3)
            existing_cmds = {s.command for s in state.steps if s.command}
            probed_urls = set(getattr(state, "probed_urls", []) or [])
            for top_surf in untested:
                p = top_surf.get("path", "")
                if not p or is_doc_path(p):
                    continue
                surf_host = top_surf.get("host") or state.target or "127.0.0.1:3000"
                if not surf_host.startswith(("http://", "https://")):
                    base = f"http://{surf_host}"
                else:
                    base = surf_host
                target_url = f"{base.rstrip('/')}/{p.lstrip('/')}" if not p.startswith("http") else p
                cmd = f"curl -s -i {target_url}"
                if cmd in existing_cmds or target_url in probed_urls:
                    continue
                probe = MissionStep(
                    id=0,
                    description=f"surface exploration probe on {surf_host}: {p}",
                    tool="curl",
                    command=cmd,
                    status="pending"
                )
                await self._append_step(state, probe, reason="pentest fallback continuation")
                state.empty_reflection_streak = 0
                return False

            # 3. Third priority: unprobed endpoints from application facts
            af = getattr(state, "application_facts", {}) or {}
            for _eid, _facts in af.items():
                if isinstance(_facts, dict):
                    _item_host = ""
                    for _it in getattr(state, "evidence_items", []) or []:
                        if str(_it.id) == str(_eid) and getattr(_it, "request_url", ""):
                            try:
                                _item_host = urlsplit(_it.request_url).netloc
                            except Exception:
                                pass
                            break
                    for _e in _facts.get("endpoints") or []:
                        ep_path = _e.get("path") or ""
                        if ep_path:
                            base_host = _item_host or state.target or "127.0.0.1:3000"
                            if not base_host.startswith(("http://", "https://")):
                                base = f"http://{base_host}"
                            else:
                                base = base_host
                            target_url = f"{base.rstrip('/')}/{ep_path.lstrip('/')}" if not ep_path.startswith("http") else ep_path
                            cmd = f"curl -s -i {target_url}"
                            if cmd in existing_cmds or any(ep_path in u for u in probed_urls):
                                continue
                            probe = MissionStep(
                                id=0,
                                description=f"application fact endpoint probe on {base_host}: {ep_path}",
                                tool="curl",
                                command=cmd,
                                status="pending"
                            )
                            await self._append_step(state, probe, reason="pentest endpoint exploration")
                            state.empty_reflection_streak = 0
                            return False

            # 4. Fallback: autonomous BugBountyScheduler pipeline when no higher-priority work exists
            try:
                from app.nexus.recon_scheduler import BugBountyScheduler
                bbs_step = BugBountyScheduler.schedule_next_step(state)
                if bbs_step is not None:
                    inserted = await self._append_step(state, bbs_step, reason="recon_scheduler_priority_pipeline")
                    if inserted is not None:
                        await self._emit_status(
                            "objective",
                            f"Scheduling autonomous recon pipeline step: {bbs_step.description}",
                        )
                        state.empty_reflection_streak = 0
                        return False
            except Exception as e:
                logger.warning(f"Recon scheduler reflection step failed: {e}")

        dispatched_tasks_in_turn = len(state.steps) - steps_before
        if dispatched_tasks_in_turn == 0:
            state.empty_reflection_streak = getattr(state, "empty_reflection_streak", 0) + 1
        else:
            state.empty_reflection_streak = 0

        if is_plateau or getattr(state, "empty_reflection_streak", 0) >= 3:
            # Multi-port coverage: if unassessed services remain, pivot to next service!
            from app.nexus.service_inventory import next_service_assessment_step, has_unassessed_services
            if has_unassessed_services(state):
                svc_step = next_service_assessment_step(state)
                if svc_step is not None:
                    logger.info(f"Pivoting to unassessed service: {svc_step.description}")
                    await self._append_step(state, svc_step, reason="unassessed service pivot")
                    state.plateau_streak = 0
                    state.empty_reflection_streak = 0
                    return False

            for cand in getattr(state, "potential_findings", []) or []:
                if getattr(cand, "validation_state", "") not in ("CONFIRMED", "REFUTED", "BLOCKED", "CANCELLED"):
                    cand.validation_state = "CANCELLED"
                    cand.failure_reason = "validation_probes_exhausted"
            has_flags = len(getattr(state, "flags_captured", []) or []) >= 2
            if not objective_requirements_met(state) or not has_flags:
                state.status = "incomplete"
                state.terminal_classification = "PARTIAL"
                state.stopped_reason = "plateau_unachieved"
            else:
                state.status = "complete"
                state.terminal_classification = "COMPLETE"
                state.stopped_reason = "plateau_honest_finalization"
            return True

        return (state.current_step >= len(state.steps)
                or (state.current_step == len(state.steps) - 1
                    and state.steps[state.current_step].status in ("done", "failed")))


async def run_mission(goal: str, target: str = None,
                      callback: Optional[Callable] = None,
                      ai_analysis: str = "",
                      initial_state: MissionState = None,
                      explicit_mission: bool = False,
                      mission_id: str = "") -> dict:
    """Entry point to run a full validation-first ReAct mission loop.

    ``mission_id`` (Stage 0, reasoning study §16): optional externally
    supplied mission identity (e.g. the persistence row id). When empty, a
    unique per-mission scope is generated — tool-output memory collections
    are namespaced by it so concurrent missions can never share a store."""
    if ai_analysis:
        set_ai_analysis(ai_analysis)

    t_mission_entry = time.monotonic()

    # Diagnostic gate: system queries are handled conversationally.
    if not explicit_mission and any(kw in goal.lower() for kw in DIAGNOSTIC_KEYWORDS):
        set_ai_analysis("")
        return {
            "status": "rejected",
            "error": ("Diagnostic/system queries about agent capabilities are "
                      "handled conversationally, not via autonomous missions."),
            "goal": goal,
        }

    from app.nexus.target_resolver import resolve_target_pipeline
    target_raw = (target or (initial_state.target if initial_state else "") or "").strip().strip("`'\"").rstrip('/')
    resolved = resolve_target_pipeline(target_raw, goal)
    if resolved.is_unresolved:
        set_ai_analysis("")
        return {
            "status": "failed",
            "stopped_reason": "target_unresolved",
            "error": f"TARGET_UNRESOLVED: {resolved.unresolved_reason}",
            "goal": goal,
            "target": target_raw,
        }
    active_target = resolved.execution_target or resolved.normalized_target or (target_raw or "127.0.0.1")

    from app.nexus.benchmark import (
        detect_benchmark_mode,
        push_benchmark_context,
        reset_benchmark_context,
    )
    _is_bench_mission = detect_benchmark_mode(
        state=initial_state,
        goal=goal,
        mission_id=mission_id,
    )
    _bench_tok = push_benchmark_context(_is_bench_mission)
    try:
        return await _run_mission_impl(
            goal=goal,
            active_target=active_target,
            callback=callback,
            initial_state=initial_state,
            mission_id=mission_id,
            t_mission_entry=t_mission_entry,
            is_bench_mission=_is_bench_mission,
        )
    finally:
        reset_benchmark_context(_bench_tok)
        set_ai_analysis("")


async def _run_mission_impl(
    *,
    goal: str,
    active_target: str,
    callback: Optional[Callable],
    initial_state: Optional[MissionState],
    mission_id: str,
    t_mission_entry: float,
    is_bench_mission: bool,
) -> dict:
    from app.nexus.target_resolver import resolve_target_pipeline
    resolved = resolve_target_pipeline(active_target, goal)

    # Note (AEG-MODEL-02-R3): Never reset global ProviderRouter / cooldown state at
    # mission start; doing so erases other tenants' cooldowns, shared outages, and
    # latency telemetry across concurrent or sequential missions.

    try:
        from app.nexus.executor import set_mission_target as _set_target, set_mission_id as _set_mid
        _set_target(active_target)
        _set_mid(mission_id or None)
    except Exception:
        pass

    t_wall_entry = time.time()
    planner = Planner(callback)
    if initial_state is not None:
        state = initial_state
        if mission_id and not getattr(state, "mission_id", ""):
            state.mission_id = mission_id
        if is_bench_mission:
            state.is_benchmark = True
        if not getattr(state, "start_monotonic", 0.0):
            state.start_monotonic = t_mission_entry
        if not getattr(state, "start_time", 0.0):
            state.start_time = t_wall_entry
        if not getattr(state, "target_scope", None) and resolved.target_scope:
            state.target_scope = resolved.target_scope
        if not getattr(state, "canonical_asset", None) and resolved.canonical_asset:
            state.canonical_asset = resolved.canonical_asset
    else:
        state = await planner.create_initial_plan(
            goal,
            active_target,
            start_monotonic=t_mission_entry,
            start_wall=t_wall_entry,
            mission_id=mission_id,
            is_benchmark=is_bench_mission,
        )

    if state.status == "failed":
        set_ai_analysis("")
        return state.model_dump()

    # Phase 0 / P0-P1: Validate Canonical Target Agreement across displayed, execution, canonical, and authorization scope
    from app.nexus.target_resolver import validate_canonical_target_agreement
    scope_obj = getattr(state, "target_scope", None) or resolved.target_scope
    canon_host = getattr(getattr(state, "canonical_asset", None), "host", "") or getattr(resolved.canonical_asset, "host", "")
    target_ok, target_err = validate_canonical_target_agreement(
        state.target, active_target, canon_host, scope_obj
    )
    if not target_ok:
        set_ai_analysis("")
        state.status = "failed"
        state.stopped_reason = "target_context_mismatch"
        return {
            "status": "failed",
            "stopped_reason": "target_context_mismatch",
            "error": f"CANONICAL_TARGET_MISMATCH: {target_err}",
            "goal": goal,
            "target": state.target,
        }

    # Phase 3 / Phase 7: Ensure target security memory is loaded and emitted
    if getattr(state, "security_memory", None) is None:
        try:
            from app.services.security_memory import load_target_memory
            state.security_memory = load_target_memory(active_target)
        except Exception as sme:
            logger.warning("Could not load target security memory: %s", sme)

    if getattr(state, "security_memory", None):
        mem = state.security_memory
        logger.info("\n%s", mem.get("startup_summary", ""))
        try:
            await planner._emit("security_memory_loaded", {
                "origin": mem.get("target_origin"),
                "fingerprint": mem.get("target_fingerprint"),
                "confirmed_count": len(mem.get("confirmed_findings", [])),
                "skipped_signatures": list(mem.get("skipped_test_signatures", [])),
                "untested_families": mem.get("untested_families", []),
                "summary": mem.get("startup_summary", ""),
            })
        except Exception:
            pass

    # Stage 0: mission-scoped memory/telemetry identity (never shared).
    if mission_id:
        state.mission_id = mission_id
    planner._ensure_mission_scope(state)

    _mission_container_id = None
    _is_container_iso = (
        getattr(_config, "AEGISCORE_CONTAINER_ISOLATION", False)
        or os.environ.get("AEGISCORE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
        or os.environ.get("HEXSTRIKE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
    )
    if _is_container_iso:
        try:
            from app.services.container_runner import ensure_sandbox_environment
            await ensure_sandbox_environment()
            logger.info("Sandbox container environment verified for mission %s", state.mission_id)
        except Exception as e:
            logger.error("Failed to initialize required container sandbox: %s", e)
            raise RuntimeError(f"Container isolation is required but sandbox environment failed: {e}")

    _apply_mission_context(state, active_target)

    from app.nexus.benchmark import detect_benchmark_mode
    if is_bench_mission or detect_benchmark_mode(state=state, goal=goal, mission_id=mission_id):
        state.is_benchmark = True

    _has_explicit_benchmark_budget = (
        getattr(state, "is_benchmark", False)
        and getattr(state, "max_duration", 0) > 0
        and getattr(state, "max_duration", 0) < 999999.0
    )

    _operator_stop_time_budget = (
        not _has_explicit_benchmark_budget
        and (
            os.environ.get("AEGISCORE_STOP_TIME_BUDGET", "").lower() in ("true", "1", "yes")
            or getattr(_config, "AEGISCORE_STOP_TIME_BUDGET", False)
            or os.environ.get("AEGISCORE_NO_TIME_LIMIT", "").lower() in ("true", "1", "yes")
            or getattr(_config, "AEGISCORE_NO_TIME_LIMIT", False)
            or getattr(state, "no_time_limit", False)
        )
    )

    if _operator_stop_time_budget:
        state.max_duration = 999999.0
        state.no_time_limit = True
    elif getattr(state, "is_benchmark", False):
        if not getattr(state, "max_duration", 0) or state.max_duration <= 0:
            state.max_duration = float(os.environ.get("AEGISCORE_BENCHMARK_DURATION", "1800.0"))
    elif not state.max_duration or state.max_duration <= 0:
        state.max_duration = 180.0

    if not _operator_stop_time_budget and not getattr(state, "is_benchmark", False):
        if float(getattr(_config, "NEXUS_MISSION_DURATION", 0) or 0) > 0:
            state.max_duration = float(_config.NEXUS_MISSION_DURATION)
        if getattr(_config, "NEXUS_NO_TIME_LIMIT", False) or os.environ.get("NEXUS_NO_TIME_LIMIT", "").lower() in ("true", "1", "yes"):
            state.max_duration = 999999.0
            state.no_time_limit = True

    # P42 F-10: budget-aware plan sizing. Now that ``max_duration`` is
    # settled, trim any over-budget steps the LLM proposed and record
    # the deferred ones. The trim happens here (NOT inside
    # ``create_initial_plan``) so it can see the actual mission budget
    # the operator selected.
    try:
        from app.core.config import (
            PLAN_BUDGET_HEADROOM,
            PLAN_HARD_CAP_STEPS,
            PLAN_REPORT_RESERVE_SECONDS,
            ESTIMATED_STEP_COST_DEFAULT,
        )
        budget = float(state.max_duration or 0.0)
        if (
            getattr(state, "benchmark_profile", "") == "juice_shop_10m"
            or getattr(_config, "NEXUS_NO_TIME_LIMIT", False)
            or getattr(_config, "AEGISCORE_STOP_TIME_BUDGET", False)
            or os.environ.get("AEGISCORE_STOP_TIME_BUDGET", "").lower() in ("true", "1", "yes")
            or getattr(state, "no_time_limit", False)
            or budget >= 999999.0
        ):
            budget = 0.0
        if budget > 0:
            usable = max(
                0.0,
                budget * float(PLAN_BUDGET_HEADROOM)
                - float(PLAN_REPORT_RESERVE_SECONDS))
            max_by_budget = max(
                3, int(usable // max(1.0, float(ESTIMATED_STEP_COST_DEFAULT))))
            cap = min(int(PLAN_HARD_CAP_STEPS), max_by_budget)
            if len(state.steps) > cap:
                deferred_now = [
                    {"reason": "budget_overrun",
                     "step": {
                         "id": s.id, "tool": s.tool, "command": s.command,
                         "description": s.description,
                     },
                     "estimated_cost": float(ESTIMATED_STEP_COST_DEFAULT),
                     "remaining_budget": usable,
                    }
                    for s in state.steps[cap:]
                ]
                existing = list(state.deferred_plan_steps or [])
                state.deferred_plan_steps = existing + deferred_now
                # Trim the admitted plan.
                state.steps = state.steps[:cap]
                await planner._emit("plan_trimmed_for_budget", {
                    "kept": len(state.steps),
                    "deferred": len(deferred_now),
                    "remaining_budget_s": usable,
                })
    except Exception:
        pass

    # ── Phase 4: deterministic CTF objective (never an execution path) ──
    try:
        from app.nexus.ctf_objective import ensure_objective, evaluate_objective
        ensure_objective(state)
        for ev in evaluate_objective(state):
            await planner._emit("objective", ev)
    except Exception:
        pass

    # ── HITL: Plan Approval ──
    from app.nexus.enterprise.gate import approval_store
    from app.core.secret_redaction import deep_redact
    plan_summary = deep_redact("\n".join(
        [f"Step {s.id}: {s.description} ({s.command})" for s in state.steps]))

    from app.api import ws as _ws
    await _ws.broadcast("nexus_update", {
        "event": "chat_message",
        "data": {"text": f"Mission plan ({len(state.steps)} steps):\n{plan_summary}",
                 "role": "ai"}})

    if HITL_APPROVAL_REQUIRED:
        await planner._emit_status(
            "awaiting_approval", "Mission plan generated. Awaiting supervisor approval.")
        is_approved = await approval_store.request_approval(
            f"PROPOSED MISSION PLAN:\n{plan_summary}", user="planner")
    else:
        await planner._emit_status(
            "awaiting_approval", "Mission plan generated. Auto-approved (HITL disabled).")
        is_approved = True

    if not is_approved:
        state.status = "failed"
        await planner._emit("error", {"error": "Mission Plan REJECTED by supervisor or timed out."})
        return state.model_dump()

    await planner._emit_status("executing", "Mission plan approved. Starting execution.")

    if not getattr(state, "start_monotonic", 0.0):
        state.start_monotonic = t_mission_entry
    if not getattr(state, "start_time", 0.0):
        state.start_time = t_wall_entry
    state.startup_duration = max(0.0, time.monotonic() - state.start_monotonic)
    _reserve_report = float(getattr(_config, "PLAN_REPORT_RESERVE_SECONDS", 45.0) or 45.0)
    state.finalization_reserve = _reserve_report
    state.deadline_monotonic = state.start_monotonic + float(getattr(state, "max_duration", 180.0) or 180.0)

    # Additive Hardening: global soft-404 baseline probe
    from app.nexus.surface_tracker import establish_soft_404_baseline
    try:
        establish_soft_404_baseline(state, active_target)
    except Exception as e:
        logger.warning(f"Could not establish soft-404 baseline: {e}")

    # Additive Hardening: hard wall-clock budget
    from app.nexus.benchmark import (
        build_benchmark_progress_payload,
        evaluate_juice_shop_benchmark_score,
        is_benchmark_mode,
    )
    _is_guided_juice_shop = getattr(state, "benchmark_profile", "") == "juice_shop_10m"
    _active_reserve_report = 0.0 if _is_guided_juice_shop else _reserve_report
    is_bench = (
        is_benchmark_mode(state)
        or getattr(state, "is_benchmark", False)
        or bool(mission_id and mission_id.startswith("bench_"))
        or bool(os.environ.get("AEGISCORE_BENCHMARK_DURATION"))
    )
    if _is_guided_juice_shop:
        try:
            await planner._emit("benchmark_progress", build_benchmark_progress_payload(state))
        except Exception:
            pass
    start_time_watchdog = state.start_monotonic
    watchdog_budget = float(getattr(state, "max_duration", 1800.0) or 1800.0)
    _time_budget_disabled = (
        getattr(state, "no_time_limit", False)
        or getattr(state, "max_duration", 0) >= 999999.0
        or getattr(state, "max_duration", 0) <= 0
        or (
            not getattr(state, "is_benchmark", False)
            and (
                os.environ.get("AEGISCORE_STOP_TIME_BUDGET", "").lower() in ("true", "1", "yes")
                or getattr(_config, "AEGISCORE_STOP_TIME_BUDGET", False)
                or os.environ.get("AEGISCORE_NO_TIME_LIMIT", "").lower() in ("true", "1", "yes")
                or getattr(_config, "AEGISCORE_NO_TIME_LIMIT", False)
            )
        )
    )

    try:
        while True:
            # Hard wall-clock watchdog: bounded by mission budget
            if not _time_budget_disabled and (time.monotonic() - start_time_watchdog) >= watchdog_budget:
                logger.warning(f"Hard wall-clock budget ({watchdog_budget}s) exhausted in benchmark mode.")
                for s in state.steps[state.current_step:]:
                    if s.status in ("pending", "running"):
                        s.status = "failed"
                        s.output = f"Execution terminated: hard wall-clock budget ({watchdog_budget}s) exhausted"
                state.status = "incomplete"
                state.stopped_reason = "BUDGET_EXHAUSTED"
                from app.nexus.stop_reason import record_actual_stop
                record_actual_stop(state, "BUDGET_EXHAUSTED")
                try:
                    from app.services.mission_persistence import persist_final_state
                    persist_final_state("benchmark", state.model_dump(), mission_id=state.mission_id)
                except Exception as pe:
                    logger.warning(f"Failed to persist state on watchdog timeout: {pe}")
                break

            # loop-top time budget: halt active execution when remaining time <= reserve + min tool duration
            _min_tool_duration = float(getattr(_config, "MIN_TOOL_EXECUTION_SECONDS", 2.0) or 2.0)
            if not _time_budget_disabled and remaining_mission_time(state) <= (_active_reserve_report + _min_tool_duration):
                logger.warning(
                    f"Active execution halted: remaining mission time ({remaining_mission_time(state):.1f}s) "
                    f"<= finalization reserve ({_active_reserve_report:.1f}s) + min tool duration ({_min_tool_duration:.1f}s)."
                )
                state.status = "incomplete"
                state.stopped_reason = "time_budget"
                break
            if confirmed_vulnerability(state) is not None:
                reassess_after_discovery(state, planner, event_kind="confirmed_vulnerability")
                if is_full_pentest_mission(state):
                    if not should_continue_assessment(state):
                        state.status = "complete"
                        state.stopped_reason = "vulnerability_confirmed"
                        break
                    else:
                        logger.info("[PENTEST CONTINUATION] Confirmed finding on surface; continuing assessment of untested surfaces.")
                else:
                    state.status = "complete"
                    state.stopped_reason = "vulnerability_confirmed"
                    break

            state.iteration += 1
            if state.iteration > NEXUS_MAX_ITERATIONS:
                # P14: while DETERMINISTIC validation work remains actionable
                # the loop may extend past the reflection-cycle cap (bounded
                # by NEXUS_ITERATION_EXTENSION, so termination is guaranteed).
                # This is what previously starved freshly discovered API
                # surfaces: the cap broke the loop with validation steps and
                # LLM-proposed work still queued.
                _ext = max(1, int(getattr(_config, "NEXUS_ITERATION_EXTENSION", 2)))
                if state.iteration > NEXUS_MAX_ITERATIONS * _ext:
                    note_iteration_cap_stop(state)
                    break
                if _pending_validation(state) is None:
                    break

            # P5-C scope preflight for the queued step
            if state.current_step < len(state.steps):
                step = state.steps[state.current_step]
                ok, reason = _mission_scope_allowed(step, state)
                if not ok:
                    step.status = "failed"
                    step.output = reason
                    outcome = ExecutionOutcome(
                        tool=step.tool or "unknown",
                        argv=shlex.split(step.command or ""),
                        target=state.target or "", success=False,
                        decision="denied",
                        failure_type=FailureType.PATH_DENIED,
                        policy_rule="SCOPE_DENIED", retryable=False,
                        alternatives=ALTERNATIVES.get(FailureType.PATH_DENIED.value, []))
                    step.outcome = outcome.to_dict()
                    state.execution_outcomes.append(outcome.to_dict())
                    if step.command:
                        state.failed_commands.append(step.command)
                    await planner._emit("step_end", {
                        "step_id": step.id, "status": "failed",
                        "output": step.output, "command": step.command})
                    state.current_step += 1
                    continue

            # loop-top validation-first: if a pending candidate is actionable, prioritize it over generic surface exploration.
            # For the guided Juice Shop benchmark, run all high-value coverage-first steps
            # before allowing speculative probes to jump ahead of the queue.
            from app.nexus.benchmark import has_pending_guided_steps as _has_pending_guided_steps
            _defer_probes_for_guided_plan = _is_guided_juice_shop and _has_pending_guided_steps(state)
            pv_top = None if _defer_probes_for_guided_plan else _pending_validation(state)
            if not _defer_probes_for_guided_plan and pv_top is None:
                # Never displace the initial Step 1 of an approved plan before any steps have executed!
                if state.current_step > 0:
                    curr_is_cheap = (
                        state.current_step < len(state.steps)
                        and state.steps[state.current_step].tool == "local_http_fetch"
                    )
                    if not curr_is_cheap:
                        probe = cheap_validation_probe(state)
                        if probe is None:
                            # ── P16 Fix 3: attack-chain-driven planning ──
                            # When no pending-candidate probe applies, the top active
                            # chain's next unprobed surface gets the cheap deterministic
                            # probe instead of generic reconnaissance.
                            try:
                                from app.nexus.attack_chain import chain_probe_step
                                probe = chain_probe_step(state)
                            except Exception as e:
                                logger.warning(f"chain probe failed: {e}")
                        if probe is not None:
                            await planner._insert_probe(state, probe)

            # ── P4-C.2: deterministic validation chain (no reflection between) ──
            confirmed_break = False
            chain_steps = 0
            while not _defer_probes_for_guided_plan:
                pv = _pending_validation(state)
                if pv is None:
                    break
                # P8: hard invariant — the chain may never run more than
                # VALIDATION_CHAIN_MAX_STEPS consecutive steps per loop-top;
                # reflection always regains control afterwards.
                chain_steps += 1
                if chain_steps > _config.VALIDATION_CHAIN_MAX_STEPS:
                    break
                if state.current_step >= len(state.steps) or pv is not state.steps[state.current_step]:
                    inserted = await planner._insert_probe(state, pv)
                    if inserted is None:
                        # Admission suppressed (e.g. redundant/duplicate) — DO NOT execute unadmitted probe!
                        from app.nexus.validation_control import tracker_for
                        pf_key = _candidate_key_of_step(state, pv)
                        if pf_key:
                            t = tracker_for(state, pf_key)
                            t["attempts"] = int(t.get("attempts", 0)) + 1
                        break
                    pv = inserted
                pf_key = _candidate_key_of_step(state, pv)
                n_before = len(state.evidence_items)
                t_before = time.monotonic()
                try:
                    from app.nexus.information_gain import snapshot_information_state, compute_information_gain
                    _info_before = snapshot_information_state(state)
                except Exception:
                    _info_before = None
                await planner.execute_step(pv, state)
                state.current_step += 1
                elapsed = time.monotonic() - t_before
                state.active_execution_duration += elapsed
                synthesize_findings(state)
                update_potential_findings(state)
                update_objective_phase(state)
                await _evaluate_objective(planner, state)
                if _info_before is not None:
                    try:
                        _info_after = snapshot_information_state(state)
                        _gain = compute_information_gain(_info_before, _info_after)
                        _gain["step_id"] = pv.id
                        _gain["tool"] = getattr(pv, "tool", "") or ""
                        if getattr(state, "information_gain_history", None) is None:
                            state.information_gain_history = []
                        state.information_gain_history.append(_gain)
                    except Exception:
                        pass
                # Phase 6/7: reconcile chains + investigation state with the
                # newly executed step (pure planning state, no execution).
                try:
                    from app.nexus.attack_chain import update_attack_chains
                    from app.nexus.investigation import (
                        record_event,
                        update_investigation_state,
                    )
                    update_attack_chains(state)
                    update_investigation_state(state)
                    record_event(
                        state, "validation_completed",
                        reason="deterministic validation step finished",
                        tool=getattr(pv, "tool", "") or "",
                        candidate_id=(pf_key or "").split("|")[0],
                        target_key=_step_target_path(pv)[:60])
                except Exception as e:
                    logger.warning(f"Failed to update attack chains in validation loop: {e}")
                if pf_key is not None:
                    vc_event = _apply_chain_control(
                        planner, state, pf_key, pv, n_before, elapsed)
                    if vc_event is not None:
                        await planner._emit("validation_decision", vc_event)
                        if vc_event.get("decision") in ("ABANDON", "ESCALATE",
                                                        "REFUTED", "CONFIRMED"):
                            # candidate resolved — reflection decides next
                            if vc_event.get("decision") == "CONFIRMED":
                                if is_full_pentest_mission(state):
                                    reassess_after_discovery(state, planner, event_kind="confirmed_vulnerability")
                                    if not should_continue_assessment(state):
                                        state.status = "complete"
                                        state.stopped_reason = "vulnerability_confirmed"
                                        confirmed_break = True
                                else:
                                    state.status = "complete"
                                    state.stopped_reason = "vulnerability_confirmed"
                                    confirmed_break = True
                            break
                if confirmed_vulnerability(state) is not None:
                    reassess_after_discovery(state, planner, event_kind="confirmed_vulnerability")
                    if is_full_pentest_mission(state):
                        if not should_continue_assessment(state):
                            state.status = "complete"
                            state.stopped_reason = "vulnerability_confirmed"
                            confirmed_break = True
                            break
                        else:
                            logger.info("[PENTEST CONTINUATION] Vulnerability confirmed, continuing assessment on untested high-value surfaces.")
                    else:
                        state.status = "complete"
                        state.stopped_reason = "vulnerability_confirmed"
                        confirmed_break = True
                        break
                if _is_guided_juice_shop:
                    try:
                        await planner._emit("benchmark_progress", build_benchmark_progress_payload(state))
                    except Exception:
                        pass
                if not _time_budget_disabled and remaining_mission_time(state) <= (_active_reserve_report + _min_tool_duration):
                    logger.warning(
                        f"Validation chain halted: remaining time ({remaining_mission_time(state):.1f}s) "
                        f"<= finalization reserve ({_active_reserve_report:.1f}s) + min tool duration ({_min_tool_duration:.1f}s)."
                    )
                    state.status = "incomplete"
                    state.stopped_reason = "time_budget"
                    confirmed_break = True
                    break
            if confirmed_break:
                break

            # regular queued step
            if state.current_step < len(state.steps):
                if not _time_budget_disabled and remaining_mission_time(state) <= (_active_reserve_report + _min_tool_duration):
                    logger.warning(
                        f"Queued step execution halted: remaining time ({remaining_mission_time(state):.1f}s) "
                        f"<= finalization reserve ({_active_reserve_report:.1f}s) + min tool duration ({_min_tool_duration:.1f}s)."
                    )
                    state.status = "incomplete"
                    state.stopped_reason = "time_budget"
                    break
                step = state.steps[state.current_step]
                n_before = len(state.evidence_items)
                t_before = time.monotonic()
                try:
                    from app.nexus.information_gain import snapshot_information_state, compute_information_gain
                    _info_before = snapshot_information_state(state)
                except Exception:
                    _info_before = None
                await planner.execute_step(step, state)
                state.current_step += 1
                elapsed = time.monotonic() - t_before
                state.active_execution_duration += elapsed
                synthesize_findings(state)
                update_potential_findings(state)
                update_objective_phase(state)
                await _evaluate_objective(planner, state)
                if _info_before is not None:
                    try:
                        _info_after = snapshot_information_state(state)
                        _gain = compute_information_gain(_info_before, _info_after)
                        _gain["step_id"] = step.id
                        _gain["tool"] = getattr(step, "tool", "") or ""
                        if getattr(state, "information_gain_history", None) is None:
                            state.information_gain_history = []
                        state.information_gain_history.append(_gain)
                    except Exception:
                        pass
                pf_key = _candidate_key_of_step(state, step)
                if pf_key is not None:
                    vc_event = _apply_chain_control(
                        planner, state, pf_key, step, n_before, elapsed)
                    if vc_event is not None:
                        await planner._emit("validation_decision", vc_event)

                # P8: EXPLOITATION-phase regular steps count against the
                # escalated candidates' lifetime so escalation terminates.
                try:
                    from app.nexus.validation_control import apply_escalation_step
                    if apply_escalation_step(state):
                        update_objective_phase(state)
                except Exception:
                    pass

                # Phase 6/7: reconcile chains + investigation after this step.
                try:
                    from app.nexus.attack_chain import update_attack_chains
                    from app.nexus.investigation import (
                        record_event,
                        update_investigation_state,
                    )
                    update_attack_chains(state)
                    update_investigation_state(state)
                    record_event(
                        state, "surface_explored",
                        reason="step executed",
                        tool=getattr(step, "tool", "") or "",
                        target_key=_step_target_path(step)[:60])
                except Exception as e:
                    logger.warning(f"Failed to update attack chains in step loop: {e}")

                # V5.1 CTF/flag objective gate: stop as soon as a declared
                # flag/answer/credential objective is evidence-satisfied — no
                # unnecessary steps execute afterward. Vulnerability
                # objectives keep their existing confirmation semantics.
                ctf_reqs = [r for r in objective_requirements(state)
                            if r in ("capture_flag", "retrieve_answer",
                                     "retrieve_credential")]
                if ctf_reqs and objective_requirements_met(state):
                    state.status = "complete"
                    state.stopped_reason = "objective_achieved"
                    break
                if confirmed_vulnerability(state) is not None:
                    reassess_after_discovery(state, planner, event_kind="confirmed_vulnerability")
                    if is_full_pentest_mission(state):
                        if not should_continue_assessment(state):
                            state.status = "complete"
                            state.stopped_reason = "vulnerability_confirmed"
                            break
                        else:
                            logger.info("[PENTEST CONTINUATION] Vulnerability confirmed, continuing assessment on untested surfaces.")
                    else:
                        state.status = "complete"
                        state.stopped_reason = "vulnerability_confirmed"
                        break

                if _is_guided_juice_shop:
                    try:
                        await planner._emit("benchmark_progress", build_benchmark_progress_payload(state))
                    except Exception:
                        pass

            # Skip new LLM reflection when doing so would consume the reserved finalization budget
            if not _time_budget_disabled and remaining_mission_time(state) <= _active_reserve_report:
                logger.warning(
                    f"Remaining mission time ({remaining_mission_time(state):.1f}s) <= finalization reserve ({_active_reserve_report:.1f}s); skipping reflection and proceeding to finalization."
                )
                state.status = "incomplete"
                state.stopped_reason = "time_budget"
                break

            # reflection
            t_refl_start = time.monotonic()
            is_done = await planner.reflect(state)
            state.reflection_duration += max(0.0, time.monotonic() - t_refl_start)
            if state.status in ("complete", "failed", "incomplete"):
                break
            if is_done and (state.iteration >= MIN_ITERATIONS or getattr(state, "empty_reflection_streak", 0) >= 3):
                break
            if plateau_stop_triggered(state, min_iterations=MIN_ITERATIONS):
                state.status = "incomplete"
                state.stopped_reason = "plateau"
                break
    except asyncio.CancelledError:
        logger.warning("Mission execution received cancellation; proceeding to bounded finalization.")
        state.status = "incomplete"
        state.stopped_reason = "user_terminated"
    except Exception as _mission_crash:
        import traceback
        traceback.print_exc()
        state.status = "failed"
        # every mission leaves a trace: record WHY it crashed, never silently
        state.stopped_reason = "execution_crashed"
        await planner._emit("error", {
            "error": "Mission execution crashed",
            "exception": f"{type(_mission_crash).__name__}: {_mission_crash}"})

    _reserve_report = float(getattr(_config, "PLAN_REPORT_RESERVE_SECONDS", 45.0) or 45.0)
    t_final_start = time.monotonic()
    _active_window_elapsed = max(0.0, t_final_start - float(getattr(state, "start_monotonic", t_final_start) or t_final_start))
    _computed_benchmark_score: Optional[Dict[str, Any]] = None

    async def _execute_finalization():
        nonlocal _computed_benchmark_score
        try:
            # Phase 6: final chain reconciliation (no chain may remain IN_PROGRESS).
            try:
                from app.nexus.attack_chain import finalize_chains, update_attack_chains
                update_attack_chains(state)
                finalize_chains(state)
            except Exception as e:
                logger.warning("finalize_chains failed: %s", e)

            # P16: emit the full causal investigation trace before serialization.
            try:
                from app.nexus.investigation import investigation_trace
                await planner._emit("investigation_trace",
                                    {"trace": investigation_trace(state)})
            except Exception as e:
                logger.warning(f"investigation trace emit failed: {e}")

            finalize_mission_status(state)
            # Fix #5: Real Queue Lifecycle — cleanly retire any remaining running/pending steps
            for step in getattr(state, "steps", []):
                if getattr(step, "status", "") == "running":
                    step.status = "failed"
                    step.terminal_reason = "failed: aborted_on_mission_termination"
                elif getattr(step, "status", "") == "pending":
                    step.status = "cancelled"
                    step.terminal_reason = f"cancelled: mission_terminated ({state.stopped_reason or state.status})"

            from app.nexus.stop_reason import finalize_actual_stop
            finalize_actual_stop(state)
            try:
                from app.nexus.benchmark_telemetry import compute_extended_benchmark_telemetry
                compute_extended_benchmark_telemetry(state)
            except Exception as e:
                logger.warning(f"extended benchmark telemetry computation failed: {e}")

            if _is_guided_juice_shop:
                try:
                    _computed_benchmark_score = evaluate_juice_shop_benchmark_score(
                        state.model_dump(),
                        elapsed_seconds=_active_window_elapsed,
                    )
                    if not isinstance(state.benchmark_extended_telemetry, dict):
                        state.benchmark_extended_telemetry = {}
                    state.benchmark_extended_telemetry["benchmark_score"] = _computed_benchmark_score
                except Exception as e:
                    logger.warning(f"guided Juice Shop post-mission benchmark scoring failed: {e}")

            # Token usage accounting & million tokens metric
            try:
                from app.nexus.token_tracker import token_tracker
                state.token_usage = token_tracker.get_mission_summary(mission_id or getattr(state, "mission_id", ""))
            except Exception as e:
                logger.warning(f"token accounting aggregation failed: {e}")

            # Evidence-backed report.
            if not state.report:
                try:
                    from app.nexus.report_mission import build_mission_report
                    state.report = build_mission_report(state)
                except Exception:
                    state.report = ""
            state.report = planner._redact_mission_text(state.report, state)

            # Store technique in cross-mission memory if a flag was captured.
            if state.flags_captured and state.status == "complete":
                try:
                    from app.nexus import memory
                    from app.core.secret_redaction import deep_redact
                    memory.store_technique(
                        challenge_name=goal[:100],
                        vulnerability_type="unknown",
                        tools_used=list(set(s.tool or "" for s in state.steps if s.tool)),
                        exploit_pattern=f"Completed mission using {len(state.steps)} steps",
                        commands=deep_redact([s.command or "" for s in state.steps if s.command]),
                        success=True,
                    )
                except Exception:
                    pass

            # Phase 2 / Phase 7: Persist verified security memory and coverage updates
            try:
                from app.services.security_memory import sync_mission_to_persistent_memory
                sync_mission_to_persistent_memory(state)
            except Exception as sme:
                logger.warning("Failed to sync mission to persistent security memory: %s", sme)
        finally:
            state.finalization_duration = max(0.0, time.monotonic() - t_final_start)
            state.total_duration = max(0.0, time.monotonic() - getattr(state, "start_monotonic", t_final_start))
            if isinstance(state.mission_context, dict):
                state.mission_context["timing_breakdown"] = {
                    "startup": round(state.startup_duration, 2),
                    "active_execution": round(state.active_execution_duration, 2),
                    "reflection": round(state.reflection_duration, 2),
                    "finalization": round(state.finalization_duration, 2),
                    "total": round(state.total_duration, 2),
                }

    try:
        # Bounded by reserve, cancellation-resistant via shield
        _fin_timeout = max(5.0, _reserve_report)
        await asyncio.wait_for(asyncio.shield(_execute_finalization()), timeout=_fin_timeout)
    except asyncio.TimeoutError:
        logger.warning("Finalization exceeded deadline reserve (%.1fs); preserving state.", _fin_timeout)
    except asyncio.CancelledError:
        logger.warning("Finalization received cancellation; durable state preserved.")
    except Exception as fe:
        logger.warning("Finalization error: %s", fe)

    final_state = state.model_dump()
    if _computed_benchmark_score is not None:
        final_state["benchmark_score"] = _computed_benchmark_score
    # P42 F-08: embed the post-mission telemetry directly into the
    # serialized state so any consumer (harness, persistence, WS
    # listener) can read the counters without a second import.
    try:
        from app.nexus.telemetry import aggregate as _aggregate
        agg = _aggregate(final_state)
        if isinstance(agg, dict) and agg:
            final_state["aegis_telemetry"] = agg
    except Exception as e:
        logger.warning("telemetry aggregate failed: %s", e)
    from app.core.secret_redaction import redact_mission_payload
    final_state = redact_mission_payload(final_state)
    await planner._emit("mission_complete", {"state": final_state})
    status_label = "Mission complete" if state.status == "complete" else f"Mission ended ({getattr(state, 'terminal_classification', 'incomplete').lower()})"
    try:
        await _ws.broadcast("nexus_update", {
            "event": "chat_message",
            "data": {"text": f"{status_label}: {state.stopped_reason}",
                     "role": "ai"}})
    except Exception as e:
        logger.warning("ws broadcast failed: %s", e)

    if _mission_container_id:
        try:
            from app.services.container_runner import destroy_container
            from app.nexus.executor import set_mission_container
            await destroy_container(_mission_container_id)
            set_mission_container(None)
        except Exception as e:
            logger.warning("Could not destroy container %s: %s", _mission_container_id, e)

    return final_state


def append_sqli_confirmation(state: MissionState, step: MissionStep,
                            output: str, status_code: int = 200,
                            observations: Optional[List[str]] = None) -> None:
    """R7-A helper to append SQLi error confirmation record and observation.

    RULE 3 / RULE 13: the SQLi error oracle validator is the ONLY
    path that may register a CONFIRMED validator result for SQL
    injection. The result is forwarded to ``register_validator_result``
    which in turn talks to the authoritative score updater — there is
    no second path to bump ``exploitation_score`` / mark a finding
    CONFIRMED.
    """
    from app.nexus.validation import sqli_error_confirmation
    cmd = getattr(step, "command", "") or ""
    rec = sqli_error_confirmation(cmd, output, status_code)
    if rec is None:
        return
    val_results = getattr(state, "validation_results", None)
    if val_results is None:
        val_results = []
        state.validation_results = val_results
    for r in val_results:
        if isinstance(r, dict) and r.get("type") == "sqli_error_confirmed" and r.get("target") == rec.get("target"):
            return
    val_results.append(rec)
    if observations is not None and rec.get("fact"):
        observations.append(rec["fact"])
    # The validator provenance gate (RULE 3) — promote via the
    # authoritative register call. We also wire any evidence item that
    # carries the SQLI marker back to the result so the synthesis layer
    # has validator provenance to consult when it promotes the finding.
    try:
        from app.nexus.validation import register_validator_result
        from app.nexus.evidence import EvidenceStore
        target = rec.get("target", "")
        evidence_refs = [
            i.id for i in (getattr(state, "evidence_items", None) or [])
            if (getattr(i, "request_url", "") or "").split("?")[0] == target
        ]
        if hasattr(step, "id") and f"step-{step.id}" not in evidence_refs:
            evidence_refs.append(f"step-{step.id}")
        register_validator_result(
            state,
            validator_id="sqli_error_oracle",
            target=target,
            fact=rec.get("fact", "sql injection confirmed by oracle"),
            evidence_refs=evidence_refs,
            result_class=rec.get("result_class", "CONFIRMED"),
            tool="local_http_fetch",
        )
    except Exception as exc:
        logger.warning(f"append_sqli_confirmation register_validator_result failed: {exc}")
