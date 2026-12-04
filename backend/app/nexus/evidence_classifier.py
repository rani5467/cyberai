"""Additive hardening: semantic evidence classification.

Enforces "Interesting" != "Vulnerable":
- BENIGN_OBSERVATION
- ATTACK_SURFACE
- SECURITY_SIGNAL
- VULNERABILITY_CANDIDATE
- CONFIRMED_VULNERABILITY

Examples:
- Swagger UI / OpenAPI docs -> ATTACK_SURFACE (NOT a vulnerability)
- HTTP 500 Internal Server Error without leak -> SECURITY_SIGNAL (NOT a vulnerability candidate)
- Stack trace exposing internal code paths / SQL syntax error -> VULNERABILITY_CANDIDATE
- Unauthenticated access to privileged object -> VULNERABILITY_CANDIDATE
- Registered validator confirmation with proof -> CONFIRMED_VULNERABILITY
"""
from __future__ import annotations

import re
from typing import Optional

SEMANTIC_BENIGN_OBSERVATION = "BENIGN_OBSERVATION"
SEMANTIC_ATTACK_SURFACE = "ATTACK_SURFACE"
SEMANTIC_SECURITY_SIGNAL = "SECURITY_SIGNAL"
SEMANTIC_VULNERABILITY_CANDIDATE = "VULNERABILITY_CANDIDATE"
SEMANTIC_CONFIRMED_VULNERABILITY = "CONFIRMED_VULNERABILITY"

_STACK_TRACE_PATTERNS = (
    r"at\s+[\w$./\\-]+\s+\([^)]+:\d+:\d+\)",
    r"at\s+/[a-zA-Z0-9_.\-]+/.*:\d+:\d+",
    r"node_modules/",
    r"(?:ReferenceError|TypeError|SyntaxError|RangeError):\s+",
    r"SQLITE_ERROR|sqlite3::|SequelizeDatabaseError|syntax error near",
    r"Traceback \(most recent call last\):",
    r"File \"[^\"]+\", line \d+, in",
)

_ATTACK_SURFACE_KEYWORDS = (
    "swagger",
    "api-docs",
    "openapi",
    "robots.txt",
    "angular route",
    "jwt in localstorage",
    "jwt stored in localstorage",
    "localstorage token",
    "discovered endpoint",
    "endpoint found",
    "directory listing",
    "archive listing",
    "found admin path",
    "found backup path",
    "found path",
    "admin path",
    "backup path",
    "/backup",
    "status: 200",
    "status: 301",
    "status: 302",
)

_CONFIRMED_PROOF_PATTERNS = (
    "authentication bypass confirmed",
    "sql injection confirmed",
    "flag capture validator",
    "bypassed successfully",
    "bypass succeeded",
    "confirmed by validator",
    "validation succeeded",
    "flag captured",
    "flag '",
)


def classify_semantic_evidence(
    text: str,
    target: str = "",
    status_code: Optional[int] = None,
) -> str:
    """Classify an observation into its semantic evidence tier."""
    if not text:
        return SEMANTIC_BENIGN_OBSERVATION

    low = text.lower()

    # 1. Confirmed vulnerability tier (positive validator proof)
    if any(p in low for p in _CONFIRMED_PROOF_PATTERNS) or "flag{" in low:
        return SEMANTIC_CONFIRMED_VULNERABILITY

    # 2. Attack surface tier: Swagger, OpenAPI, robots.txt, API docs, discovered routes
    # (Evaluated before stack trace regex to prevent "found at /api-docs/" from triggering stack frame patterns)
    if any(k in low for k in _ATTACK_SURFACE_KEYWORDS):
        return SEMANTIC_ATTACK_SURFACE
    if target and any(k in target.lower() for k in ("swagger", "api-docs", "openapi")):
        return SEMANTIC_ATTACK_SURFACE

    # Expected authentication enforcement (401/403, missing Authorization header) is ATTACK_SURFACE,
    # never a vulnerability candidate (enforcing authentication is proper security behavior).
    if re.search(r"\b(?:401|403)\b|missing (?:authorization|bearer|token)\b|unauthorized.*401", low):
        return SEMANTIC_ATTACK_SURFACE

    # Missing browser hygiene headers are purely BENIGN_OBSERVATION, not demonstrable vulnerabilities.
    if re.search(r"missing (?:permissions-policy|content-security-policy|csp|x-frame-options|strict-transport-security|hsts|referrer-policy|x-content-type-options)\b", low):
        return SEMANTIC_BENIGN_OBSERVATION

    # 3. Vulnerability candidate tier: explicit security property violation
    # A) Stack trace exposing internal source files
    if any(re.search(p, text) for p in _STACK_TRACE_PATTERNS):
        return SEMANTIC_VULNERABILITY_CANDIDATE

    # B) SQL injection syntax error / differential proof / injection observation
    if re.search(r"syntax error|unclosed quotation|sql error|sql injection|injection point|injectable", low):
        return SEMANTIC_VULNERABILITY_CANDIDATE

    # C) Unauthorized privileged object access
    if (
        "unauthenticated access" in low
        or "privilege escalation" in low
        or "unauthorized admin" in low
        or "bypassed login" in low
    ):
        return SEMANTIC_VULNERABILITY_CANDIDATE

    # D) Reflected XSS script markup
    if "<script>" in low or "alert(1)" in low or "onerror=" in low:
        return SEMANTIC_VULNERABILITY_CANDIDATE

    # E) Exposed service banners / versions are attack surface, NOT vulnerability candidates
    if "exposed service" in low or "service version" in low or "server version" in low:
        return SEMANTIC_ATTACK_SURFACE

    # 4. Security signal tier: anomalous behavior without clear vulnerability proof
    if "500 internal server error" in low or status_code == 500 or "status: 500" in low or "(500)" in low:
        return SEMANTIC_SECURITY_SIGNAL

    # 5. Remaining attack surface indications
    if target and any(k in target.lower() for k in ("login", "register")):
        return SEMANTIC_ATTACK_SURFACE

    if "endpoint" in low and ("found" in low or "status: 200" in low or "(200)" in low):
        return SEMANTIC_ATTACK_SURFACE

    return SEMANTIC_BENIGN_OBSERVATION


def is_valid_vulnerability_candidate(semantic_tier: str) -> bool:
    """True only when the observation tier warrants creating a vulnerability candidate."""
    return semantic_tier in (
        SEMANTIC_VULNERABILITY_CANDIDATE,
        SEMANTIC_CONFIRMED_VULNERABILITY,
    )
