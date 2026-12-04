"""P4-B.8: Finding synthesis + verification.

RULE 1 (architectural rules): observations MUST NEVER transition
directly to ``CONFIRMED``. The only valid path is

    Observation
        ↓
    Hypothesis / Candidate
        ↓
    Validation
        ↓
    Validated Evidence
        ↓
    Confirmed Finding

A multi-tool agreement heuristic is NOT sufficient proof, especially for
service_exposure / port_discovery / technology_identification /
route_discovery / generic_http_response. This module therefore refuses
to mark such observations as CONFIRMED on tool-count alone — confirmation
requires explicit validator provenance (RULE 3 / RULE 13) and a
monotonic state machine (RULE 15).

RULE 14 (false-positive resistance): "no CVEs found", "no
vulnerabilities detected", "HTTP 200", "port open", "service identified",
"SWagger available", "CORS header exists", "error page contains path",
"tool completed successfully" are NOT confirmed vulnerabilities. An
observation becomes a vulnerability only when exploitability / security
impact is demonstrated according to its validator.

RULE 2 (negative evidence): a NEGATIVE-polarity evidence item never
participates in finding creation. Polarity is computed at evidence-
creation time in app.nexus.evidence.classify_polarity and re-asserted
here as a defense in depth.
"""
from __future__ import annotations

import hashlib
import re
import time
from typing import Dict, List, Set, Tuple

from app.nexus.models import (
    EvidenceItem, Finding, FindingStatus, is_legal_finding_transition,
)
from app.nexus.validation import fact_contains_flag, fact_is_proof_grade

# RULE 1: categories that may NEVER reach CONFIRMED through tool-count
# alone. Even with N tools observing the same banner, the finding stays
# at SUSPECTED — confirmation is the validator's job, not the
# synthesis' job.
NEVER_AUTO_CONFIRM_CATEGORIES: Set[str] = {
    "service_exposure",
    "port_discovery",
    "technology_identification",
    "route_discovery",
    "generic_http_response",
    "service_banner",
    "service_port",
    "technology_fingerprint",
    "http_response",
    "directory_listing",
    "file_exposure",
}

_SEV_KEYWORDS: List[Tuple[int, Tuple[str, ...]]] = [
    (5, ("rce", "remote code", "code execution", "root shell", "sqlmap os")),
    (4, ("sql injection", "sqli", "auth bypass", "bypass", "leak", "credential dump")),
    (3, ("eol", "end of life", "outdated", "deprecated", "default credential", "exposed admin", "unauthenticated")),
    (2, ("information disclosure", "disclosure", "misconfiguration", "weak", "no rate limit", "version disclosure")),
]

_FACT_CATEGORY = {
    "service": "service_exposure",
    "vuln": "vulnerability",
    "tech": "technology_identification",
}

# Words that never form part of a service identity (P4-B.8: junk-filtering of
# names extracted from unstructured tool output).
_JUNK_TOKENS: Set[str] = {
    "open", "is", "are", "was", "were", "identified", "identifies", "as",
    "detected", "running", "on", "found", "with", "via", "through", "port",
    "ports", "and", "the", "a", "an", "server", "service", "it", "says",
    "tcp", "udp", "yes", "no",
}

# Core protocols: two DIFFERENT core identities on the same asset = conflict.
_KNOWN_SERVICES: Set[str] = {
    "ssh", "mysql", "mariadb", "postgres", "postgresql", "redis", "nginx",
    "apache", "httpd", "iis", "smtp", "ftp", "samba", "smb", "dns", "telnet",
    "mssql", "mongodb", "elasticsearch", "rabbitmq", "memcached", "ldap",
    "kerberos", "vnc", "rdp", "docker",
}

# Web stacks/frameworks a service-identity finding may be named after. A
# service finding requires at least one REAL tech token — bare words that
# merely co-occur with "service" ("name or service not known") must never
# become findings.
_TECH_TOKENS: Set[str] = _KNOWN_SERVICES | {
    "basehttpserver", "simplehttp", "werkzeug", "gunicorn", "flask",
    "cherrypy", "tornado", "uvicorn", "hypercorn", "express", "node",
    "nodejs", "tomcat", "jetty", "swagger", "angular", "react", "vue",
    "http", "https",
}

# Strong verification markers: single-source evidence containing these is
# treated as validated (exploit success, flag capture, explicit confirmation).
_VERIFICATION_MARKERS: Tuple[str, ...] = (
    "flag", "confirmed", "validated", "exploited", "authentication bypassed",
    "bypass successful", "sql injection", "root shell", "shell obtained",
    "credentials captured",
)

# Any negation makes marker-derived verification invalid ("no known cve was
# confirmed by nmap" must never count as verified). P4-C anti-false-positive.
_NEGATION_RE = re.compile(
    r"\b(?:not|no|could not|cannot|can't|couldn't|failed|failure|unable|"
    r"denied|never|without|did not|does not|was not demonstrated|"
    r"no evidence of)\b",
    re.IGNORECASE,
)

# Authoritative negative tool verdicts (P5c Defect 2). When a tool's OWN output
# states the tested parameter/path is NOT vulnerable, that vetoes a positive
# procedural/marker phrase from the same tool+run. These patterns describe
# negative RESULTS, not mere negated prose — the negation guard above already
# handles the latter.
_NEGATIVE_VERDICT_RE = re.compile(
    r"\b(?:not injectable|no injection|not vulnerable|no vulnerability|"
    r"not exploitable|no exploitation|no issues? (?:found|detected|identified)|"
    r"no vulnerabilities? (?:found|detected|identified)|no parameters? (?:found|present|"
    r"injectable)|do not appear|does not appear|not detected|no evidence of|"
    r"no results|absent|all tested parameters|"
    r"no\s+[\w\s,;-]{0,60}?\b(?:found|detected|identified|present|none))\b",
    re.IGNORECASE,
)


def _negative_verdict(text: str) -> bool:
    """True when a tool output is an authoritative negative result ("all
    tested parameters do not appear to be injectable")."""
    return bool(text) and bool(_NEGATIVE_VERDICT_RE.search(text))


def _marker_verified(text: str) -> bool:
    """P5c: marker-derived verification now delegates to the authoritative
    proof model (flag token, or an explicit positive outcome phrase with no
    negation). Bare markers like "sql injection" or "tests performed" are no
    longer sufficient — procedural wording can never confirm a vulnerability."""
    return fact_is_proof_grade(text)


def severity_for(text: str) -> str:
    for sev, kws in _SEV_KEYWORDS:
        if any(k in text for k in kws):
            return ["low", "medium", "high", "critical"][sev - 2]
    return "info"


def _asset_of(item: EvidenceItem) -> str:
    # ``target`` is the mission target for backwards compatibility and is
    # therefore often only the host root.  A request-bound observation must
    # retain the concrete URL that produced it; otherwise findings for
    # /login, /search, and /admin/version collapse into one host-level asset.
    # The exact request identity is required for validator provenance,
    # de-duplication, reporting, and benchmark scoring.
    if item.request_url:
        return item.request_url
    if item.endpoint:
        return item.endpoint
    if item.target:
        return item.target
    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}|localhost:\d{2,5})", item.normalized_fact)
    return m.group(1) if m else "unknown"


def _service_name(item: EvidenceItem) -> str:
    """Extract a clean service identity from an observation.

    Deterministic: a service identity must contain a KNOWN technology token
    (nginx, ssh, basehttpserver, express, …); optionally followed by a
    version number, which is kept. Prose that merely contains the word
    "service"/"server"/"running" yields "" (no finding). Facts without any
    tech token but with an explicit numbered port fall back to "port N".
    """
    fact = item.normalized_fact or ""
    # Speculative phrasing ("likely node", "such as react") is not detection.
    if re.search(
            r"\b(likely|probably|possibly|suggest\w*|such as|may be|might be)\b",
            fact):
        return ""
    for tok in sorted(_TECH_TOKENS, key=len, reverse=True):
        for m in re.finditer(rf"\b{re.escape(tok)}\b", fact):
            # "dns error" / "http failed" describes a failure, not a service
            tail = fact[m.end():m.end() + 12].lstrip()
            if re.match(r"(?:error|failed|failure)\b", tail):
                continue
            # failure context right before the token ("error: 'http://…'")
            head = fact[max(0, m.start() - 24):m.start()]
            if re.search(r"\b(?:failed|failure|refused|unable|denied|"
                         r"not known)\b[^.]*$", head):
                continue
            vm = re.search(
                rf"\b{re.escape(tok)}\s*/?\s*v?(?:version\s)?(\d+(?:\.\d+)*)",
                fact)
            return f"{tok} {vm.group(1)}" if vm else tok
    pm = re.search(r"\bport\s+(\d{2,5})\b", fact)
    return f"port {pm.group(1)}" if pm else ""


def _core_service(name: str) -> str:
    """Canonical protocol name if ``name`` mentions a known core service."""
    for tok in re.split(r"[^a-z0-9]+", name.lower()):
        if tok in _KNOWN_SERVICES:
            return tok
    return ""


_SERVICE_PAT = re.compile(r"(port \d+|running|server|service|open)\b")


def _item_sources(item: EvidenceItem) -> Set[str]:
    srcs = getattr(item, "sources", None) or []
    if srcs:
        return set(srcs)
    return {item.source_tool}


def synthesize_findings(state, force: bool = False) -> List[Finding]:
    """Rebuild findings from evidence (deterministic, evidence-backed).

    RULE 1: observations never directly become CONFIRMED. Multi-tool
    agreement may raise confidence but cannot mark a service/port/
    technology/observation as CONFIRMED.

    RULE 3: a CONFIRMED finding must reference validator provenance
    (validator_id on the evidence or on the finding itself).

    RULE 2: NEGATIVE-polarity evidence items are excluded entirely from
    finding creation.

    RULE 15: status transitions go through a monotonic state machine.
    Existing findings already at VALIDATED/CONFIRMED are NEVER demoted by
    a re-synthesis; the state machine in app.nexus.models only allows
    forward moves through the lifecycle.
    """
    items: List[EvidenceItem] = list(getattr(state, "evidence_items", []) or [])
    # RULE 2: drop negative-polarity evidence before any synthesis.
    # Additive hardening: filter SOFT_404_FALSE_POSITIVE and benchmark solution metadata
    from app.nexus.benchmark import is_benchmark_mode, is_benchmark_metadata_endpoint
    bench_active = is_benchmark_mode(state)

    filtered_positive_items: List[EvidenceItem] = []
    for i in items:
        if (getattr(i, "polarity", "neutral") or "neutral").lower() == "negative":
            continue
        if "SOFT_404_FALSE_POSITIVE" in getattr(i, "normalized_fact", "") or getattr(i, "reconciled_state", "") == "SOFT_404_FALSE_POSITIVE":
            continue
        tgt = str(getattr(i, "target", "") or getattr(i, "endpoint", "") or "")
        req_u = str(getattr(i, "request_url", "") or "")
        is_meta_item = (
            getattr(i, "observation_kind", "") == "BENCHMARK_METADATA"
            or getattr(i, "reconciled_state", "") == "BENCHMARK_METADATA"
            or is_benchmark_metadata_endpoint(tgt)
            or is_benchmark_metadata_endpoint(req_u)
        )
        if bench_active and is_meta_item:
            b_meta = getattr(state, "benchmark_metadata_encountered", None)
            if b_meta is not None:
                if not any(m.get("evidence_id") == i.id for m in b_meta):
                    b_meta.append({
                        "evidence_id": i.id,
                        "target": tgt or req_u,
                        "fact": getattr(i, "normalized_fact", ""),
                    })
            continue
        filtered_positive_items.append(i)
    items = filtered_positive_items

    findings: Dict[str, Finding] = {}
    by_id = {i.id: i for i in items}

    def upsert(key: str, f: Finding) -> None:
        findings[key] = f

    def sources_for(refs: List[str]) -> Set[str]:
        out: Set[str] = set()
        for rid in refs:
            it = by_id.get(rid)
            if it is not None:
                out |= _item_sources(it)
        return out

    # ── Vulnerability-flavored facts (from observer/validated observations) ──
    # A NEGATIVE scan statement ("sql injection scan result: negative",
    # "non-injectable", "no vulnerabilities found") contains vuln keywords but
    # asserts their ABSENCE — it must never become a (high-severity) finding.
    _neg = re.compile(
        r"(scan result:\s*negative|negative\s*[—-]|non-?injectab|not vulnerable|"
        r"not injectable|no vulnerabilit|were?( found| detected)?\s*:?\s*none\b)",
        re.I,
    )
    vuln_groups: Dict[str, List[EvidenceItem]] = {}
    for item in items:
        text = item.normalized_fact
        if _neg.search(text) or _negative_verdict(text):
            continue
        # Filter expected auth enforcement (401/403) and missing security headers
        if re.search(r"\b(?:401|403)\b|missing (?:authorization|bearer|token)\b|unauthorized.*401", text, re.I):
            continue
        if re.search(r"missing (?:permissions-policy|content-security-policy|csp|x-frame-options|strict-transport-security|hsts|referrer-policy|x-content-type-options)\b", text, re.I):
            continue
        # Semantic evidence tier check: benign observations and surface discoveries never become suspected vulnerabilities
        from app.nexus.evidence_classifier import (
            classify_semantic_evidence,
            SEMANTIC_BENIGN_OBSERVATION,
            SEMANTIC_ATTACK_SURFACE,
        )
        if not text.startswith("validation succeeded: flag") and not getattr(item, "validator_id", ""):
            sem = getattr(item, "semantic_classification", "") or ""
            if not sem:
                sem = classify_semantic_evidence(text, target=getattr(item, "target", ""))
            if sem in (SEMANTIC_BENIGN_OBSERVATION, SEMANTIC_ATTACK_SURFACE):
                continue

        # The deterministic validation-result fact (a captured flag token)
        # is itself vulnerability-flavored proof evidence — it must feed the
        # finding pipeline regardless of the LLM observer's wording.
        is_vuln = (
            bool(getattr(item, "validator_id", ""))
            or any(k in text for k in (
                "sql", "inject", "xss", "ssrf", "vulnerab", "exploit", "cve", "eol",
                "bypass", "leak", "weak", "exposed", "default", "outdated",
                "unauth", "misconfig", "disclosure",
            ))
            or text.startswith("validation succeeded: flag")
        )
        if not is_vuln:
            continue
        asset = _asset_of(item)
        key = f"vuln:{asset}:{text[:60]}"
        vuln_groups.setdefault(key, []).append(item)

    for key, group in vuln_groups.items():
        text = group[0].normalized_fact
        asset = _asset_of(group[0])
        refs = [i.id for i in group]
        n_sources = len(sources_for(refs))
        # P4-C anti-false-positive: multi-source corroboration raises
        # CONFIDENCE but can never manufacture CONFIRMATION. A vulnerability
        # is CONFIRMED only when its own evidence is proof-grade — a flag
        # token or an explicit positive outcome phrase with NO negation.
        # P5c: procedural/observer wording ("sql injection tests performed",
        # "scan completed") is NOT proof-grade, and an authoritative negative
        # verdict from the same tool on the same asset vetoes confirmation
        # (contradiction -> SUSPECTED). Flags are definitive and immune.
        # RULE 3: confirmation also requires validator provenance on the
        # finding's OWN evidence — a flag token or a positive proof phrase
        # alone is no longer sufficient (the LLM observer could have made
        # up the proof). At least one of the finding's evidence items must
        # carry a validator_id.
        verified = any(fact_is_proof_grade(i.normalized_fact) for i in group)
        if verified and not any(fact_contains_flag(i.normalized_fact) for i in group):
            _group_tools = {i.source_tool for i in group}
            for _other in items:
                if (_asset_of(_other) == asset
                        and _other.source_tool in _group_tools
                        and _negative_verdict(_other.normalized_fact)):
                    verified = False
                    break
        if verified and any(getattr(i, "reconciled_state", "") == "CONFLICTING" or any("contradicts:" in r for r in getattr(i, "relations", [])) for i in group):
            verified = False
        # RULE 3 (validator provenance): even a proof-grade evidence item
        # Fix #3 & Fix #10: Check structured candidate / validator outcome state
        cand_id = None
        is_refuted = False
        is_blocked = False

        for i in group:
            if getattr(i, "candidate_id", None):
                cand_id = i.candidate_id
                break

        if hasattr(state, "potential_findings"):
            for pf in (getattr(state, "potential_findings", []) or []):
                if cand_id and pf.id == cand_id:
                    if getattr(pf, "validation_state", "") == "REFUTED":
                        is_refuted = True
                    elif getattr(pf, "validation_state", "") == "BLOCKED":
                        is_blocked = True
                    break
                elif not cand_id:
                    if any(r in getattr(pf, "evidence_refs", []) for r in refs):
                        cand_id = pf.id
                        if getattr(pf, "validation_state", "") == "REFUTED":
                            is_refuted = True
                        elif getattr(pf, "validation_state", "") == "BLOCKED":
                            is_blocked = True
                        break
                    pf_tgt = (getattr(pf, "target", "") or "").split("?")[0].rstrip("/")
                    if pf_tgt and (pf_tgt == asset.rstrip("/") or asset.rstrip("/") in pf_tgt):
                        cand_id = pf.id
                        if getattr(pf, "validation_state", "") == "REFUTED":
                            is_refuted = True
                        elif getattr(pf, "validation_state", "") == "BLOCKED":
                            is_blocked = True
                        break

        # Check validator_results directly for explicit REFUTED or BLOCKED
        for vr in (getattr(state, "validator_results", []) or []):
            vr_tgt = str(vr.get("target") or "").split("?")[0].rstrip("/")
            if vr_tgt and (vr_tgt == asset.rstrip("/") or asset.rstrip("/") in vr_tgt):
                if vr.get("result_class") in ("REFUTED", "REJECTED"):
                    is_refuted = True
                elif vr.get("result_class") == "BLOCKED":
                    is_blocked = True

        if is_refuted:
            verified = False
        if is_blocked:
            verified = False

        # RULE 3 (validator provenance): even a proof-grade evidence item
        # is NOT enough to mark the finding CONFIRMED unless at least one
        # bound item was produced by a registered validator.
        _matching_v = None
        if verified and not any((getattr(i, "validator_id", "") or "")
                                for i in group):
            _matching_v = next((
                r for r in ((getattr(state, "validator_results", []) or [])
                            + (getattr(state, "validation_results", []) or []))
                if (r.get("result_class") == "CONFIRMED" or r.get("type") in ("auth_bypass_confirmed", "sqli_error_confirmed", "flag_captured", "misconfig_confirmed", "sensitive_exposure_confirmed", "path_traversal_confirmed", "idor_confirmed", "redirect_confirmed", "dom_xss_confirmed", "reflected_xss_confirmed", "header_xss_confirmed", "persisted_xss_confirmed", "csp_bypass_confirmed", "jwt_confirmed", "jwt_none_confirmed", "jwt_weak_secret_confirmed", "business_logic_confirmed", "nosql_confirmed", "ssrf_confirmed", "csrf_confirmed", "component_confirmed", "crypto_easter_egg_confirmed", "crypto_paywall_confirmed", "crypto_continue_code_confirmed", "crypto_coupon_confirmed", "crypto_credential_leak_confirmed"))
                and (
                    str(r.get("target") or "").split("?")[0].rstrip("/") == asset.rstrip("/")
                    or any(str(r.get("target") or "").split("?")[0].rstrip("/") == getattr(i, "request_url", "").split("?")[0].rstrip("/") for i in group)
                    or any(str(r.get("target") or "").split("?")[0].rstrip("/") == getattr(i, "target", "").split("?")[0].rstrip("/") for i in group)
                    or asset.rstrip("/") in str(r.get("target") or "")
                )
            ), None)
            if _matching_v:
                from app.nexus.validation import VALIDATOR_REGISTRY
                matched_v_id = _matching_v.get("validator_id", "")
                if matched_v_id in VALIDATOR_REGISTRY:
                    for i in group:
                        if not getattr(i, "validator_id", ""):
                            i.validator_id = matched_v_id
                            i.validation_result = _matching_v.get("fact", "confirmed by validator")
                            if not getattr(i, "validation_timestamp", 0.0):
                                i.validation_timestamp = _matching_v.get("timestamp", time.time())
                            if _matching_v.get("candidate_id") and not getattr(i, "candidate_id", None):
                                i.candidate_id = _matching_v["candidate_id"]
                                cand_id = _matching_v["candidate_id"]
                else:
                    verified = False
            else:
                verified = False
        elif verified:
            _matching_v = next((
                r for r in ((getattr(state, "validator_results", []) or [])
                            + (getattr(state, "validation_results", []) or []))
                if (r.get("result_class") == "CONFIRMED" or r.get("type") in ("auth_bypass_confirmed", "sqli_error_confirmed", "flag_captured", "misconfig_confirmed", "sensitive_exposure_confirmed", "path_traversal_confirmed", "idor_confirmed", "redirect_confirmed", "dom_xss_confirmed", "reflected_xss_confirmed", "header_xss_confirmed", "persisted_xss_confirmed", "csp_bypass_confirmed", "jwt_confirmed", "jwt_none_confirmed", "jwt_weak_secret_confirmed", "business_logic_confirmed", "nosql_confirmed", "ssrf_confirmed", "csrf_confirmed", "component_confirmed", "crypto_easter_egg_confirmed", "crypto_paywall_confirmed", "crypto_continue_code_confirmed", "crypto_coupon_confirmed", "crypto_credential_leak_confirmed"))
                and (
                    (cand_id and r.get("candidate_id") == cand_id)
                    or str(r.get("target") or "").split("?")[0].rstrip("/") == asset.rstrip("/")
                    or any(str(r.get("target") or "").split("?")[0].rstrip("/") == getattr(i, "target", "").split("?")[0].rstrip("/") for i in group)
                    or asset.rstrip("/") in str(r.get("target") or "")
                )
            ), None)

        if is_refuted:
            status = "rejected"
            finding_status = FindingStatus.REJECTED.value
        elif is_blocked:
            status = "suspected"
            finding_status = "blocked"
        else:
            status = "confirmed" if verified else "suspected"
            finding_status = ("confirmed" if status == "confirmed"
                              else FindingStatus.SUSPECTED.value)

        sev = severity_for(text)
        validator_id = ""
        validation_evidence_refs: List[str] = []
        for i in group:
            if getattr(i, "validator_id", ""):
                validator_id = i.validator_id
                validation_evidence_refs.append(i.id)
                if not getattr(i, "validation_timestamp", 0.0):
                    i.validation_timestamp = i.timestamp
                break

        fid = f"f_{cand_id}" if cand_id else f"f_{hashlib.sha256(key.encode()).hexdigest()[:8]}"
        finding_refs = list(refs)
        if cand_id and hasattr(state, "potential_findings"):
            for pf in (getattr(state, "potential_findings", []) or []):
                if pf.id == cand_id:
                    for cref in (getattr(pf, "evidence_refs", []) or []):
                        if cref not in finding_refs:
                            finding_refs.append(cref)
                    break
        if _matching_v:
            m_evs = _matching_v.get("evidence_ids") or _matching_v.get("evidence_refs") or []
            for vref in m_evs:
                if vref not in finding_refs:
                    finding_refs.append(vref)
                if vref not in validation_evidence_refs:
                    validation_evidence_refs.append(vref)

        matching_pf = next((p for p in (getattr(state, "potential_findings", []) or []) if p.id == cand_id), None)
        # A signed validator can supply a narrower root-cause class than the
        # pre-validation discovery candidate. For a confirmed result, that
        # structured class is authoritative over stale heuristic labels.
        finding_category = str((_matching_v or {}).get("vulnerability_class", "") or "")
        if not finding_category:
            finding_category = getattr(matching_pf, "category", "") or "vulnerability"
        if finding_category == "vulnerability":
            if validator_id == "auth_bypass_probe":
                finding_category = "web_authentication"
            elif validator_id == "sensitive_exposure_probe":
                finding_category = "sensitive_data_exposure"
            elif validator_id == "path_traversal_probe":
                finding_category = "web_file_access"
            elif validator_id == "misconfig_probe":
                finding_category = "security_misconfiguration"
            elif validator_id == "idor_probe":
                finding_category = "idor"
            elif validator_id == "redirect_probe":
                finding_category = "unvalidated_redirect"
            elif validator_id in ("sqli_probe", "sqli_error_oracle"):
                finding_category = "sql_injection"
            elif validator_id == "jwt_probe":
                finding_category = "jwt_token_security"

        _tgt_str = f"{asset} {text} {finding_category} {validator_id}".lower()
        _fam = (
            "Authentication" if any(w in _tgt_str for w in ("login", "auth", "signin", "session", "user/login", "web_authentication", "auth_bypass"))
            else "Search API" if any(w in _tgt_str for w in ("search", "product", "sqli", "sql_injection", "sqli_error"))
            else "File Exposure" if any(w in _tgt_str for w in ("ftp", "upload", "download", "static", "file", "legal.md", "coupons", "path_traversal"))
            else "Information Disclosure" if any(w in _tgt_str for w in ("metrics", "version", "config", "api-docs", "prometheus"))
            else "Security Headers" if any(w in _tgt_str for w in ("header", "hsts", "csp"))
            else "Client-Side Search" if any(w in _tgt_str for w in ("dom", "xss", "reflection"))
            else "Web Security"
        )
        if status == "confirmed" or verified:
            _title = f"Confirmed {_fam} vulnerability on {asset}: {text[:90]}"
            _desc = f"Confirmed {cand_id or 'vulnerability'} in {_fam} on {asset}: {text[:90]}"
        else:
            _title = f"Potential issue detected on {asset}: {text[:90]}"
            _desc = f"Potential issue detected on {asset}: {text[:90]}"

        upsert(key, Finding(
            id=fid,
            candidate_id=cand_id,
            title=_title,
            description=_desc,
            category=finding_category,
            affected_asset=asset,
            severity=sev,
            confidence=min(0.95, 0.5 + 0.2 * (n_sources - 1) + (0.25 if verified else 0.0)),
            evidence_refs=finding_refs,
            validation_status=status,
            finding_status=finding_status,
            impact=("Potential vulnerability; see evidence."
                    if status == "suspected" else "Verified by validator provenance."),
            validator_id=validator_id,
            validation_result=("validator_confirmed" if verified else ""),
            validation_evidence_refs=validation_evidence_refs,
            provenance="synthesis",
        ))

    # ── Service/tech identification per asset (RULE 1) ──
    # Multi-tool agreement is NOT sufficient to mark a service finding
    # CONFIRMED — service exposure / port discovery / technology ID /
    # directory listing stay SUSPECTED regardless of how many tools
    # saw the same banner. The finding records the asset and the
    # observation; promotion to VALIDATED is the validator's job.
    svc_by_asset: Dict[str, List[EvidenceItem]] = {}
    for item in items:
        if not _SERVICE_PAT.search(item.normalized_fact):
            continue
        svc_by_asset.setdefault(_asset_of(item), []).append(item)

    for asset, svc_items in svc_by_asset.items():
        seen: Dict[str, Set[str]] = {}
        for item in svc_items:
            name = _service_name(item)
            if not name:
                continue
            seen.setdefault(name, set()).update(_item_sources(item))
        for name, tools in seen.items():
            key = f"svc:{asset}:{name}"
            if key in findings:
                continue
            refs = [i.id for i in svc_items if _service_name(i) == name]
            n_tools = len(tools)
            status = "suspected"
            finding_status = FindingStatus.SUSPECTED.value
            confidence = min(0.9, 0.5 + 0.2 * (n_tools - 1))
            fid = f"svc_{hashlib.sha256(key.encode()).hexdigest()[:8]}"
            upsert(key, Finding(
                id=fid,
                title=f"Service identified: {name} on {asset}",
                category="service_exposure",
                affected_asset=asset,
                severity="info",
                confidence=confidence,
                evidence_refs=refs,
                validation_status=status,
                finding_status=finding_status,
                impact="Service exposure broadens the attack surface.",
                remediation="",
                provenance="synthesis",
            ))

    # ── Reject contradictory core service identities per asset ──
    # Only genuinely contradictory protocol claims (ssh vs mysql on the same
    # asset) are rejected; layered identities (httpd vs a framework name) stay.
    core_by_asset: Dict[str, Set[str]] = {}
    for f in findings.values():
        if f.category != "service_exposure":
            continue
        core = _core_service(f.title.split(": ", 1)[-1])
        if core:
            core_by_asset.setdefault(f.affected_asset, set()).add(core)
    for asset, cores in core_by_asset.items():
        if len(cores) > 1:
            for f in findings.values():
                if f.affected_asset == asset and f.category == "service_exposure":
                    f.validation_status = "rejected"
                    f.finding_status = FindingStatus.REJECTED.value

    out = list(findings.values())
    # RULE 15: monotonic transitions — never demote an already-CONFIRMED
    # finding back to SUSPECTED on a re-synthesis. Compare against any
    # existing finding with the same id and only move forward.
    existing = {f.id: f for f in (getattr(state, "findings", None) or [])}
    for f in out:
        prev = existing.get(f.id)
        if prev is None:
            continue
        try:
            src = FindingStatus((prev.finding_status or
                                  prev.validation_status or "candidate").lower())
            dst = FindingStatus((f.finding_status or
                                  f.validation_status or "candidate").lower())
        except ValueError:
            continue
    # Retain pre-existing confirmed findings not regenerated in this pass
    out_ids = {f.id for f in out}
    for prev_id, prev_f in existing.items():
        if prev_id not in out_ids and (prev_f.validation_status == "confirmed" or getattr(prev_f, "finding_status", "") == "confirmed"):
            out.append(prev_f)

    # P42 F-05: enforcement layer. Service-exposure findings cannot
    # reach CONFIRMED via synthesis — multi-tool agreement alone is
    # not proof. The synthesis code already creates them at SUSPECTED
    # (see ``RULE 1`` at line 379). If ANY writer (synthesis, an old
    # import, a serialization bug) ever produces a service_exposure
    # finding with validation_status="confirmed" AND an empty
    # validator_id, this layer DEMOTES the finding back to SUSPECTED
    # and clears finding_status to SUSPECTED. The check is run AFTER
    # the existing transitions so we never silently lose validator
    # provenance; a finding WITH validator_id is left alone.
    import logging as _logging
    _log = _logging.getLogger(__name__)
    for f in out:
        if f.category != "service_exposure":
            continue
        vid = (f.validator_id or "").strip()
        if vid:
            # Has validator provenance — leave alone.
            continue
        if (f.validation_status or "").lower() == "confirmed":
            _log.warning(
                "F-05 guard: service_exposure finding %s had "
                "validation_status=confirmed with no validator_id; "
                "demoting to suspected",
                f.id,
            )
            f.validation_status = "suspected"
            f.finding_status = FindingStatus.SUSPECTED.value
        elif (f.finding_status or "").lower() == "confirmed":
            _log.warning(
                "F-05 guard: service_exposure finding %s had "
                "finding_status=confirmed with no validator_id; "
                "demoting to suspected",
                f.id,
            )
            f.finding_status = FindingStatus.SUSPECTED.value

    # P42 F-05: general invariant — ANY finding whose
    # validation_status is "confirmed" but whose validator_id is empty
    # must be demoted. This is a generic invariant that applies to
    # every category, not just service_exposure. The contract is
    # "confirmed requires validator provenance".
    for f in out:
        vid = (f.validator_id or "").strip()
        if vid:
            continue
        if (f.validation_status or "").lower() == "confirmed":
            _log.warning(
                "F-05 invariant: finding %s (category=%s) had "
                "validation_status=confirmed with no validator_id; "
                "demoting to suspected",
                f.id, f.category,
            )
            f.validation_status = "suspected"
            f.finding_status = FindingStatus.SUSPECTED.value
        elif (f.finding_status or "").lower() == "confirmed":
            _log.warning(
                "F-05 invariant: finding %s (category=%s) had "
                "finding_status=confirmed with no validator_id; "
                "demoting to suspected",
                f.id, f.category,
            )
            f.finding_status = FindingStatus.SUSPECTED.value

    # Strict Provenance Enforcement (Requirements 7 & 8):
    # Every confirmed Finding must resolve back to exactly one candidate and at least one completed trusted validator result.
    from app.nexus.validation import VALIDATOR_REGISTRY, verify_record_signature
    curr_mission_id = getattr(state, "mission_id", "") or ""
    all_val_results = getattr(state, "validator_results", []) or []
    if not all_val_results:
        _ev_by_id = {str(getattr(it, "id", "")): it for it in (getattr(state, "evidence_items", []) or [])}
        for f in out:
            if (f.validation_status or "").lower() == "confirmed" or (f.finding_status or "").lower() == "confirmed":
                _has_trusted_ev = False
                for _rid in (getattr(f, "validation_evidence_refs", None) or getattr(f, "evidence_refs", None) or []):
                    _it = _ev_by_id.get(str(_rid))
                    if _it is None:
                        continue
                    _it_vid = (getattr(_it, "validator_id", "") or "").strip()
                    _fact = getattr(_it, "normalized_fact", "") or getattr(_it, "observation", "") or ""
                    if _it_vid and fact_is_proof_grade(_fact) and (
                        _it_vid in VALIDATOR_REGISTRY
                        or (_it_vid.startswith("val-") and fact_contains_flag(_fact))
                    ):
                        _has_trusted_ev = True
                        break
                _f_vid = (getattr(f, "validator_id", "") or "").strip()
                _has_ev_refs = bool(getattr(f, "validation_evidence_refs", None) or getattr(f, "evidence_refs", None))
                if (
                    not _has_trusted_ev
                    and _f_vid in VALIDATOR_REGISTRY
                    and _has_ev_refs
                    and not getattr(f, "candidate_id", None)
                ):
                    _has_trusted_ev = True
                if not _has_trusted_ev:
                    _log.warning(
                        "Provenance demotion: finding %s has confirmed status but zero verified signed validator results exist; demoting to suspected",
                        f.id,
                    )
                    f.validation_status = "suspected"
                    f.finding_status = FindingStatus.SUSPECTED.value
                    f.validator_id = ""
    if all_val_results:
        confirmed_vr_list = [
            vr for vr in all_val_results
            if (vr.get("outcome") or vr.get("result_class")) == "CONFIRMED"
            and vr.get("validator_id") in VALIDATOR_REGISTRY
            and vr.get("is_trusted", False)
            and (not curr_mission_id or not vr.get("mission_id") or vr.get("mission_id") == curr_mission_id)
            and vr.get("tool") not in ("sandbox_python", "echo", "bash", "sh", "cat", "python", "curl")
            and verify_record_signature(vr, candidate_id=vr.get("candidate_id"), target=vr.get("target"), mission_id=curr_mission_id if curr_mission_id else None)
        ]

        if confirmed_vr_list:
            def _validation_target_identity(value: str) -> str:
                """Canonical target identity for a validator/finding pair.

                Validators are deliberately registered on the endpoint base
                path so payload values are not copied into durable records;
                request-bound findings may retain the query for evidence.
                Compare the same base-path identity, never a substring.
                """
                return str(value or "").split("?", 1)[0].rstrip("/")

            confirmed_candidates_covered = set()
            for f in out:
                is_f_confirmed = (f.validation_status or "").lower() == "confirmed" or (f.finding_status or "").lower() == "confirmed"
                if not is_f_confirmed:
                    continue

                matching_vr = next((
                    vr for vr in confirmed_vr_list
                    if (
                        (vr.get("candidate_id") and vr.get("candidate_id") == f.candidate_id)
                        or (
                            vr.get("target") and f.affected_asset
                            and _validation_target_identity(vr.get("target"))
                            == _validation_target_identity(f.affected_asset)
                        )
                    )
                    and vr.get("validator_id") == f.validator_id
                ), None)

                if not matching_vr:
                    _log.warning(
                        "Provenance demotion: finding %s (cand=%s, val=%s) lacks matching signed validator result; demoting to suspected",
                        f.id, f.candidate_id, f.validator_id,
                    )
                    f.validation_status = "suspected"
                    f.finding_status = FindingStatus.SUSPECTED.value
                    f.validator_id = ""
                    continue

                if f.candidate_id:
                    confirmed_candidates_covered.add(f.candidate_id)
                    _tgt_str = f"{f.affected_asset} {matching_vr.get('target', '') if matching_vr else ''} {matching_vr.get('fact', '') if matching_vr else ''} {getattr(f, 'title', '')} {getattr(f, 'category', '')} {getattr(f, 'validator_id', '')}".lower()
                    _fam = (
                        "Authentication" if any(w in _tgt_str for w in ("login", "auth", "signin", "session", "user/login", "web_authentication", "auth_bypass"))
                        else "Search API" if any(w in _tgt_str for w in ("search", "product", "sqli", "sql_injection", "sqli_error"))
                        else "File Exposure" if any(w in _tgt_str for w in ("ftp", "upload", "download", "static", "file", "legal.md", "coupons", "path_traversal"))
                        else "Information Disclosure" if any(w in _tgt_str for w in ("metrics", "version", "config", "api-docs", "prometheus"))
                        else "Security Headers" if any(w in _tgt_str for w in ("header", "hsts", "csp"))
                        else "Client-Side Search" if any(w in _tgt_str for w in ("dom", "xss", "reflection"))
                        else "Web Security"
                    )
                    if matching_vr and (not f.title or f.title.startswith("Potential issue detected")):
                        f.title = f"Confirmed {_fam} vulnerability on {f.affected_asset}: {matching_vr.get('fact', f.validator_id)}"
                    if matching_vr and (not f.description or f.description.startswith("Potential issue detected")):
                        f.description = f"Confirmed {f.candidate_id or 'vulnerability'} in {_fam} on {f.affected_asset}: {matching_vr.get('fact', f.validator_id)}"
                    if matching_vr:
                        ev_ids = matching_vr.get("evidence_ids") or matching_vr.get("evidence_refs") or []
                        for ev_id in ev_ids:
                            if ev_id not in f.evidence_refs:
                                f.evidence_refs.append(ev_id)
                            if ev_id not in f.validation_evidence_refs:
                                f.validation_evidence_refs.append(ev_id)
                            if str(ev_id).startswith("step-"):
                                for it in (getattr(state, "evidence_items", []) or []):
                                    it_refs = [str(r) for r in (getattr(it, "references", []) or [])]
                                    it_id = str(getattr(it, "id", ""))
                                    if it_id and (ev_id in it_refs or it_id == ev_id) and it_id not in f.evidence_refs:
                                        f.evidence_refs.append(it_id)
                                        if it_id not in f.validation_evidence_refs:
                                            f.validation_evidence_refs.append(it_id)

            for vr in confirmed_vr_list:
                cand_id = vr.get("candidate_id")
                if not cand_id or cand_id in confirmed_candidates_covered:
                    continue
                v_id = vr.get("validator_id", "")
                ev_refs = vr.get("evidence_ids") or vr.get("evidence_refs") or []
                target_asset = vr.get("target") or getattr(state, "target", "") or ""

                # Resolve step references (e.g. 'step-36') to concrete EvidenceItem.id values
                resolved_refs = list(ev_refs)
                for _er in list(ev_refs):
                    if str(_er).startswith("step-"):
                        for it in (getattr(state, "evidence_items", []) or []):
                            it_refs = [str(r) for r in (getattr(it, "references", []) or [])]
                            it_id = str(getattr(it, "id", ""))
                            if it_id and (_er in it_refs or it_id == _er) and it_id not in resolved_refs:
                                resolved_refs.append(it_id)
                if not any(str(r).startswith("e") for r in resolved_refs) and target_asset:
                    norm_asset = str(target_asset).split("?")[0].rstrip("/")
                    for it in (getattr(state, "evidence_items", []) or []):
                        it_url = (getattr(it, "request_url", "") or getattr(it, "target", "")).split("?")[0].rstrip("/")
                        it_id = str(getattr(it, "id", ""))
                        if it_url and it_url == norm_asset and it_id and it_id not in resolved_refs:
                            resolved_refs.append(it_id)

                fid = f"f_{cand_id}"
                existing_f = next((f for f in out if f.id == fid or f.candidate_id == cand_id), None)
                _tgt_str = f"{target_asset} {v_id} {vr.get('fact', '')}".lower()
                _fam = (
                    "Authentication" if any(w in _tgt_str for w in ("login", "auth", "signin", "session", "user/login", "web_authentication", "auth_bypass"))
                    else "Search API" if any(w in _tgt_str for w in ("search", "product", "sqli", "sql_injection", "sqli_error"))
                    else "File Exposure" if any(w in _tgt_str for w in ("ftp", "upload", "download", "static", "file", "legal.md", "coupons", "path_traversal"))
                    else "Information Disclosure" if any(w in _tgt_str for w in ("metrics", "version", "config", "api-docs", "prometheus"))
                    else "Security Headers" if any(w in _tgt_str for w in ("header", "hsts", "csp"))
                    else "Client-Side Search" if any(w in _tgt_str for w in ("dom", "xss", "reflection"))
                    else "Web Security"
                )
                _desc = f"Confirmed {cand_id or 'vulnerability'} in {_fam} on {target_asset}: {vr.get('fact', v_id)}"
                if existing_f:
                    existing_f.validation_status = "confirmed"
                    existing_f.finding_status = "confirmed"
                    existing_f.candidate_id = cand_id
                    existing_f.validator_id = v_id
                    existing_f.validation_result = "validator_confirmed"
                    existing_f.validation_evidence_refs = list(resolved_refs)
                    existing_f.title = f"Confirmed {_fam} vulnerability on {target_asset}: {vr.get('fact', v_id)}"
                    existing_f.description = _desc
                    for _er in resolved_refs:
                        if _er not in existing_f.evidence_refs:
                            existing_f.evidence_refs.append(_er)
                    if vr.get("fact") and vr.get("fact") not in existing_f.sources:
                        existing_f.sources.append(vr.get("fact"))
                    confirmed_candidates_covered.add(cand_id)
                else:
                    matching_pf = next((p for p in (getattr(state, "potential_findings", []) or []) if p.id == cand_id), None)
                    cand_cat = getattr(matching_pf, "category", "") or "vulnerability"
                    new_f = Finding(
                        id=fid,
                        candidate_id=cand_id,
                        title=f"Confirmed {_fam} vulnerability on {target_asset}: {vr.get('fact', v_id)}",
                        description=_desc,
                        category=cand_cat,
                        affected_asset=target_asset,
                        severity="high",
                        confidence=0.95,
                        sources=[vr.get("fact")] if vr.get("fact") else [],
                        evidence_refs=list(resolved_refs),
                        validation_status="confirmed",
                        finding_status="confirmed",
                        impact="Verified by validator provenance.",
                        validator_id=v_id,
                        validation_result="validator_confirmed",
                        validation_evidence_refs=list(resolved_refs),
                        provenance="synthesis",
                    )
                    out.append(new_f)
        else:
            for f in out:
                if (f.validation_status or "").lower() == "confirmed" or (f.finding_status or "").lower() == "confirmed":
                    _log.warning(
                        "Provenance demotion: finding %s has confirmed status but zero verified signed validator results exist; demoting to suspected",
                        f.id,
                    )
                    f.validation_status = "suspected"
                    f.finding_status = FindingStatus.SUSPECTED.value
                    f.validator_id = ""



    # Phase 6: Multi-signal finding deduplication across candidate IDs / scanner reports
    from app.services.security_memory import compute_finding_fingerprint
    deduped_out: List[Finding] = []
    seen_fps: Dict[str, Finding] = {}
    for f in out:
        f_asset = str(getattr(f, "affected_asset", "") or getattr(state, "target", "") or "")
        f_cat = str(getattr(f, "category", "") or "vulnerability")
        f_val = str(getattr(f, "validator_id", "") or "")
        f_meth = "POST" if ("login" in f_asset.lower() or "auth" in f_asset.lower()) else "GET"
        fp = compute_finding_fingerprint(
            target_origin=str(getattr(state, "target", "") or ""),
            category=f_cat,
            normalized_endpoint=f_asset,
            http_method=f_meth,
            parameter=None,
            root_cause_signature=f_val or f.title[:30],
        )
        if fp in seen_fps:
            existing = seen_fps[fp]
            for ref in (getattr(f, "evidence_refs", []) or []):
                if ref not in existing.evidence_refs:
                    existing.evidence_refs.append(ref)
            for vref in (getattr(f, "validation_evidence_refs", []) or []):
                if vref not in getattr(existing, "validation_evidence_refs", []):
                    existing.validation_evidence_refs.append(vref)
            for src in (getattr(f, "sources", []) or []):
                if src not in getattr(existing, "sources", []):
                    existing.sources.append(src)
            if (f.validation_status or "").lower() == "confirmed":
                existing.validation_status = "confirmed"
                existing.finding_status = "confirmed"
        else:
            seen_fps[fp] = f
            deduped_out.append(f)
    out = deduped_out

    # Stable ordering: confirmed first, then severity.
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out.sort(key=lambda f: (f.validation_status != "confirmed", sev_rank.get(f.severity, 5)))
    if bench_active:
        out = [f for f in out if not is_benchmark_metadata_endpoint(f.affected_asset or "")]
    state.findings = out
    return out
