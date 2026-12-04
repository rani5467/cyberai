"""Target Resolution Pipeline for AegisCore.

Resolves mission target parameters into canonical asset representation and authorized target scopes.

Pipeline Stages:
1. DECLARED_TARGET: Raw target string supplied in API or command metadata.
2. PARSED_CANDIDATES: Target candidates extracted from mission goal text / metadata.
3. NORMALIZATION: Host/IP/Port/Protocol/User normalization.
4. TARGET RECONCILIATION & AUTHORIZATION: Scope decision mapping declared targets and authorized parsed candidates.
5. AUTHORIZED TargetScope: Deterministic TargetScope bounds for security kernel execution.
6. EXECUTION_TARGET & CANONICAL ASSET: Identity used across Planner, Executor, Gate, Evidence, Findings, and Reporting.
7. CONNECTION PROFILE / INITIAL SESSION: Session profile initialized in NO_SESSION or CREDENTIALS_AVAILABLE state.

SAFETY CONTRACT:
- A user-provided remote target is NEVER silently converted to 127.0.0.1.
- If target extraction from goal/declared_target fails for a clearly-non-loopback input,
  the returned state is UNRESOLVED — callers must refuse to launch the mission
  rather than aim at localhost.
- Loopback fallback only happens when the declared target is explicitly loopback
  or when no declared target was provided and no remote target was found in the goal.
"""

import ipaddress
from dataclasses import dataclass, field
import re
from typing import Any, List, Optional, Tuple
from urllib.parse import urlsplit

from app.nexus.models import Asset
from app.core.exec_gate import TargetScope
from app.nexus.session_context import AuthenticatedSession, SessionState


# ── Generic sentinel values ───────────────────────────────────────────────────

# These are terms that mean "use whatever makes sense locally", not a real target.
_GENERIC_DECLARED_VALUES = frozenset({
    "", "127.0.0.1", "::1", "localhost",
    "local_target", "none", "null",
})

# ── Candidate resolution status ───────────────────────────────────────────────

_UNRESOLVED_HOST_SENTINEL = "__UNRESOLVED__"


@dataclass(frozen=True)
class TargetCandidate:
    raw_text: str
    host: str
    port: Optional[int]
    user: Optional[str]
    password: Optional[str]
    protocol: str
    is_reconciled: bool = False
    is_authorized: bool = False


@dataclass(frozen=True)
class ResolvedTarget:
    declared_target: str
    parsed_candidates: List[TargetCandidate]
    normalized_target: str
    canonical_asset: Asset
    target_scope: TargetScope
    execution_target: str
    initial_session: AuthenticatedSession
    # NEW: indicates whether the resolution failed for a non-loopback input.
    # Callers MUST check this before launching a mission.
    is_unresolved: bool = False
    unresolved_reason: str = ""


# ── Low-level extraction helpers ─────────────────────────────────────────────

def _parse_url_target(raw: str) -> Optional[Tuple[str, Optional[int], str, str]]:
    """Parse an HTTP/HTTPS URL into (host, port, proto, path).
    Returns None if raw is not URL-shaped."""
    if "://" not in raw:
        return None
    try:
        parsed = urlsplit(raw)
    except Exception:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https", "ssh", "tcp", "ftp"):
        return None
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    port = parsed.port
    if port is None:
        port = {"https": 443, "http": 80, "ssh": 22, "ftp": 21}.get(scheme)
    return host, port, scheme, parsed.path or "/"


def _parse_ip_or_host(tok: str) -> Optional[Tuple[str, Optional[int], str]]:
    """Parse bare 'host', 'host:port', IPv4, IPv4:port, CIDR.
    Returns (host, port, proto) or None on failure."""
    tok = tok.strip()
    if not tok:
        return None

    # Strip URL scheme if present (shouldn't reach here, but be safe)
    if "://" in tok:
        return None

    # CIDR: '10.10.10.0/24' — return the network address with no port
    if "/" in tok:
        try:
            net = ipaddress.ip_network(tok, strict=False)
            return str(net.network_address), None, "tcp"
        except ValueError:
            pass

    # host:port (IPv4 or hostname)
    if tok.count(":") == 1:
        h, p = tok.rsplit(":", 1)
        if p.isdigit():
            port = int(p)
            return h.lower(), port, "tcp"

    # Bare IPv4
    try:
        ipaddress.ip_address(tok)
        return tok, None, "tcp"
    except ValueError:
        pass

    # Hostname: must have only safe characters; require at least 1 char
    if re.match(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$", tok):
        return tok.lower(), None, "tcp"

    return None


def _extract_url_from_text(text: str) -> Optional[str]:
    """Extract the first HTTP/HTTPS URL from free-form text."""
    m = re.search(r"https?://[^\s\"'<>)]+", text)
    if m:
        return m.group(0).rstrip(".,;)")
    return None


def _extract_ip_or_host_from_text(text: str) -> Optional[str]:
    """Extract a bare IP address, CIDR, or dotted hostname from free-form text.
    Non-dot (e.g. 'victim', 'target_box') hostnames are NOT extracted from
    goal text — they require explicit declaration to prevent false positives.
    """
    if not text:
        return None

    # 1. Prioritize explicit target label matches (e.g., "Target IP: 10.129.136.103", "Lab machine Target IP Address: 10.129.136.103")
    label_m = re.search(
        r"(?:target\s+ip\s+address|lab\s+machine\s+target\s+ip\s+address|target\s+ip|target\s+host|target)\s*[:=]\s*(\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?(?:/\d{1,2})?)",
        text,
        re.I,
    )
    if label_m:
        return label_m.group(1)

    # 2. Check for labeled FQDN target
    label_fqdn = re.search(
        r"(?:target\s+host|target\s+domain|target)\s*[:=]\s*([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+(?::\d{2,5})?)",
        text,
        re.I,
    )
    if label_fqdn:
        cand = label_fqdn.group(1)
        if cand.lower() not in ("e.g", "i.e"):
            return cand

    # 3. Bare IPv4 with optional port — exclude attacker/attackbox IPs if multiple IPs exist
    all_ips = re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?(?:/\d{1,2})?)\b", text)
    if all_ips:
        # Check if an attacker IP is labeled
        attacker_m = re.search(r"(?:attacker|attackbox|your\s+machine).*?(\d{1,3}(?:\.\d{1,3}){3})", text, re.I | re.DOTALL)
        attacker_ip = attacker_m.group(1) if attacker_m else None
        target_ips = [ip for ip in all_ips if not attacker_ip or not ip.startswith(attacker_ip)]
        if target_ips:
            return target_ips[0]
        return all_ips[0]

    # 4. FQDN (hostname with at least one dot)
    m = re.search(
        r"\b([a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+(?::\d{2,5})?)\b",
        text,
    )
    if m:
        cand = m.group(1)
        # Reject generic words that look like domain names
        if cand.lower() in ("e.g", "i.e"):
            return None
        return cand
    return None


# ── SSH extraction ────────────────────────────────────────────────────────────

# Words that can never be real SSH hostnames; appear commonly in CTF briefs.
_SSH_REJECTS: frozenset = frozenset({
    "port", "protocole", "protocol", "username", "password", "pass",
    "user", "server", "host", "ssh", "tcp", "udp", "ip", "none", "null",
    "target", "challenge", "root", "admin", "login",
})


def _is_plausible_hostname(h: str) -> bool:
    """True when h looks like a real hostname (IP or FQDN), not a keyword."""
    h_lower = h.lower()
    if h_lower in _SSH_REJECTS:
        return False
    # Valid IPv4
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    # FQDN: contains at least one dot
    if "." in h:
        return True
    # Bare single-label hostname: only valid in user@host SSH form (decided by caller)
    return False


def _extract_ssh_candidates(goal: str) -> List[TargetCandidate]:
    """Extract SSH-specific target candidates from goal text."""
    candidates: List[TargetCandidate] = []

    # 1. SSH command form: ssh [-p port] [user@]host
    # Use [^\S\n]* to avoid crossing newlines so "Protocole SSH\nPort 2222"
    # is not mistakenly read as "ssh Port".
    for match in re.finditer(
        r"ssh[^\S\n]+(?:[^\S\n]*-p[^\S\n]*(\d+)[^\S\n]+)?(?:([a-zA-Z0-9_.-]+)@)?([a-zA-Z0-9_.-]+)",
        goal,
        re.I,
    ):
        p_str, u_str, h_str = match.groups()
        if not h_str:
            continue
        if len(h_str) < 2:
            continue
        # Reject keyword-shaped captures; bare labels only valid with user@ prefix
        if not _is_plausible_hostname(h_str) and not u_str:
            continue
        pass_m = re.search(r"(?:password|pass|mot de passe)\s*:?\s*([a-zA-Z0-9_.\-]+)", goal, re.I)
        pw_val = pass_m.group(1) if pass_m else None
        if not p_str:
            port_m = re.search(r"(?:-p|port)\s*:?\s*(\d{2,5})", goal, re.I)
            if port_m:
                p_str = port_m.group(1)
        candidates.append(
            TargetCandidate(
                raw_text=match.group(0),
                host=h_str.lower(),
                port=int(p_str) if p_str else 22,
                user=u_str,
                password=pw_val,
                protocol="ssh",
                is_reconciled=False,
                is_authorized=False,
            )
        )

    # 2. Key-value style: Hôte/Host: challenge02.root-me.org, Port: 2222
    # Anchor to start of line to prevent matching 'target' inside URLs.
    # The colon is optional: CTF briefs often write 'Hôte hostname' without it.
    host_m = re.search(
        r"(?:^|(?<=\n)|(?<=\r))[ \t]*(?:H\u00f4te|Host|Target|Server)\s*:?\s*([a-zA-Z0-9_.-]+)",
        goal, re.I | re.MULTILINE,
    )
    if host_m:
        h_str = host_m.group(1).lower()
        if _is_plausible_hostname(h_str) or "." in h_str:
            port_m = re.search(r"(?:Port|Port\s+SSH)\s*:?\s*(\d{2,5})", goal, re.I)
            user_m = re.search(r"(?:Nom d'utilisateur|Username|User)\s*:?\s*([a-zA-Z0-9_.-]+)", goal, re.I)
            pass_m = re.search(r"(?:Mot de passe|Password|Pass)\s*:?\s*([a-zA-Z0-9_.\-]+)", goal, re.I)
            p_val = int(port_m.group(1)) if port_m else 2222
            u_val = user_m.group(1) if user_m else None
            pw_val = pass_m.group(1) if pass_m else None
            candidates.append(
                TargetCandidate(
                    raw_text=host_m.group(0),
                    host=h_str,
                    port=p_val,
                    user=u_val,
                    password=pw_val,
                    protocol="ssh",
                    is_reconciled=False,
                    is_authorized=False,
                )
            )

    return candidates


# ── Main extraction entry point ───────────────────────────────────────────────

def _extract_candidates(goal: str) -> List[TargetCandidate]:
    """Extract candidate targets from goal text deterministically.

    Supports:
    - SSH forms (ssh user@host, ssh -p port user@host)
    - HTTP/HTTPS URLs (http://host:port/path)
    - IPv4 addresses (10.10.10.5, 10.10.10.5:8080)
    - CIDR (10.10.10.0/24)
    - FQDNs (target.example.com)
    - Non-dot hostnames are NOT extracted from free text (require explicit declaration).
    """
    if not goal:
        return []

    candidates: List[TargetCandidate] = _extract_ssh_candidates(goal)

    # Try URL-shaped targets in the goal text
    url_str = _extract_url_from_text(goal)
    if url_str:
        parsed = _parse_url_target(url_str)
        if parsed:
            host, port, proto, path = parsed
            candidates.append(
                TargetCandidate(
                    raw_text=url_str,
                    host=host,
                    port=port,
                    user=None,
                    password=None,
                    protocol=proto,
                    is_reconciled=False,
                    is_authorized=False,
                )
            )

    # Try bare IP or FQDN in goal text (not applied to single-label hostnames)
    if not candidates:
        bare = _extract_ip_or_host_from_text(goal)
        if bare:
            parsed_ip = _parse_ip_or_host(bare)
            if parsed_ip:
                host, port, proto = parsed_ip
                candidates.append(
                    TargetCandidate(
                        raw_text=bare,
                        host=host,
                        port=port,
                        user=None,
                        password=None,
                        protocol=proto,
                        is_reconciled=False,
                        is_authorized=False,
                    )
                )

    return candidates


# ── Main pipeline ─────────────────────────────────────────────────────────────

def resolve_target_pipeline(declared_target: Optional[str], goal: str = "") -> ResolvedTarget:
    """Execute the target resolution and authorization reconciliation pipeline.

    SAFETY CONTRACT:
    - When a non-loopback, non-generic declared_target is provided but cannot
      be parsed, is_unresolved=True is returned.  The caller must NOT launch
      the mission against 127.0.0.1 as a silent substitute.
    - Loopback fallback is only applied when BOTH declared_target is generic
      AND no remote candidate was extracted from the goal text.
    - Session is initialized as NO_SESSION or CREDENTIALS_AVAILABLE, NEVER AUTHENTICATED.
    """
    raw_declared = (declared_target or "").strip().rstrip(". ,;:)\"'")
    is_generic_declared = raw_declared.lower() in _GENERIC_DECLARED_VALUES

    parsed_candidates = _extract_candidates(goal)

    reconciled_host: Optional[str] = None
    reconciled_port: Optional[int] = None
    reconciled_user: Optional[str] = None
    reconciled_pass: Optional[str] = None
    reconciled_proto = "tcp"

    authorized_hosts: set = set()
    unresolved = False
    unresolved_reason = ""

    if raw_declared.lower() in ("local_ctf_challenge", "unresolved", "unknown", "__unresolved__"):
        remote_candidate = next(
            (c for c in parsed_candidates
             if c.host and c.host not in ("127.0.0.1", "localhost", "::1")),
            None,
        )
        if remote_candidate:
            reconciled_host = remote_candidate.host
            reconciled_port = remote_candidate.port
            reconciled_proto = remote_candidate.protocol
            reconciled_user = remote_candidate.user
            reconciled_pass = remote_candidate.password
            for c in parsed_candidates:
                if c.host == reconciled_host:
                    if c.port and not reconciled_port:
                        reconciled_port = c.port
                    if c.user and not reconciled_user:
                        reconciled_user = c.user
                    if c.password and not reconciled_pass:
                        reconciled_pass = c.password
                    if c.protocol in ("ssh",):
                        reconciled_proto = c.protocol
            authorized_hosts.add(reconciled_host)
        else:
            unresolved = True
            unresolved_reason = f"Target {raw_declared!r} cannot be resolved to a reachable IP address or hostname"
            reconciled_host = _UNRESOLVED_HOST_SENTINEL
            reconciled_port = None
            reconciled_proto = "tcp"
    elif raw_declared.lower() in ("osint_entity", "osint"):
        reconciled_host = "osint_entity"
        reconciled_port = None
        reconciled_proto = "osint"
        authorized_hosts.add("osint_entity")
    elif not is_generic_declared and raw_declared:
        # --- Explicit declared target ---
        # Try URL form first
        url_parsed = _parse_url_target(raw_declared)
        if url_parsed:
            host, port, proto, _path = url_parsed
            reconciled_host = host
            reconciled_port = port
            reconciled_proto = proto
        else:
            # Extract user@ prefix
            rest = raw_declared
            u_part = None
            if "@" in rest and "://" not in rest:
                u_part, rest = rest.rsplit("@", 1)
            ip_parsed = _parse_ip_or_host(rest)
            if ip_parsed:
                reconciled_host, reconciled_port, reconciled_proto = ip_parsed
                reconciled_user = u_part
            else:
                # Could not parse the declared target at all.
                # SAFETY: do NOT silently fall back to 127.0.0.1.
                unresolved = True
                unresolved_reason = f"Cannot parse declared_target: {raw_declared!r}"
                reconciled_host = _UNRESOLVED_HOST_SENTINEL
                reconciled_port = None
                reconciled_proto = "tcp"

        if reconciled_host and reconciled_host != _UNRESOLVED_HOST_SENTINEL:
            authorized_hosts.add(reconciled_host)

        # Enrich with matching parsed candidate (user/password from goal)
        for c in parsed_candidates:
            if c.host == reconciled_host:
                if c.port and not reconciled_port:
                    reconciled_port = c.port
                if c.user and not reconciled_user:
                    reconciled_user = c.user
                if c.password and not reconciled_pass:
                    reconciled_pass = c.password
                if c.protocol in ("ssh",):
                    reconciled_proto = c.protocol

    else:
        # --- Generic / absent declared target ---
        # Prefer SSH candidate, then any URL/IP candidate from goal text.
        ssh_candidate = next((c for c in parsed_candidates if c.protocol == "ssh" and c.host), None)
        if ssh_candidate:
            reconciled_host = ssh_candidate.host
            reconciled_port = ssh_candidate.port or 2222
            reconciled_user = ssh_candidate.user
            reconciled_pass = ssh_candidate.password
            reconciled_proto = "ssh"
            authorized_hosts.add(reconciled_host)
        else:
            # Any non-loopback candidate extracted from goal?
            remote_candidate = next(
                (c for c in parsed_candidates
                 if c.host and c.host not in ("127.0.0.1", "localhost", "::1")),
                None,
            )
            if remote_candidate:
                reconciled_host = remote_candidate.host
                reconciled_port = remote_candidate.port
                reconciled_proto = remote_candidate.protocol
                reconciled_user = remote_candidate.user
                reconciled_pass = remote_candidate.password
                authorized_hosts.add(reconciled_host)
            else:
                # Truly generic — localhost is the legitimate target.
                reconciled_host = "127.0.0.1"
                reconciled_port = None
                reconciled_proto = "tcp"
                authorized_hosts.add("127.0.0.1")

    # ── Normalize ─────────────────────────────────────────────────────────────
    if reconciled_host == _UNRESOLVED_HOST_SENTINEL:
        normalized_str = f"UNRESOLVED:{raw_declared}"
    elif reconciled_user:
        normalized_str = (
            f"{reconciled_user}@{reconciled_host}"
            f"{':' + str(reconciled_port) if reconciled_port else ''}"
        )
    else:
        normalized_str = (
            f"{reconciled_host}"
            f"{':' + str(reconciled_port) if reconciled_port else ''}"
        )

    # ── TargetScope ───────────────────────────────────────────────────────────
    if unresolved:
        # Empty scope: ExecGate will deny all network requests (correct behavior)
        target_scope = TargetScope.from_target("")
    else:
        target_scope = TargetScope.from_target(",".join(authorized_hosts))

    # ── Canonical Asset ───────────────────────────────────────────────────────
    is_linux_domain = (
        reconciled_proto == "ssh"
        or any(k in goal.lower() for k in (
            "linux", "sudo", "privilege escalation", "root-me", "ch1", "bash",
        ))
    )

    canonical_asset = Asset(
        asset_id=normalized_str,
        canonical_name=normalized_str,
        host=reconciled_host or "",
        port=reconciled_port,
        protocol=reconciled_proto,
        os="Linux" if is_linux_domain else "unknown",
        authenticated_user=reconciled_user or "",
        privilege_level="user" if reconciled_user else "unauthenticated",
        access_channel="ssh_session" if (reconciled_proto == "ssh" or reconciled_user) else "network",
        domain="OSINT" if reconciled_proto == "osint" else ("Linux" if is_linux_domain else "General"),
        environment=(
            "osint" if reconciled_proto == "osint"
            else ("ctf" if any(k in goal.lower() for k in ("ctf", "challenge", "root-me")) else "standard")
        ),
        scope_identity=normalized_str,
    )

    # ── Session ───────────────────────────────────────────────────────────────
    initial_session = AuthenticatedSession(
        session_id=f"session_{reconciled_host or 'unresolved'}",
        asset_id=normalized_str,
        transport="SSH" if reconciled_proto == "ssh" else "LOCAL",
        host=reconciled_host or "",
        port=reconciled_port or 22,
        authenticated_user=reconciled_user or "",
        privilege_level="user" if reconciled_user else "unauthenticated",
        state=(
            SessionState.CREDENTIALS_AVAILABLE
            if (reconciled_user or reconciled_pass)
            else SessionState.NO_SESSION
        ),
        credentials={"password": reconciled_pass} if reconciled_pass else {},
    )

    declared_val = raw_declared or reconciled_host or "127.0.0.1"
    return ResolvedTarget(
        declared_target=declared_val,
        parsed_candidates=parsed_candidates,
        normalized_target=normalized_str,
        canonical_asset=canonical_asset,
        target_scope=target_scope,
        execution_target=normalized_str,
        initial_session=initial_session,
        is_unresolved=unresolved,
        unresolved_reason=unresolved_reason,
    )


def validate_canonical_target_agreement(
    displayed_target: str,
    execution_target: str,
    canonical_host: str,
    target_scope: Any,
) -> Tuple[bool, str]:
    """Verify that displayed target, execution target, canonical host, and target scope agree.

    Rejects missions with conflicting, mismatched, or missing target fields before dispatch.
    """
    d_clean = (displayed_target or "").strip().lower()
    e_clean = (execution_target or "").strip().lower()
    c_clean = (canonical_host or "").strip().lower()

    if not d_clean or not e_clean or not c_clean:
        return False, "Missing target field in canonical target context"

    def _extract_host(val: str) -> str:
        if "@" in val:
            val = val.split("@", 1)[1]
        if "://" in val:
            val = urlsplit(val).netloc or val
        if ":" in val:
            val = val.split(":", 1)[0]
        return val.strip().lower()

    dh = _extract_host(d_clean)
    eh = _extract_host(e_clean)
    ch = _extract_host(c_clean)

    loopbacks = {"127.0.0.1", "localhost", "0.0.0.0", "::1"}
    if dh in loopbacks and eh in loopbacks and ch in loopbacks:
        return True, ""

    if dh != eh and dh not in loopbacks and eh not in loopbacks:
        return False, f"Target mismatch: displayed target '{d_clean}' does not match execution target '{e_clean}'"
    if eh != ch:
        return False, f"Target mismatch: execution target '{e_clean}' does not match canonical host '{c_clean}'"

    if target_scope is not None:
        if hasattr(target_scope, "is_authorized"):
            if not target_scope.is_authorized(eh):
                return False, f"Authorization scope mismatch: target '{eh}' is not authorized in target_scope"
        elif hasattr(target_scope, "hosts"):
            if eh not in target_scope.hosts:
                return False, f"Authorization scope mismatch: target '{eh}' is not in target_scope.hosts"

    return True, ""
