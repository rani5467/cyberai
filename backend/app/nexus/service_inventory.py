"""Persistent, evidence-backed service inventory and multi-port coverage tracking.

Keyed by (target, port, transport_protocol).
Tracks verified application protocols, identification confidence, observation timestamps,
compatible registered capabilities, and coverage state.
Prevents missions from entering plateau termination while uncovered services remain unassessed.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

# Conventional port to service and compatible capabilities mapping
_PROTOCOL_CAPABILITIES: Dict[str, List[str]] = {
    "http": ["curl", "dirsearch", "ffuf"],
    "https": ["curl", "dirsearch", "ffuf"],
    "ssh": ["ssh", "nmap"],
    "rsync": ["rsync", "tcp_interact"],
    "ftp": ["ftp", "nmap", "tcp_interact"],
    "smtp": ["tcp_interact", "nmap"],
    "mysql": ["nmap", "tcp_interact"],
    "postgres": ["nmap", "tcp_interact"],
    "redis": ["nmap", "tcp_interact"],
    "smb": ["smbmap", "smbclient", "enum4linux", "nmap"],
    "snmp": ["snmpwalk", "onesixtyone", "nmap"],
    "rdp": ["nmap"],
    "google-cast-http": ["curl"],
    "google-cast-v2": ["openssl", "nmap"],
    "rtsp": ["nmap"],
    "upnp": ["nmap", "curl"],
    "unknown": ["tcp_interact", "nmap"],
}

_PORT_CONVENTIONS: Dict[int, Tuple[str, str]] = {
    21: ("ftp", "tcp"),
    22: ("ssh", "tcp"),
    23: ("telnet", "tcp"),
    25: ("smtp", "tcp"),
    53: ("dns", "udp"),
    80: ("http", "tcp"),
    88: ("kerberos", "tcp"),
    111: ("rpcbind", "tcp"),
    135: ("msrpc", "tcp"),
    139: ("netbios-ssn", "tcp"),
    161: ("snmp", "udp"),
    162: ("snmptrap", "udp"),
    389: ("ldap", "tcp"),
    443: ("https", "tcp"),
    445: ("smb", "tcp"),
    554: ("rtsp", "tcp"),
    631: ("ipp", "tcp"),
    636: ("ldaps", "tcp"),
    873: ("rsync", "tcp"),
    1433: ("mssql", "tcp"),
    1521: ("oracle", "tcp"),
    1883: ("mqtt", "tcp"),
    1900: ("upnp", "udp"),
    2049: ("nfs", "tcp"),
    2375: ("docker", "tcp"),
    3306: ("mysql", "tcp"),
    3389: ("rdp", "tcp"),
    5432: ("postgres", "tcp"),
    5985: ("winrm", "tcp"),
    5986: ("winrm-ssl", "tcp"),
    6379: ("redis", "tcp"),
    8000: ("http", "tcp"),
    8008: ("google-cast-http", "tcp"),
    8009: ("google-cast-v2", "tcp"),
    8080: ("http", "tcp"),
    8443: ("https", "tcp"),
    8820: ("http", "tcp"),
    9020: ("http", "tcp"),
    9100: ("jetdirect", "tcp"),
    9200: ("elasticsearch", "tcp"),
    27017: ("mongodb", "tcp"),
}


@dataclass
class ServiceRecord:
    target: str
    port: int
    transport_protocol: str = "tcp"
    application_protocol: str = "unknown"
    service_id: str = ""
    raw_evidence: str = ""
    confidence: float = 1.0
    timestamp: float = field(default_factory=time.time)
    compatible_capabilities: List[str] = field(default_factory=list)
    coverage_state: str = "unassessed"  # "unassessed", "in_progress", "assessed"
    verified: bool = False
    transport_verified: bool = False
    application_verified: bool = False
    banner: str = ""

    def __post_init__(self) -> None:
        if not self.service_id:
            self.service_id = f"{self.target}:{self.port}/{self.transport_protocol}"
        if not self.compatible_capabilities:
            self.compatible_capabilities = list(
                _PROTOCOL_CAPABILITIES.get(self.application_protocol.lower(), _PROTOCOL_CAPABILITIES["unknown"])
            )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> ServiceRecord:
        d = dict(data)
        # Handle field name mappings
        if "protocol" in d and "application_protocol" not in d:
            d["application_protocol"] = d.pop("protocol")
        if "host" in d and "target" not in d:
            d["target"] = d.pop("host")
        if "status" in d and "coverage_state" not in d:
            status_val = d.pop("status")
            d["coverage_state"] = "assessed" if status_val == "assessed" else "unassessed"
        valid_keys = {
            "target", "port", "transport_protocol", "application_protocol",
            "service_id", "raw_evidence", "confidence", "timestamp",
            "compatible_capabilities", "coverage_state", "verified",
            "transport_verified", "application_verified", "banner"
        }
        filtered = {k: v for k, v in d.items() if k in valid_keys}
        return cls(**filtered)


def get_service_inventory(state: Any) -> List[Dict[str, Any]]:
    """Retrieve raw inventory list from state."""
    inv = getattr(state, "service_inventory", None)
    if inv is None:
        inv = []
        state.service_inventory = inv
    return inv


def record_service(
    state: Any,
    target: str,
    port: int,
    transport: str = "tcp",
    app_proto: str = "unknown",
    raw_evidence: str = "",
    confidence: float = 1.0,
    banner: str = "",
    verified: bool = False,
) -> Dict[str, Any]:
    """Insert or update a service record in state.service_inventory."""
    clean_target = str(target).strip().lower()
    transport = str(transport).strip().lower()
    app_proto = str(app_proto).strip().lower()
    port = int(port)

    # If app_proto is unknown, infer provisional protocol from port conventions
    if app_proto in ("unknown", "") and port in _PORT_CONVENTIONS:
        app_proto = _PORT_CONVENTIONS[port][0]

    service_id = f"{clean_target}:{port}/{transport}"
    inv = get_service_inventory(state)

    for item in inv:
        rec_id = item.get("service_id") or f"{item.get('target', item.get('host'))}:{item.get('port')}/{item.get('transport_protocol', 'tcp')}"
        if rec_id == service_id:
            # Update existing record
            if app_proto not in ("unknown", ""):
                item["application_protocol"] = app_proto
                item["compatible_capabilities"] = list(_PROTOCOL_CAPABILITIES.get(app_proto, _PROTOCOL_CAPABILITIES["unknown"]))
            if banner and not item.get("banner"):
                item["banner"] = banner
            if raw_evidence:
                item["raw_evidence"] = raw_evidence
            if verified:
                item["verified"] = True
            return item

    # Create new record
    rec = ServiceRecord(
        target=clean_target,
        port=port,
        transport_protocol=transport,
        application_protocol=app_proto,
        service_id=service_id,
        raw_evidence=raw_evidence,
        confidence=confidence,
        timestamp=time.time(),
        coverage_state="unassessed",
        verified=verified,
        banner=banner,
    )
    rec_dict = rec.to_dict()
    inv.append(rec_dict)

    # Also sync into discovered_services for backwards-compatibility
    disc = getattr(state, "discovered_services", None)
    if disc is None:
        disc = []
        state.discovered_services = disc
    hint = f"{clean_target}:{port}"
    if hint not in disc:
        disc.append(hint)

    return rec_dict


def get_unassessed_services(state: Any) -> List[Dict[str, Any]]:
    """Return all services that have not yet been assessed."""
    inv = get_service_inventory(state)
    unassessed: List[Dict[str, Any]] = []
    for item in inv:
        st = item.get("coverage_state", "unassessed")
        if st in ("unassessed", "untested"):
            unassessed.append(item)
    return unassessed


def mark_service_transport_connected(state: Any, target: str, port: int, transport: str = "tcp") -> None:
    """Mark TCP transport connectivity as verified, without prematurely marking application assessed."""
    clean_target = str(target).strip().lower()
    transport = str(transport).strip().lower()
    port = int(port)
    service_id = f"{clean_target}:{port}/{transport}"

    inv = get_service_inventory(state)
    for item in inv:
        rec_id = item.get("service_id") or f"{item.get('target', item.get('host'))}:{item.get('port')}/{item.get('transport_protocol', 'tcp')}"
        if rec_id == service_id:
            item["transport_verified"] = True
            # If application protocol is unknown, promote provisionally to HTTP for web-compatible ports
            if item.get("application_protocol") in ("unknown", "", None):
                if port in (80, 443, 8000, 8080, 8443, 8820, 9020):
                    item["application_protocol"] = "http"
            return


def mark_service_assessed(state: Any, target: str, port: int, transport: str = "tcp", application_verified: bool = True) -> None:
    """Mark a service as having been assessed."""
    clean_target = str(target).strip().lower()
    transport = str(transport).strip().lower()
    port = int(port)
    service_id = f"{clean_target}:{port}/{transport}"

    inv = get_service_inventory(state)
    for item in inv:
        rec_id = item.get("service_id") or f"{item.get('target', item.get('host'))}:{item.get('port')}/{item.get('transport_protocol', 'tcp')}"
        if rec_id == service_id:
            if application_verified:
                item["coverage_state"] = "assessed"
                item["status"] = "assessed"
                item["application_verified"] = True
            else:
                item["transport_verified"] = True
            return


def has_unassessed_services(state: Any) -> bool:
    """True if one or more services remain unassessed."""
    return len(get_unassessed_services(state)) > 0


_NMAP_PORT_LINE_RE = re.compile(
    r"^(\d{1,5})/(tcp|udp)\s+open(?:\s+([^\s]+))?(?:\s+(.+))?$",
    re.MULTILINE | re.IGNORECASE,
)
_NMAP_DISCOVERY_RE = re.compile(
    r"Discovered open port (\d{1,5})/(tcp|udp) on ([\d.]+)",
    re.IGNORECASE,
)


def extract_services_from_scan(output: str, default_target: str = "") -> List[Dict[str, Any]]:
    """Deterministically parse port and service observations from nmap or scanner text."""
    if not output:
        return []

    services: List[Dict[str, Any]] = []
    target_host = (default_target or "").strip().lower()

    # Look for Nmap scan report for <host>
    host_match = re.search(r"Nmap scan report for (?:[^\s(]+ \()?([0-9a-zA-Z.-]+)\)?", output)
    if host_match:
        target_host = host_match.group(1).lower()

    if not target_host:
        target_host = "127.0.0.1"

    # Match port lines
    for m in _NMAP_PORT_LINE_RE.finditer(output):
        port = int(m.group(1))
        transport = m.group(2).lower()
        service_name = (m.group(3) or "unknown").lower()
        version_banner = (m.group(4) or "").strip()
        raw = m.group(0)

        services.append({
            "target": target_host,
            "port": port,
            "transport_protocol": transport,
            "application_protocol": service_name,
            "banner": version_banner,
            "raw_evidence": raw,
            "verified": bool(version_banner or service_name != "unknown"),
        })

    # Match discovered open port lines
    for m in _NMAP_DISCOVERY_RE.finditer(output):
        port = int(m.group(1))
        transport = m.group(2).lower()
        host = m.group(3).lower()
        if not any(s["port"] == port and s["target"] == host for s in services):
            services.append({
                "target": host,
                "port": port,
                "transport_protocol": transport,
                "application_protocol": "unknown",
                "banner": "",
                "raw_evidence": m.group(0),
                "verified": False,
            })

    return services


def next_service_assessment_step(state: Any) -> Optional[Any]:
    """Generate the next assessment step for an unassessed service."""
    unassessed = get_unassessed_services(state)
    if not unassessed:
        return None

    from app.nexus.models import MissionStep
    existing_cmds = {s.command for s in getattr(state, "steps", []) or [] if s.command}
    probed_urls = set(getattr(state, "probed_urls", []) or [])

    for svc in unassessed:
        target = svc.get("target") or svc.get("host") or getattr(state, "target", "") or "127.0.0.1"
        port = int(svc.get("port", 80))
        proto = (svc.get("application_protocol") or svc.get("protocol") or "unknown").lower()

        # Decide probe tool and command based on protocol
        if proto in ("http", "https") or port in (80, 443, 8000, 8080, 8443, 8820, 9020):
            scheme = "https" if proto == "https" or port in (443, 8443) else "http"
            url = f"{scheme}://{target}:{port}/"
            cmd = f"curl -s -i {url}"
            if cmd in existing_cmds or url in probed_urls:
                from app.nexus.work_item import get_eligible_work_items
                app_items = [
                    it for it in get_eligible_work_items(state)
                    if it.get("target") == target and int(it.get("port", 80)) == port and it.get("application_path") != "/"
                ]
                if not app_items:
                    mark_service_assessed(state, target, port)
                continue

            return MissionStep(
                id=0,
                description=f"network service assessment on {target}:{port}: / ({proto})",
                tool="curl",
                command=cmd,
                status="pending",
            )

        if proto in ("smb", "microsoft-ds", "netbios-ssn") or port in (139, 445):
            cmd = f"nmap -n -Pn -p {port} --script=smb-os-discovery,smb-enum-shares {target}"
            if cmd in existing_cmds:
                mark_service_assessed(state, target, port)
                continue
            return MissionStep(
                id=0,
                description=f"SMB share and OS discovery on {target}:{port}",
                tool="nmap",
                command=cmd,
                status="pending",
            )

        if proto in ("google-cast-http",) or port == 8008:
            cmd = f"curl -s http://{target}:8008/setup/eureka_info"
            if cmd in existing_cmds:
                mark_service_assessed(state, target, port)
                continue
            return MissionStep(
                id=0,
                description=f"Google Cast device setup interrogation on {target}:8008",
                tool="curl",
                command=cmd,
                status="pending",
            )

        if proto in ("google-cast-v2",) or port == 8009:
            cmd = f"openssl s_client -connect {target}:8009 </dev/null"
            if cmd in existing_cmds:
                mark_service_assessed(state, target, port)
                continue
            return MissionStep(
                id=0,
                description=f"Google Cast Protobuf TLS inspection on {target}:8009",
                tool="openssl",
                command=cmd,
                status="pending",
            )

        if proto == "snmp" or port in (161, 162):
            cmd = f"snmpwalk -v 2c -c public {target}:{port} system"
            if cmd in existing_cmds:
                mark_service_assessed(state, target, port)
                continue
            return MissionStep(
                id=0,
                description=f"SNMP system MIB enumeration on {target}:{port}",
                tool="snmpwalk",
                command=cmd,
                status="pending",
            )

        if proto == "rdp" or port == 3389:
            cmd = f"nmap -n -Pn -p 3389 --script=rdp-enum-encryption {target}"
            if cmd in existing_cmds:
                mark_service_assessed(state, target, port)
                continue
            return MissionStep(
                id=0,
                description=f"RDP encryption and security inspection on {target}:3389",
                tool="nmap",
                command=cmd,
                status="pending",
            )

        if proto == "mysql" or port == 3306:
            cmd = f"nmap -n -Pn -p 3306 --script=mysql-info {target}"
            if cmd in existing_cmds:
                mark_service_assessed(state, target, port)
                continue
            return MissionStep(
                id=0,
                description=f"MySQL version and auth banner inspection on {target}:3306",
                tool="nmap",
                command=cmd,
                status="pending",
            )

        if proto == "postgres" or port == 5432:
            cmd = f"nmap -n -Pn -p 5432 --script=pgsql-info {target}"
            if cmd in existing_cmds:
                mark_service_assessed(state, target, port)
                continue
            return MissionStep(
                id=0,
                description=f"PostgreSQL version and auth inspection on {target}:5432",
                tool="nmap",
                command=cmd,
                status="pending",
            )

        if proto == "redis" or port == 6379:
            cmd = f"nmap -n -Pn -p 6379 --script=redis-info {target}"
            if cmd in existing_cmds:
                mark_service_assessed(state, target, port)
                continue
            return MissionStep(
                id=0,
                description=f"Redis unauthenticated access and info inspection on {target}:6379",
                tool="nmap",
                command=cmd,
                status="pending",
            )

        if proto == "rsync" or port == 873:
            cmd = f"rsync --list-only rsync://{target}:{port}/"
            if cmd in existing_cmds:
                mark_service_assessed(state, target, port)
                continue
            return MissionStep(
                id=0,
                description=f"rsync module enumeration on {target}:{port}",
                tool="rsync",
                command=cmd,
                status="pending",
            )

        if proto == "ssh" or port == 22:
            cmd = f"ssh -o BatchMode=yes -o ConnectTimeout=5 {target} -p {port}"
            if cmd in existing_cmds:
                mark_service_assessed(state, target, port)
                continue
            return MissionStep(
                id=0,
                description=f"SSH banner and protocol inspection on {target}:{port}",
                tool="ssh",
                command=cmd,
                status="pending",
            )

        # Fallback generic TCP interaction probe
        cmd = f"nc -nv -w 3 {target} {port}"
        if cmd in existing_cmds:
            mark_service_transport_connected(state, target, port)
            # Promote to HTTP identification if port/protocol is HTTP-capable or unknown non-banner port
            _known_non_http = {21, 22, 23, 25, 53, 88, 110, 111, 135, 139, 143, 161, 162, 389, 445, 554, 636, 873, 993, 995, 1433, 1521, 1883, 2049, 2375, 3306, 3389, 5432, 6379, 8009, 9100, 27017}
            is_http_capable = (
                port in (80, 443, 8080, 8000, 3000, 5000, 8443, 8820, 8825, 9020)
                or proto in ("http", "https")
                or (proto == "unknown" and port not in _known_non_http)
            )
            if is_http_capable:
                url = f"http://{target}:{port}/"
                if url not in probed_urls and f"curl -s -i {url}" not in existing_cmds:
                    return MissionStep(
                        id=0,
                        description=f"HTTP application protocol identification on {target}:{port}",
                        tool="curl",
                        command=f"curl -s -i {url}",
                        status="pending",
                    )
            mark_service_assessed(state, target, port)
            continue
        return MissionStep(
            id=0,
            description=f"TCP service probe and banner capture on {target}:{port}",
            tool="tcp_interact",
            command=cmd,
            status="pending",
        )

    return None
