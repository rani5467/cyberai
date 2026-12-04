"""Target & Device Type Classifier for AegisCore.

Classifies network targets and mission goals into distinct operational device categories:
- NETWORK_INFRASTRUCTURE: Routers, Gateways, Managed Switches, Firewalls, Access Points
- IOT_EMBEDDED: Smart TV, Google Cast, IP Cameras, Smart Home, Printers, Embedded Appliances
- WINDOWS_HOST: Windows Workstations, Active Directory Domain Controllers, SMB/RDP servers
- LINUX_SERVER: Linux/Unix Servers, SSH/NFS/Rsync daemons, Docker hosts
- DATABASE_SERVICE: MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch, Oracle, MSSQL
- WEB_APPLICATION: Dedicated Web Apps, REST/GraphQL APIs, SPAs
- GENERAL_HOST: Unclassified host awaiting port and service discovery

Provides target-specific tool recommendations, prohibitions, and methodology directives
to prevent the agent from treating every device as a website.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlsplit


class TargetType(str, Enum):
    NETWORK_INFRASTRUCTURE = "network_infrastructure"
    IOT_EMBEDDED = "iot_embedded"
    WINDOWS_HOST = "windows_host"
    LINUX_SERVER = "linux_server"
    DATABASE_SERVICE = "database_service"
    WEB_APPLICATION = "web_application"
    GENERAL_HOST = "general_host"


@dataclass
class TargetClassification:
    target_type: TargetType
    device_category: str
    confidence: float
    detected_indicators: List[str]
    recommended_tools: List[str]
    prohibited_tools: List[str]
    methodology_prompt: str
    is_web_application: bool


# Keywords for explicit prompt identification
_ROUTER_KEYWORDS = {
    "router", "gateway", "switch", "firewall", "access point", "ap", "pfsense",
    "cisco", "mikrotik", "openwrt", "dd-wrt", "adsl", "vlan", "default gateway",
    "home router", "wlan router", "modem"
}

_IOT_KEYWORDS = {
    "tv", "google tv", "googletv", "smart tv", "smarttv", "android tv", "androidtv",
    "cast", "google cast", "chromecast", "camera", "ip camera", "webcam", "rtsp",
    "onvif", "printer", "smart plug", "iot", "sensor", "thermostat", "alexa",
    "echo", "smart home", "media player", "maxwell", "appliance", "embedded"
}

_WINDOWS_KEYWORDS = {
    "windows", "active directory", "domain controller", "domain-controller", "dc",
    "activedirectory", "smb", "cifs", "kerberos", "rdp", "winrm", "powershell",
    "exchange", "iis", "msrpc"
}

_LINUX_KEYWORDS = {
    "linux", "ubuntu", "debian", "centos", "rhel", "fedora", "unix", "nfs",
    "ssh server", "rsync", "docker", "nas", "synology", "qnap", "bsd"
}

_DATABASE_KEYWORDS = {
    "database", "db", "mysql", "mariadb", "postgres", "postgresql", "redis",
    "mongodb", "oracle", "mssql", "sql server", "elastic", "elasticsearch",
    "cassandra", "memcached"
}

_WEB_KEYWORDS = {
    "website", "web app", "web application", "webapp", "portal", "juice shop",
    "juiceshop", "rest api", "graphql", "swagger", "openapi", "frontend",
    "login page", "spa"
}


def _contains_any(text: str, keywords: Set[str]) -> bool:
    for kw in keywords:
        if re.search(r'\b' + re.escape(kw) + r'\b', text, re.I):
            return True
    return False


def _find_matching(text: str, keywords: Set[str]) -> List[str]:
    matches = []
    for kw in keywords:
        if re.search(r'\b' + re.escape(kw) + r'\b', text, re.I):
            matches.append(kw)
    return matches


def classify_target(
    goal: str = "",
    target: str = "",
    state: Optional[Any] = None,
) -> TargetClassification:
    """Classify the target into its operational device category using goal text,
    target string syntax, network daemon discoveries, and port inventory."""
    gl = (goal or "").lower()
    tgt = (target or "").lower().strip()
    indicators: List[str] = []

    # 1. URL scheme priority: explicit HTTP(S) URL
    if tgt.startswith(("http://", "https://")):
        # If bare http://host:port, check if port is an IoT/infra port
        try:
            port = urlsplit(tgt).port
            if port in (8008, 8009, 8443) and _contains_any(gl, _IOT_KEYWORDS):
                indicators.append(f"url_port_{port}_with_iot_goal")
                return _build_iot_classification(indicators)
        except Exception:
            pass
        if not _contains_any(gl, _IOT_KEYWORDS) and not _contains_any(gl, _ROUTER_KEYWORDS):
            indicators.append("explicit_http_url")
            return _build_web_classification(indicators)

    # 2. Check Service Inventory on state if available (open ports & banners)
    inv = getattr(state, "service_inventory", []) or []
    open_ports = set()
    banners = []
    for s in inv:
        if isinstance(s, dict):
            p = s.get("port")
            if p:
                open_ports.add(int(p))
            b = str(s.get("banner", "") or "").lower()
            if b:
                banners.append(b)

    # Check for Windows ports
    if open_ports.intersection({135, 139, 445, 3389, 88, 389, 5985, 5986}):
        indicators.append(f"windows_open_ports_{list(open_ports.intersection({135, 139, 445, 3389, 88, 389, 5985, 5986}))}")
        return _build_windows_classification(indicators)

    # Check for IoT / Smart TV ports
    if open_ports.intersection({8008, 8009, 554, 1883, 36245, 38205, 56789, 56790}):
        indicators.append(f"iot_open_ports_{list(open_ports.intersection({8008, 8009, 554, 1883, 36245, 38205, 56789, 56790}))}")
        return _build_iot_classification(indicators)

    # Check for Router / Infra ports
    if open_ports.intersection({161, 162, 1900, 5000}) or (53 in open_ports and any("dnsmasq" in b for b in banners)):
        indicators.append("infrastructure_ports_detected")
        return _build_network_infra_classification(indicators)

    # Check for Database ports
    if open_ports.intersection({1433, 1521, 3306, 5432, 6379, 27017, 9200}):
        indicators.append(f"database_ports_{list(open_ports.intersection({1433, 1521, 3306, 5432, 6379, 27017, 9200}))}")
        return _build_database_classification(indicators)

    # 3. Textual Cue Matching on Goal and Target Name
    full_text = f"{gl} {tgt}"

    # Match IoT / Smart TV cues
    if _contains_any(full_text, _IOT_KEYWORDS):
        matched = _find_matching(full_text, _IOT_KEYWORDS)
        indicators.append(f"iot_keywords_{matched[:3]}")
        return _build_iot_classification(indicators)

    # Match Router / Infrastructure cues
    is_gateway_ip = tgt.endswith(".1") or tgt.endswith(".254") or "192.168.1.1" in tgt or "192.168.100.1" in tgt or "10.0.0.1" in tgt
    if _contains_any(full_text, _ROUTER_KEYWORDS) or (is_gateway_ip and any(k in full_text for k in ("router", "gateway", "infra", "network", "firewall", "home router"))):
        matched = _find_matching(full_text, _ROUTER_KEYWORDS)
        indicators.append(f"router_keywords_{matched[:3]}")
        return _build_network_infra_classification(indicators)

    # Match Windows Host cues
    if _contains_any(full_text, _WINDOWS_KEYWORDS):
        matched = _find_matching(full_text, _WINDOWS_KEYWORDS)
        indicators.append(f"windows_keywords_{matched[:3]}")
        return _build_windows_classification(indicators)

    # Match Linux Server cues
    if _contains_any(full_text, _LINUX_KEYWORDS):
        matched = _find_matching(full_text, _LINUX_KEYWORDS)
        indicators.append(f"linux_keywords_{matched[:3]}")
        return _build_linux_classification(indicators)

    # Match Database cues
    if _contains_any(full_text, _DATABASE_KEYWORDS):
        matched = _find_matching(full_text, _DATABASE_KEYWORDS)
        indicators.append(f"database_keywords_{matched[:3]}")
        return _build_database_classification(indicators)

    # Match Web Application cues
    if (
        tgt.startswith(("http://", "https://"))
        or re.search(r":(?:80|443|3000|8000|8080)\b", tgt)
        or _contains_any(full_text, _WEB_KEYWORDS)
    ):
        indicators.append("web_application_cues")
        return _build_web_classification(indicators)

    # 4. Default: General Network Host (Do NOT assume website!)
    indicators.append("unclassified_network_host")
    return _build_general_host_classification(indicators)


# ── Builders ─────────────────────────────────────────────────────────────────

def _build_network_infra_classification(indicators: List[str]) -> TargetClassification:
    return TargetClassification(
        target_type=TargetType.NETWORK_INFRASTRUCTURE,
        device_category="Network Infrastructure (Router / Gateway / Switch / AP)",
        confidence=0.90,
        detected_indicators=indicators,
        recommended_tools=[
            "nmap", "ping", "arp-scan", "snmpwalk", "onesixtyone", "ssh", "curl", "openssl",
        ],
        prohibited_tools=[
            "ffuf", "dirsearch", "gobuster", "dirb", "sqlmap", "wpscan", "dalfox",
        ],
        methodology_prompt=(
            "\n\n--- TARGET TYPE: NETWORK INFRASTRUCTURE (ROUTER / GATEWAY / SWITCH) ---\n"
            "Methodology Directives:\n"
            "1. RECONNAISSANCE: Verify reachability and active interfaces (ping -c 2, arp-scan).\n"
            "2. SERVICE INVENTORY: Scan management and infrastructure ports (21, 22, 23, 53, 80, 161, 443, 1900, 5000) using nmap -sV --version-light.\n"
            "3. SNMP ENUMERATION: If port 161/udp is open, interrogate system MIBs using `snmpwalk -v 2c -c public <target> system`.\n"
            "4. UPNP / PORT-FORWARDING: Inspect NAT-PMP / UPnP port mappings affecting LAN/WAN isolation.\n"
            "5. ADMIN INTERFACE: Inspect exposed web/SSH admin portals for default banners and outdated firmware versions. Do NOT run directory fuzzers or brute-force unless authorized.\n"
        ),
        is_web_application=False,
    )


def _build_iot_classification(indicators: List[str]) -> TargetClassification:
    return TargetClassification(
        target_type=TargetType.IOT_EMBEDDED,
        device_category="IoT & Embedded Device (Smart TV / Google Cast / Media Appliance)",
        confidence=0.95,
        detected_indicators=indicators,
        recommended_tools=[
            "nmap", "ping", "curl", "openssl", "nc",
        ],
        prohibited_tools=[
            "ffuf", "dirsearch", "gobuster", "dirb", "feroxbuster", "wfuzz", "masscan",
            "sqlmap", "wpscan", "dalfox", "hydra", "browser_observe",
        ],
        methodology_prompt=(
            "\n\n--- TARGET TYPE: IOT & EMBEDDED DEVICE (SMART TV / MEDIA APPLIANCE) ---\n"
            "Methodology Directives:\n"
            "1. REACHABILITY & IDENTITY: Verify device presence without invasive probes (nmap -sn, ping -c 2).\n"
            "2. SAFE SERVICE SCAN: Perform bounded TCP port scan on specified device ports (-n -Pn -T4 --max-retries 1 --host-timeout 25s).\n"
            "3. APPLIANCE INTERROGATION:\n"
            "   - If Google Cast (8008): Safely query setup metadata via `curl -s http://<target>:8008/setup/eureka_info`.\n"
            "   - If Cast TLS (8009): Inspect TLS certificate via `openssl s_client -connect <target>:8009 </dev/null`. Do NOT treat as HTTP web app.\n"
            "   - If UPnP (1900): Fetch XML description via `curl -s http://<target>:<port>/description.xml`.\n"
            "   - If Remote Control (8443): Inspect TLS certificate and cipher negotiation via `openssl s_client -connect <target>:8443 </dev/null`.\n"
            "4. INTERNET EXPOSURE: Verify whether any local IoT listener is forwarded or accessible from public WAN.\n"
            "5. PROHIBITION: Do NOT run directory fuzzers (ffuf, dirsearch), web crawlers, or injection tools against embedded devices.\n"
        ),
        is_web_application=False,
    )


def _build_windows_classification(indicators: List[str]) -> TargetClassification:
    return TargetClassification(
        target_type=TargetType.WINDOWS_HOST,
        device_category="Windows Host / Active Directory Server",
        confidence=0.92,
        detected_indicators=indicators,
        recommended_tools=[
            "nmap", "smbmap", "smbclient", "netexec", "crackmapexec", "enum4linux", "rpcclient", "ping",
        ],
        prohibited_tools=[
            "ffuf", "dirsearch", "wpscan", "sqlmap", "local_http_fetch",
        ],
        methodology_prompt=(
            "\n\n--- TARGET TYPE: WINDOWS HOST / ACTIVE DIRECTORY ---\n"
            "Methodology Directives:\n"
            "1. SERVICE DISCOVERY: Scan Windows core service ports (135, 139, 445, 3389, 88, 389, 5985) using `nmap -sV -p 135,139,445,3389 --script=smb-os-discovery <target>`.\n"
            "2. SMB & SHARE ENUMERATION: Check for null sessions and list readable shares using `smbmap -H <target>` or `smbclient -N -L //<target>`.\n"
            "3. RPC & DOMAIN QUERY: Query domain users, groups, and password policies via `rpcclient -U '' -N <target>`.\n"
            "4. RDP SECURITY CHECK: Inspect RDP encryption levels and NLA enforcement with `nmap -p 3389 --script=rdp-enum-encryption <target>`.\n"
            "5. PROHIBITION: Do NOT send HTTP web requests to port 445 or 3389.\n"
        ),
        is_web_application=False,
    )


def _build_linux_classification(indicators: List[str]) -> TargetClassification:
    return TargetClassification(
        target_type=TargetType.LINUX_SERVER,
        device_category="Linux / Unix Server & Infrastructure",
        confidence=0.88,
        detected_indicators=indicators,
        recommended_tools=[
            "nmap", "ssh", "showmount", "rsync", "nc", "ping",
        ],
        prohibited_tools=[
            "wpscan", "sqlmap",
        ],
        methodology_prompt=(
            "\n\n--- TARGET TYPE: LINUX / UNIX SERVER & DAEMONS ---\n"
            "Methodology Directives:\n"
            "1. DAEMON SCAN: Identify listening server services using `nmap -n -Pn -sV -p 21,22,25,111,873,2049,2375 <target>`.\n"
            "2. SSH INSPECTION: Inspect SSH banner, protocol version, and key exchange algorithms.\n"
            "3. EXPORTED STORAGE: If NFS (111/2049) is open, query exported shares via `showmount -e <target>`. If Rsync (873) is open, enumerate modules via `rsync --list-only rsync://<target>/`.\n"
            "4. AUTHENTICATION & ACCESS: Test anonymous FTP access if port 21 is open.\n"
        ),
        is_web_application=False,
    )


def _build_database_classification(indicators: List[str]) -> TargetClassification:
    return TargetClassification(
        target_type=TargetType.DATABASE_SERVICE,
        device_category="Database & Datastore Service",
        confidence=0.90,
        detected_indicators=indicators,
        recommended_tools=[
            "nmap", "nc", "curl", "ping",
        ],
        prohibited_tools=[
            "ffuf", "dirsearch", "gobuster", "wpscan",
        ],
        methodology_prompt=(
            "\n\n--- TARGET TYPE: DATABASE & DATASTORE SERVICE ---\n"
            "Methodology Directives:\n"
            "1. SERVICE VERIFICATION: Confirm database listener port reachability and banner version (nmap --script=<db>-info).\n"
            "2. UNAUTHENTICATED ACCESS: Probe for unauthenticated access or default empty credentials (common in Redis, MongoDB, Elasticsearch).\n"
            "3. TLS / NETWORK BINDING: Verify if service enforces TLS and whether listener is bound to external interface.\n"
        ),
        is_web_application=False,
    )


def _build_web_classification(indicators: List[str]) -> TargetClassification:
    return TargetClassification(
        target_type=TargetType.WEB_APPLICATION,
        device_category="Web Application & APIs",
        confidence=0.90,
        detected_indicators=indicators,
        recommended_tools=[
            "curl", "whatweb", "browser_observe", "nmap", "nuclei", "ffuf",
        ],
        prohibited_tools=[
            "smbmap", "enum4linux",
        ],
        methodology_prompt=(
            "\n\n--- TARGET TYPE: WEB APPLICATION & APIS ---\n"
            "Methodology Directives:\n"
            "1. REACHABILITY: Verify HTTP status and headers using `curl -s -i <url>`.\n"
            "2. APPLICATION IDENTIFICATION: Detect framework, SPA signals, and API routes using `whatweb` and `curl -s <url>`.\n"
            "3. APPLICATION DISCOVERY: Probe for OpenAPI / Swagger specs, JavaScript bundles, robots.txt, and sitemaps.\n"
            "4. AUTH & FORMS: Identify login portals, authentication endpoints, and testable inputs.\n"
        ),
        is_web_application=True,
    )


def _build_general_host_classification(indicators: List[str]) -> TargetClassification:
    return TargetClassification(
        target_type=TargetType.GENERAL_HOST,
        device_category="Network Host (Awaiting Service Discovery)",
        confidence=0.60,
        detected_indicators=indicators,
        recommended_tools=[
            "nmap", "ping", "arp-scan", "curl", "nc",
        ],
        prohibited_tools=[
            "wpscan",
        ],
        methodology_prompt=(
            "\n\n--- TARGET TYPE: GENERAL NETWORK HOST ---\n"
            "Methodology Directives:\n"
            "1. HOST DISCOVERY: Verify reachability using ping or arp-scan.\n"
            "2. PORT SWEEP: Identify open TCP/UDP ports and service banners using `nmap -n -Pn -sV --version-light <target>`.\n"
            "3. ADAPTIVE PIVOT: Once open ports are identified, pivot specifically to the detected protocol (SSH, SMB, SNMP, HTTP, Cast) without assuming the host is a website.\n"
        ),
        is_web_application=False,
    )
