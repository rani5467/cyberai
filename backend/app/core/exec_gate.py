"""Central Execution Gate (P1-A).

Policy model:  authorization = f(actor, tool, argv, target, risk)

Pipeline:
    ExecRequest            — declarative request (argv list, never a shell string)
        ↓ validate()       — typed per-tool schemas; every argument validated;
                             dangerous option combinations rejected; paths/URLs
                             routed through SafePath / SSRF policy
    ValidatedExecRequest   — frozen, normalized, risk-classified
        ↓ HITL             — risk classes > SAFE_READ require human approval
                             (AI-chosen commands always require approval)
        ↓ execute          — argv-based launcher (no shell interpretation)
        ↓ audit            — structured event (no secrets)

Low-level functions such as :func:`app.services.subprocess_runner.run_subprocess`
must NOT be reached with unvalidated argv — they are invoked exclusively
through the executor below.
"""
from __future__ import annotations

import os
import json
import re as _re
import shlex
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from app.core import config


class RiskClass(str, Enum):
    SAFE_READ = "SAFE_READ"          # read-only, no external interaction
    NETWORK = "NETWORK"              # contacts remote hosts
    CODE_EXECUTION = "CODE_EXECUTION"  # interpreter/remote exec capability
    FILE_WRITE = "FILE_WRITE"        # writes to the filesystem
    PRIVILEGED = "PRIVILEGED"        # privilege escalation surface
    DESTRUCTIVE = "DESTRUCTIVE"      # irreversible filesystem/system change


class GateDenied(Exception):
    """Raised when the gate rejects an execution request."""


class RiskClassError(GateDenied):
    """Raised when a risk class cannot be determined (fail closed)."""


# ── Value rules ───────────────────────────────────────────────────────────────

_PLAIN_RE = r"^[\w.,:@/+=~%*?\[\]-]{1,256}$"
_URL_RE = r"^https?://[\w.,:@/+=~%*?\[\]&!$()#\-]{1,2048}$"


def _plain(value: str) -> bool:
    import re
    return bool(re.match(_PLAIN_RE, value))


def _is_url(value: str) -> bool:
    import re
    return bool(re.match(_URL_RE, value))


def _is_url_or_hostport(value: str) -> bool:
    """A URL or a bare host[:port] (nikto/whatweb style targets)."""
    if value.startswith(("http://", "https://")):
        return _is_url(value)
    return bool(_plain(value)) and "/" not in value and "@" not in value


def _is_host(value: str) -> bool:
    return bool(_plain(value)) and "/" not in value and "@" not in value


def _is_ssh_target(value: str) -> bool:
    """An ssh destination: [user@]host (no port, no path)."""
    import re
    if not re.match(r"^[\w.-]+(@[\w.-]+)?$", value):
        return False
    return value.count("@") <= 1


def _is_port(value: str) -> bool:
    return value.isdigit() and 1 <= int(value) <= 65535


def _is_payload_name(value: str) -> bool:
    import re
    return bool(re.match(r"^[a-z0-9_]+(/[a-z0-9_]+)*$", value))


def _is_flag_value(value: str) -> bool:
    """Free text used as a flag payload (e.g. wordlist flag strings)."""
    return len(value) <= 256 and ";" not in value and "|" not in value and "\n" not in value


def _is_word_or_path(value: str) -> bool:
    return _plain(value)


@dataclass(frozen=True)
class ValueRule:
    kind: str  # plain | url | host | payload | flagtext | path || url(ssrf) etc.
    safe_kind: Optional[str] = None  # when set: route value through SafePath ("read"/"write") or url_policy ("url")

    def check(self, value: str,
              target_scope: Optional["TargetScope"] = None) -> Optional[str]:
        if self.kind == "plain":
            if not _plain(value):
                return f"value not plain: {value[:40]!r}"
        elif self.kind == "url":
            if self.safe_kind == "mission_url":
                # P1-D: tool URLs are clamped to the mission target scope
                # (same-host/scope rule as browser_observe). Full internet
                # SSRF validation is NOT applied — mission targets are
                # routinely loopback/RFC1918 — scope membership IS the policy.
                if not _is_url(value):
                    return f"value not a URL: {value[:40]!r}"
                from urllib.parse import urlsplit
                try:
                    h = (urlsplit(value).hostname or "").lower().rstrip(".")
                except ValueError:
                    return f"malformed URL: {value[:40]!r}"
                if not h:
                    return f"URL has no host: {value[:40]!r}"
                if target_scope is None:
                    return "no mission scope available for URL authorization"
                if not target_scope.contains(h):
                    return (f"URL host {h!r} is outside the mission "
                            f"target scope")
                return None
            if not _is_url(value):
                return f"value not a URL: {value[:40]!r}"
            if self.safe_kind == "url":
                from app.core.url_policy import validate_url, SSRFError
                try:
                    _allow_loop = (
                        target_scope is not None and (
                            target_scope.contains("127.0.0.1") or
                            target_scope.contains("localhost") or
                            any("127." in str(h) or "localhost" in str(h) for h in getattr(target_scope, "hosts", []))
                        )
                    )
                    try:
                        validate_url(value, allow_loopback=_allow_loop)
                    except TypeError:
                        validate_url(value)
                except SSRFError as e:
                    return f"URL policy: {e}"

        elif self.kind == "urlhost":
            if not _is_url_or_hostport(value):
                return f"value not a URL or host:port: {value[:40]!r}"
            if self.safe_kind == "mission_url":
                # P1-D: bare host[:port] forms get the same scope clamp.
                v = value
                if "://" in v:
                    from urllib.parse import urlsplit
                    v = urlsplit(v).netloc.rsplit("@", 1)[-1]
                v = v.split("/", 1)[0].rsplit(":", 1)[0]
                if target_scope is None:
                    return "no mission scope available for host authorization"
                if not target_scope.contains(v.lower()):
                    return (f"host {v!r} is outside the mission target scope")
        elif self.kind == "host":
            # P17: models consistently write the mission target with its
            # scheme ("http://127.0.0.1:3000"); tolerate a URL-shaped host by
            # extracting the netloc — the value must STILL be a bare host.
            v = value
            if "://" in v:
                from urllib.parse import urlsplit
                v = urlsplit(v).netloc or v
            if not _is_host(v):
                return f"value not a host: {value[:40]!r}"
        elif self.kind == "sshhost":
            if not _is_ssh_target(value):
                return f"value not an ssh destination ([user@]host): {value[:40]!r}"
        elif self.kind == "port":
            if not _is_port(value):
                return f"value not a valid port: {value[:40]!r}"
        elif self.kind == "payload":
            if not _is_payload_name(value):
                return f"value not a payload name: {value[:40]!r}"
        elif self.kind == "flagtext":
            if not _is_flag_value(value):
                return f"value contains shell syntax: {value[:40]!r}"
        elif self.kind == "path":
            if self.safe_kind:
                from app.core.paths import check_operation, SafePathError
                try:
                    check_operation(value, self.safe_kind)
                except SafePathError as e:
                    return f"SafePath: {e}"
            elif not _is_word_or_path(value):
                return f"value not a path: {value[:40]!r}"
        elif self.kind == "steps_json":
            import json
            try:
                parsed = json.loads(value)
                if not isinstance(parsed, list) or not parsed:
                    return "steps must be a non-empty JSON array"
                if len(parsed) > 20:
                    return "steps array exceeds max 20"
            except Exception as e:
                return f"invalid steps JSON: {e}"
            return None
        elif self.kind in ("tcp_data", "http_data"):
            if len(value) > 65536:
                return "data exceeds max 64KB"
            return None
        else:
            return f"unknown value rule {self.kind!r}"
        return None


@dataclass(frozen=True)
class FlagSpec:
    takes_value: bool = False
    value_rule: Optional[ValueRule] = None


@dataclass(frozen=True)
class ToolSpec:
    risk: RiskClass
    flags: Dict[str, FlagSpec] = field(default_factory=dict)
    positional: Tuple[ValueRule, ...] = ()
    max_positional: int = 0
    forbid_combos: Tuple[Tuple[str, ...], ...] = ()
    min_args: int = 1
    allow_unknown_args: bool = False  # generic tools: moderate validation only


def _flags(*names, takes_value: bool = False, kind: str = "flagtext",
           safe_kind: Optional[str] = None):
    return {n: FlagSpec(takes_value=takes_value,
                        value_rule=ValueRule(kind, safe_kind=safe_kind)) for n in names}


_URL_ARG = ValueRule("url", safe_kind="url")
_URL_RAW = ValueRule("url")
# P1-D: tool URLs clamped to the mission target scope (same-host rule).
_MISSION_URL_ARG = ValueRule("url", safe_kind="mission_url")
_MISSION_URLHOST_ARG = ValueRule("urlhost", safe_kind="mission_url")
_HOST_ARG = ValueRule("host")
_SSH_TARGET_ARG = ValueRule("sshhost")
_PLAIN_ARG = ValueRule("plain")
_PAYLOAD_ARG = ValueRule("payload")
_FLAGTEXT_ARG = ValueRule("flagtext")
_PATH_READ_ARG = ValueRule("path", safe_kind="read")
_PATH_WRITE_ARG = ValueRule("path", safe_kind="write")
_PATH_SEARCH_ARG = ValueRule("path", safe_kind="search")
_PATH_DELETE_ARG = ValueRule("path", safe_kind="delete")
_NMAP_SCRIPT_ARG = ValueRule("plain")  # tightened in validate_exec_request below
_PORT_ARG = ValueRule("port")
_STEPS_JSON_ARG = ValueRule("steps_json")
_TCP_DATA_ARG = ValueRule("tcp_data")
_HTTP_DATA_ARG = ValueRule("http_data")


# ── Tool specifications ───────────────────────────────────────────────────────

TOOL_SPECS: Dict[str, ToolSpec] = {
    # ==== network scanners (HITL: NETWORK) ====
    "nmap": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={**_flags("-sV", "-sU", "-sS", "-sT", "-sC", "-sn", "-A", "-O", "-Pn", "-n",
                        "-p", "-p-", "-T", "--open", "-v",
                        "-f", "-e", "-F", "-sF", "-sX", "-sA", "-T4", "-T2",
                        "--badsum"),
               "--source-port": FlagSpec(takes_value=True),
               "-g": FlagSpec(takes_value=True),
               "-mtu": FlagSpec(takes_value=True),
               "-D": FlagSpec(takes_value=True),
               "-oX": FlagSpec(takes_value=True),
               "-oN": FlagSpec(takes_value=True),
               "-oG": FlagSpec(takes_value=True),
               "--top-ports": FlagSpec(takes_value=True),
               "--min-rate": FlagSpec(takes_value=True),
               "--script": FlagSpec(takes_value=True, value_rule=_NMAP_SCRIPT_ARG),
               "--script-args": FlagSpec(takes_value=True, value_rule=ValueRule("flagtext")),
               "-iL": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG)},
        positional=(_HOST_ARG,),
        max_positional=1,
        min_args=1,
    ),
    "masscan": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={**_flags("-p", "--rate", "-T", "--ports", "--exclude", "--interface"),
               "-oL": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG),
               "-oJ": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG)},
        positional=(_HOST_ARG,),
        max_positional=1,
    ),
    "sqlmap": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={**_flags("--batch", "--level", "--risk", "--random-agent", "--tables",
                        "--dbs", "--dump", "--current-db", "--threads", "--timeout",
                        "--retries", "--headers", "--cookie", "--dbms", "-p", "--string"),
               "-u": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG),
               "--os-shell": FlagSpec(), "--os-pwn": FlagSpec(), "--os-smbrelay": FlagSpec(),
               "--file-read": FlagSpec(takes_value=True), "--file-write": FlagSpec(takes_value=True),
               "--file-dest": FlagSpec(takes_value=True),
               "--sql-shell": FlagSpec(), "--eval": FlagSpec(takes_value=True)},
        max_positional=0,
    ),
    "gobuster": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("dir", "dns", "vhost", "fuzz", "-k", "-e", "--no-error", "--wildcard"),
               "-u": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG),
               "-w": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG),
               "-t": FlagSpec(takes_value=True),
               "-b": FlagSpec(takes_value=True),
               "-s": FlagSpec(takes_value=True),
               "-x": FlagSpec(takes_value=True),
               "-H": FlagSpec(takes_value=True),
               "--timeout": FlagSpec(takes_value=True)},
        max_positional=1),
    "ffuf": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-t", "-mc", "-fc", "-H", "-x", "-X", "-r", "-k", "-fs", "-fw"),
               "-u": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG),
               "-w": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG)},
        max_positional=0),
    "nikto": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-Tuning", "-maxtime", "-nointeractive", "-o", "-Format", "-ssl"),
               "-h": FlagSpec(takes_value=True, value_rule=_MISSION_URLHOST_ARG)},
        positional=(_MISSION_URLHOST_ARG,),
        max_positional=1),
    "whatweb": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-a", "-v", "--log-json"), "-h": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG)},
        positional=(_MISSION_URLHOST_ARG,),
        max_positional=1),
    "wpscan": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("--enumerate", "--force", "--random-user-agent", "--plugins-detection"),
               "--url": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG),
               "--api-token": FlagSpec(takes_value=True)},
        max_positional=1),
    "hydra": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-l", "-L", "-p", "-P", "-s", "-t", "-f", "-w", "-m", "-e", "-o",
                        "-u", "-S"),
               "-l": FlagSpec(takes_value=True), "-P": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG)},
        max_positional=2),
    "searchsploit": ToolSpec(risk=RiskClass.SAFE_READ,
        flags={**_flags("--json", "-w", "-t", "-m", "-p", "-e", "--colour"),
               "--exclude": FlagSpec(takes_value=True)},
        max_positional=8),
    "nuclei": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-t", "-tags", "-severity", "-rate", "-silent", "-o", "-json"),
               "-u": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG),
               "-l": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG)},
        positional=(_MISSION_URL_ARG,),
        max_positional=1),
    "dalfox": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("--pipe", "--format", "--silence", "--proxy"), },
        positional=(_MISSION_URL_ARG,),
        max_positional=1),
    "wfuzz": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-z", "-t", "--hc", "--hl", "--hh"),
               "-w": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG),
               "-u": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG)},
        max_positional=1),
    "dirb": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-r", "-z", "-S", "-w", "-b", "-i"),
               "-u": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG),
               "-w": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG),
               "-a": FlagSpec(takes_value=True),
               "-c": FlagSpec(takes_value=True),
               "-H": FlagSpec(takes_value=True)},
        positional=(_MISSION_URL_ARG, _PATH_READ_ARG), max_positional=2),
    "dirbuster": ToolSpec(risk=RiskClass.NETWORK,
        positional=(_MISSION_URLHOST_ARG,), max_positional=1),
    "feroxbuster": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-t", "-k", "-x", "-o"), "-u": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG),
               "-w": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG)},
        max_positional=1),
    "httpx": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-sc", "-title", "-json", "-td", "-silent", "-timeout", "-threads"),
               "-u": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG),
               "-l": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG)},
        max_positional=1),
    "dirsearch": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-t", "-e", "-x", "--timeout", "-w"),
               "-u": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG),
               "-w": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG)},
        max_positional=1),
    "katana": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-d", "-jc", "-kf", "-silent", "-timeout"),
               "-u": FlagSpec(takes_value=True, value_rule=_MISSION_URL_ARG)},
        max_positional=1),
    "rustscan": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("--ulimit", "--range"), "-a": FlagSpec(takes_value=True, value_rule=_HOST_ARG),
               "-p": FlagSpec(takes_value=True)},
        max_positional=1),
    "whois": ToolSpec(risk=RiskClass.SAFE_READ, positional=(_HOST_ARG,), max_positional=1),
    "dig": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("+short", "+noall", "+answer", "+trace", "@")}, max_positional=2),
    "host": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=1),
    "nslookup": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=1),
    "dnsenum": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("--dnsserver", "-w")}, max_positional=1),
    "dnsrecon": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-d", "-t", "-w", "-j")}, max_positional=1),
    "enum4linux": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-a", "-u", "-p", "-U", "-S", "-G")}, max_positional=1),
    "fierce": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("--dns-servers", "--connect")}, max_positional=1),
    "theHarvester": ToolSpec(risk=RiskClass.SAFE_READ,
        flags={**_flags("-b", "-s", "-n", "-c", "-f", "-l"),
               "-d": FlagSpec(takes_value=True, value_rule=_HOST_ARG)},
        max_positional=0),
    "theharvester": ToolSpec(risk=RiskClass.SAFE_READ,
        flags={**_flags("-b", "-s", "-n", "-c", "-f", "-l"),
               "-d": FlagSpec(takes_value=True, value_rule=_HOST_ARG)},
        max_positional=0),
    "subfinder": ToolSpec(risk=RiskClass.SAFE_READ,
        flags={**_flags("-silent", "-all", "-recursive", "-v", "-version", "-ls"),
               "-d": FlagSpec(takes_value=True, value_rule=_HOST_ARG),
               "-t": FlagSpec(takes_value=True),
               "-timeout": FlagSpec(takes_value=True),
               "-o": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG)},
        max_positional=0),
    "assetfinder": ToolSpec(risk=RiskClass.SAFE_READ,
        flags={**_flags("--subs-only")},
        positional=(_HOST_ARG,),
        max_positional=1),
    "amass": ToolSpec(risk=RiskClass.SAFE_READ,
        flags={**_flags("enum", "-passive", "-active", "-v", "-silent"),
               "-d": FlagSpec(takes_value=True, value_rule=_HOST_ARG),
               "-timeout": FlagSpec(takes_value=True),
               "-o": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG)},
        max_positional=1),
    "sublist3r": ToolSpec(risk=RiskClass.SAFE_READ,
        flags={**_flags("-v"),
               "-d": FlagSpec(takes_value=True, value_rule=_HOST_ARG),
               "-b": FlagSpec(takes_value=True),
               "-p": FlagSpec(takes_value=True),
               "-t": FlagSpec(takes_value=True),
               "-e": FlagSpec(takes_value=True),
               "-o": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG)},
        max_positional=0),
    "sherlock": ToolSpec(risk=RiskClass.SAFE_READ,
        flags={**_flags("--print-found", "--print-all", "--no-color", "--csv", "--xlsx", "--nsfw", "--local"),
               "--timeout": FlagSpec(takes_value=True),
               "--site": FlagSpec(takes_value=True),
               "--json": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG),
               "--output": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG),
               "-o": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG)},
        positional=(_PLAIN_ARG,),
        max_positional=5),
    "wafw00f": ToolSpec(risk=RiskClass.SAFE_READ,
        flags={**_flags("-a", "-v", "-r", "-noredirect", "-findall"),
               "-t": FlagSpec(takes_value=True),
               "-o": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG),
               "-f": FlagSpec(takes_value=True)},
        positional=(_MISSION_URL_ARG,),
        max_positional=1),
    "trufflehog": ToolSpec(risk=RiskClass.SAFE_READ,
        flags={**_flags("git", "github", "filesystem", "directory", "--json", "--only-valid", "--fail"),
               "--include-paths": FlagSpec(takes_value=True),
               "--exclude-paths": FlagSpec(takes_value=True)},
        positional=(_PLAIN_ARG,),
        max_positional=2),
    "recon-ng": ToolSpec(risk=RiskClass.NETWORK, max_positional=1),
    "ping": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-c", "-i", "-W", "-t")}, positional=(_HOST_ARG,), max_positional=1),
    "traceroute": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-T", "-U", "-p", "-n")}, positional=(_HOST_ARG,), max_positional=1),
    "arp-scan": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-I", "--localnet", "-l", "-g")}, max_positional=1),
    "netdiscover": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-r", "-i", "-p", "-P")}, max_positional=1),

    # ==== HTTP clients (writes go through SafePath; --config/-i rejected) ====
    "curl": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={**_flags("-s", "-L", "-k", "-i", "-I", "--head", "-A", "-m", "--max-time", "--connect-timeout",
                        "-H", "-X", "-d", "--data", "--data-urlencode", "-b", "-c", "--max-redirs",
                        "-F", "--form", "-u", "-e", "-D", "--dump-header", "-g", "-G", "-v", "--compressed",
                        "-w", "--write-out", "-0"),
               "-o": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG),
               "-O": FlagSpec(),
               "-T": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG),
               "-d": FlagSpec(takes_value=True, value_rule=_PLAIN_ARG),
               "--data": FlagSpec(takes_value=True, value_rule=_PLAIN_ARG),
               "--upload-file": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG),
               "--config": FlagSpec(takes_value=True),       # arbitrary file read — reject
               "--data-binary": FlagSpec(takes_value=True),  # @file reads — handled below
               "--cacert": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG),
               "--cert": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG),
               "--key": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG)},
        forbid_combos=(("--config",),),

        positional=(_URL_ARG,),
        max_positional=1,
    ),
    "wget": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={**_flags("-q", "-P", "--timeout", "-T", "-S", "--header", "--no-check-certificate",
                        "-E", "-r", "-l", "--wait", "--user", "--password"),
               "-O": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG),
               "-i": FlagSpec(takes_value=True),              # URL list file — reject
               "--post-file": FlagSpec(takes_value=True)},    # file read — reject
        forbid_combos=(("-i",), ("--post-file",)),
        positional=(_URL_ARG,),
        max_positional=1,
    ),

    # ==== remote access (CODE EXECUTION / tunneling rejected) ====
    "ssh": ToolSpec(
        risk=RiskClass.CODE_EXECUTION,
        flags={**_flags("-v", "-q", "-tt", "-f", "-N", "-n", "-A", "-X"),
               "-p": FlagSpec(takes_value=True, value_rule=ValueRule("port")),
               "-o": FlagSpec(takes_value=True, value_rule=ValueRule("plain")),
               "-i": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG),
               "-L": FlagSpec(takes_value=True, value_rule=_HOST_ARG),
               "-R": FlagSpec(takes_value=True, value_rule=_HOST_ARG),
               "-D": FlagSpec(takes_value=True, value_rule=_HOST_ARG),
               "-W": FlagSpec(takes_value=True, value_rule=_HOST_ARG)},
        forbid_combos=(("-L",), ("-R",), ("-D",), ("-W",), ("-i",)),
        max_positional=30,
        positional=(_SSH_TARGET_ARG,),
    ),
    "sshpass": ToolSpec(
        risk=RiskClass.CODE_EXECUTION,
        flags={**_flags("-p", "-f", "-d", "-e", "-P"),
               "-p": FlagSpec(takes_value=True)},
        max_positional=12,
        allow_unknown_args=True,
    ),
    "ssh-keygen": ToolSpec(risk=RiskClass.FILE_WRITE,
        flags={**_flags("-t", "-b", "-N", "-C", "-q", "-f", "-y", "-P", "-e")},
        max_positional=1),
    "openssl": ToolSpec(risk=RiskClass.FILE_WRITE,
        flags={**_flags("-in", "-out", "-inform", "-outform", "-pubout", "-noout", "-text", "-newkey"),
               "req": FlagSpec(takes_value=False), "x509": FlagSpec(takes_value=False),
               "s_client": FlagSpec(takes_value=False), "genrsa": FlagSpec(takes_value=False),
               "s_server": FlagSpec(takes_value=False),
               "-connect": FlagSpec(takes_value=True, value_rule=_HOST_ARG)},
        max_positional=1),
    "ncat": ToolSpec(
        risk=RiskClass.PRIVILEGED,
        flags={**_flags("-4", "-6", "-v", "-u", "-w", "-p", "--no-shutdown", "-k",
                        "--ssl", "--ssl-cert", "--ssl-key", "-C", "-h"),
               "-l": FlagSpec(takes_value=False),
               "-e": FlagSpec(takes_value=True), "--exec": FlagSpec(takes_value=True),
               "--sh-exec": FlagSpec(takes_value=True), "--lua-exec": FlagSpec(takes_value=True),
               "-c": FlagSpec(takes_value=True)},
        forbid_combos=(("-e",), ("--exec",), ("--sh-exec",), ("--lua-exec",), ("-c",)),
        max_positional=2,
    ),
    "nc": ToolSpec(
        risk=RiskClass.PRIVILEGED,
        flags={**_flags("-4", "-6", "-v", "-u", "-w", "-p", "-z", "-q"),
               "-l": FlagSpec(takes_value=False),
               "-e": FlagSpec(takes_value=True), "-c": FlagSpec(takes_value=True)},
        forbid_combos=(("-e",), ("-c",)),
        max_positional=2,
    ),
    "socat": ToolSpec(
        risk=RiskClass.PRIVILEGED,
        flags={**_flags("-v", "-d", "-d", "-d", "-t", "-T", "-u", "-U", "-lp", "-s"),
               "-e": FlagSpec(takes_value=True)},
        max_positional=2,
    ),
    "proxychains": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-q", "-f")},
        max_positional=6),

    # ==== file operations (SafePath + risk classes) ====
    "find": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={**{n: FlagSpec(takes_value=True)
                  for n in ("-name", "-iname", "-type", "-size", "-mtime", "-newer",
                            "-printf", "-maxdepth", "-mindepth", "-path", "-perm",
                            "-user", "-group")},
               "-print": FlagSpec(),
               "-exec": FlagSpec(takes_value=True), "-execdir": FlagSpec(takes_value=True),
               "-ok": FlagSpec(takes_value=True), "-delete": FlagSpec()},
        forbid_combos=(("-exec",), ("-execdir",), ("-ok",), ("-delete",)),
        positional=(_PATH_SEARCH_ARG,),
        max_positional=1,
    ),
    "ls": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-l", "-a", "-la", "-h", "-t", "-r", "-R")}, max_positional=2),
    "cat": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-n", "-b", "-A", "-v", "-E")}, max_positional=3),
    "grep": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-i", "-v", "-r", "-l", "-n", "-c", "-E", "-o", "-h", "-m", "-A", "-B", "-F")}, max_positional=3),
    "head": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-n", "-c")}, max_positional=1),
    "tail": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-n", "-f", "-c", "-F")}, max_positional=1),
    "strings": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-n", "-a", "-t", "-e")}, max_positional=2),
    "file": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-b", "-i", "-k")}, max_positional=2),
    "base64": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-d", "-w", "-i")}, max_positional=1),
    "md5sum": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=2),
    "sha1sum": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=2),
    "sha256sum": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=2),
    "xxd": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-p", "-r", "-l", "-s", "-c", "-g")}, max_positional=2),
    "hexdump": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-C", "-n", "-s", "-v")}, max_positional=2),
    "od": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-c", "-x", "-A", "-t", "-v")}, max_positional=2),
    "sort": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-n", "-r", "-u", "-t", "-k")}, max_positional=1),
    "uniq": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-c", "-d", "-u", "-i")}, max_positional=1),
    "wc": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-l", "-w", "-c", "-m")}, max_positional=1),
    "cut": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-d", "-f", "-c", "-s")}, max_positional=1),
    "tr": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-d", "-s", "-c", "-t")}, max_positional=2),
    "echo": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-n", "-e", "-E")}, max_positional=4),
    "printf": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=4),
    "sort_used": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=1),
    "xargs": ToolSpec(risk=RiskClass.PRIVILEGED, flags={**_flags("-d", "-I", "-n", "-0", "-P", "-t")}, max_positional=4),
    # P1-A: awk/sed remain SAFE_READ for benign parsing; execution/write
    # constructs are denied by _check_awk_program_text/_check_sed_program_text.
    "awk": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={"-F": FlagSpec(takes_value=True, value_rule=_PLAIN_ARG),
               "-v": FlagSpec(takes_value=True, value_rule=_FLAGTEXT_ARG),
               "--posix": FlagSpec(takes_value=False),
               "-g": FlagSpec(takes_value=False)},
        max_positional=2),
    "sed": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={**_flags("-n", "-E", "-r", "--posix"),
               "-e": FlagSpec(takes_value=True, value_rule=_FLAGTEXT_ARG)},
        max_positional=2),
    "env": ToolSpec(risk=RiskClass.SAFE_READ,
                    flags={**_flags("-i", "-0", "--ignore-environment"),
                           "-u": FlagSpec(takes_value=True, value_rule=_PLAIN_ARG),
                           "--unset": FlagSpec(takes_value=True, value_rule=_PLAIN_ARG)},
                    max_positional=16),
    "which": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=1),
    "whoami": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=0),
    "id": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-u", "-g", "-un", "-gn", "-G", "-a")}, max_positional=0),
    "uname": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-a", "-r", "-m", "-s", "-n", "-v")}, max_positional=0),
    "hostname": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-I", "-i", "-f", "-s", "-d")}, max_positional=0),
    "trivy": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={**_flags("filesystem", "image", "repo", "config", "rootfs",
                        "--severity", "--format", "--scanners", "--compact",
                        "--quiet", "--no-progress", "--help", "-q"),
               "--output": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG)},
        max_positional=3,
    ),
    "checkov": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={**_flags("--compact", "--quiet", "--list", "--framework"),
               "-d": FlagSpec(takes_value=True, value_rule=_PATH_SEARCH_ARG),
               "-f": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG)},
        max_positional=2,
    ),
    "docker": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={**_flags("ps", "images", "version", "info", "-a", "-q", "--no-trunc", "--format")},
        max_positional=3,
    ),
    "kubectl": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={**_flags("get", "describe", "version", "cluster-info", "pods", "services",
                        "nodes", "deployments", "namespaces", "-A", "--all-namespaces",
                        "-o", "json", "yaml", "wide"),
               "-n": FlagSpec(takes_value=True, value_rule=_PLAIN_ARG)},
        max_positional=4,
    ),
    "prowler": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={**_flags("aws", "azure", "gcp", "--compliance", "--severity", "-M", "json", "--quiet", "--help")},
        max_positional=3,
    ),
    "readelf": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-h", "-l", "-S", "-s", "-a", "-d", "-r", "-I")}, max_positional=1),
    "objdump": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-d", "-M", "-h", "-s", "-x", "-t", "-r", "-C", "--no-show-raw-insn", "-D", "-m")}, max_positional=1),
    "nm": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-a", "-n", "-C", "-g", "-S")}, max_positional=1),
    "exiftool": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-json", "-c", "-fast", "-All")}, max_positional=2),
    "binwalk": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-e", "-M", "-B", "-y", "-x", "-q")}, max_positional=1),
    "strings_used": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=2),
    "unzip": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("-l", "-o", "-q", "-d", "-j", "-x")}, positional=(_PATH_READ_ARG,), max_positional=1),
    "zipinfo": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-l", "-v", "-h")}, positional=(_PATH_READ_ARG,), max_positional=1),
    "tar": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("-x", "-c", "-z", "-j", "-v", "-f", "-C", "-t", "-xf", "-czf", "-xzf", "-xvf", "-czvf")}, max_positional=1),
    "gzip": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("-d", "-k", "-c", "-v", "-t")}, max_positional=1),
    "gunzip": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("-k", "-c", "-v", "-t", "-f")}, max_positional=1),
    "bunzip2": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("-k", "-c", "-v", "-t", "-f")}, max_positional=1),
    "xz": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("-d", "-k", "-c", "-v", "-t", "-z")}, max_positional=1),
    "unxz": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("-k", "-c", "-v", "-t")}, max_positional=1),
    "7z": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("x", "l", "e", "t", "a", "-o", "-y", "-p")}, max_positional=2),
    "7za": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("x", "l", "e", "t", "a", "-o", "-y", "-p")}, max_positional=2),
    "7zr": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("x", "l", "e", "t", "a", "-o", "-y", "-p")}, max_positional=2),

    "rm": ToolSpec(risk=RiskClass.DESTRUCTIVE, flags={**_flags("-r", "-f", "-rf", "-R", "-d", "-I", "-v")}, positional=(_PATH_DELETE_ARG,), max_positional=3),
    "cp": ToolSpec(
        risk=RiskClass.FILE_WRITE,
        flags={**_flags("-r", "-a", "-v", "-p", "-u", "-n"),
               "-t": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG)},
        positional=(_PATH_SEARCH_ARG, _PATH_WRITE_ARG), max_positional=2),
    "mv": ToolSpec(
        risk=RiskClass.FILE_WRITE,
        flags={**_flags("-v", "-u", "-n", "-f", "-i"),
               "-t": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG)},
        positional=(_PATH_SEARCH_ARG, _PATH_WRITE_ARG), max_positional=2),
    "tee": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("-a", "-i")}, positional=(_PATH_WRITE_ARG,), max_positional=1),
    "mkdir": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("-p", "-v", "-m")}, max_positional=2),
    "touch": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("-a", "-m", "-c", "-d", "-t")}, max_positional=1),
    "ln": ToolSpec(risk=RiskClass.FILE_WRITE, flags={**_flags("-s", "-f", "-v", "-n")}, max_positional=2),

    # ==== interpreters & payload generators — never reachable via gate ====
    "python3": ToolSpec(risk=RiskClass.CODE_EXECUTION),
    "python": ToolSpec(risk=RiskClass.CODE_EXECUTION),
    "perl": ToolSpec(risk=RiskClass.CODE_EXECUTION),
    "ruby": ToolSpec(risk=RiskClass.CODE_EXECUTION),
    "bash": ToolSpec(risk=RiskClass.CODE_EXECUTION),
    "sh": ToolSpec(risk=RiskClass.CODE_EXECUTION),
    "zsh": ToolSpec(risk=RiskClass.CODE_EXECUTION),
    "node": ToolSpec(risk=RiskClass.CODE_EXECUTION),
    "php": ToolSpec(risk=RiskClass.CODE_EXECUTION),
    "lua": ToolSpec(risk=RiskClass.CODE_EXECUTION),
    "sqlite3": ToolSpec(risk=RiskClass.CODE_EXECUTION),
    "msfconsole": ToolSpec(risk=RiskClass.CODE_EXECUTION,
        flags={**_flags("-q", "-r", "-x", "-o")},
        max_positional=2),
    "msfvenom": ToolSpec(
        risk=RiskClass.FILE_WRITE,
        flags={**_flags("--platform", "-a", "--encoder", "-o", "-f", "--format", "--arch",
                        "--payload-options", "--list", "-p", "-e", "-i"),
               "-x": FlagSpec(takes_value=True),   # template file — reject
               "-p": FlagSpec(takes_value=True, value_rule=_PAYLOAD_ARG)},
        max_positional=2,
    ),

    # ==== wifi/bt (network-ish, HITL) ====
    "airmon-ng": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("start", "stop", "check", "check kill")}, max_positional=2),
    "airodump-ng": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-a", "-b", "-c", "-w", "--band", "-e", "-t"),
               "-w": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG)},
        max_positional=2),
    "aireplay-ng": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-0", "-1", "-3", "-9", "-a", "-b", "-h", "-x", "-t")}, max_positional=2),
    "airdecap-ng": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-e", "-p", "-b", "-w")}, max_positional=2),
    "aircrack-ng": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-w", "-b", "-e", "-n", "-2", "-a")}, max_positional=2),
    "hcxdumptool": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-i", "-o", "-w", "--filterlist")}, max_positional=2),
    "hcxpcapngtool": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-o", "-E", "-I", "--nl")}, max_positional=2),
    "reaver": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-i", "-b", "-c", "-K", "-N", "-v", "-t", "-d")}, max_positional=2),
    "wash": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-i", "-b", "-f", "-c")}, max_positional=1),
    "bully": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-i", "-b", "-c", "-S", "-F", "-v", "-e", "-p")}, max_positional=2),
    "pixiewps": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-e", "-s", "-z", "-a", "-r", "-o", "-f", "-v")}, max_positional=1),
    "wifite": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-i", "-b", "-e", "--wps", "--dict", "-w", "-t")}, max_positional=1),
    "macchanger": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-r", "-m", "-p", "-a", "-s")}, max_positional=1),
    "mdk3": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-b", "-a", "-d", "-f", "-w", "-g", "-x", "-s", "-v")}, max_positional=2),
    "mdk4": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-b", "-a", "-d", "-f", "-w", "-s", "-v")}, max_positional=2),
    "iw": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("dev", "list", "scan", "phy", "link", "reg")}, max_positional=4),
    "ip": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("addr", "a", "link", "route", "r", "neigh", "n", "maddr")}, max_positional=4),
    "iptables": ToolSpec(risk=RiskClass.PRIVILEGED,
        flags={**_flags("-L", "-n", "--line-numbers", "-A", "-D", "-v"),
               "-s": FlagSpec(takes_value=True),
               "-i": FlagSpec(takes_value=True),
               "-j": FlagSpec(takes_value=True),
               "-m": FlagSpec(takes_value=True),
               "--state": FlagSpec(takes_value=True)},
        max_positional=2),
    "iwconfig": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=2),
    "iwlist": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("scan", "freq", "rate", "channels")}, max_positional=3),
    "iwgetid": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-r", "-s")}, max_positional=2),
    "ss": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-t", "-u", "-l", "-a", "-n", "-p", "-s")}, max_positional=1),
    "netstat": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-t", "-u", "-l", "-a", "-n", "-p", "-r", "-i")}, max_positional=1),
    "route": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-n", "-e", "-F", "-C")}, max_positional=1),
    "tcpdump": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-i", "-n", "-c", "-s", "-w", "-r", "-e", "-v", "-A", "-X", "tcp", "udp", "icmp", "port")}, max_positional=4),
    "tshark": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-r", "-i", "-Y", "-T", "-e", "-c", "-w", "-E", "-n")}, max_positional=3),
    "capinfos": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-a", "-c", "-d", "-e")}, max_positional=1),

    # ==== misc safe ====
    "hashcat": ToolSpec(risk=RiskClass.PRIVILEGED,
        flags={**_flags("-m", "-a", "-o", "-w", "-D", "-T", "-O", "-r", "--rules-file", "-d"),
               "-o": FlagSpec(takes_value=True, value_rule=_PATH_WRITE_ARG)},
        max_positional=2),
    "john": ToolSpec(risk=RiskClass.PRIVILEGED,
        flags={**_flags("--wordlist", "--rules", "--format", "--show", "--pot", "--fork", "--max-crack-time")},
        max_positional=2),
    "medusa": ToolSpec(risk=RiskClass.NETWORK,
        flags={**_flags("-h", "-u", "-U", "-p", "-P", "-M", "-t", "-w", "-f", "-e", "-O")},
        max_positional=2),
    "crunch": ToolSpec(risk=RiskClass.PRIVILEGED, max_positional=4),
    "bettercap": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-iface", "-eval", "-caplets", "-T", "-silent", "http.proxy", "net.sniff", "net.probe", "arp.spoof", "hstshijack")}, max_positional=3),
    "kismet": ToolSpec(risk=RiskClass.NETWORK, flags={**_flags("-c", "--iface", "-p", "-s", "-h")}, max_positional=2),
    "gdb": ToolSpec(risk=RiskClass.PRIVILEGED, flags={**_flags("-batch", "-ex", "-x", "-q", "-p")}, max_positional=2),
    "radare2": ToolSpec(risk=RiskClass.PRIVILEGED, flags={**_flags("-q", "-c", "-A", "-a", "-b", "-m", "-r2")}, max_positional=2),
    "r2": ToolSpec(risk=RiskClass.PRIVILEGED, flags={**_flags("-q", "-c", "-A", "-a", "-b", "-m", "-r2")}, max_positional=2),
    "local_http_fetch": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={
            **_flags("-m", "--method", "--max-bytes", "--timeout", "-v", "--verbose", "-s", "--silent", "-q", "--quiet", "-k", "--insecure", "-I", "--head", "-i", "--include"),
            "--headers": FlagSpec(takes_value=True, value_rule=_HTTP_DATA_ARG),
            "--data": FlagSpec(takes_value=True, value_rule=_HTTP_DATA_ARG),
        },
        positional=(_URL_RAW,),
        max_positional=1,
    ),
    "sandbox_python": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={**_flags("--timeout", "-t")},
        positional=(_PATH_READ_ARG,),
        max_positional=4,
    ),
    "http_request": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={
            **_flags("-m", "--timeout"),
            "--headers": FlagSpec(takes_value=True, value_rule=_HTTP_DATA_ARG),
            "--data": FlagSpec(takes_value=True, value_rule=ValueRule("flagtext")),
        },
        positional=(_URL_ARG,),
        max_positional=1,
    ),
    "browser_observe": ToolSpec(
        risk=RiskClass.SAFE_READ,
        positional=(_MISSION_URL_ARG,),
        max_positional=1,
    ),
    "tcp_client": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={"--timeout": FlagSpec(takes_value=True, value_rule=ValueRule("plain")),
               "--data": FlagSpec(takes_value=True, value_rule=_TCP_DATA_ARG)},
        positional=(_HOST_ARG, _PORT_ARG),
        max_positional=2,
        min_args=3,
    ),
    "tcp_hex": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={"--timeout": FlagSpec(takes_value=True, value_rule=ValueRule("plain"))},
        positional=(_HOST_ARG, _PORT_ARG),
        max_positional=2,
        min_args=3,
    ),
    "tcp_interact": ToolSpec(
        risk=RiskClass.PRIVILEGED,
        flags={"--timeout": FlagSpec(takes_value=True, value_rule=ValueRule("plain")),
               "--steps": FlagSpec(takes_value=True, value_rule=_STEPS_JSON_ARG)},
        positional=(_HOST_ARG, _PORT_ARG),
        max_positional=2,
        min_args=3,
    ),

    # ==== host network interface / wireless control (privileged when mutating) ====
    "rfkill": ToolSpec(
        risk=RiskClass.PRIVILEGED,
        flags={**_flags("list", "block", "unblock", "event")},
        max_positional=2,
    ),
    "ethtool": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={**_flags(
            "-i", "-S", "-k", "-g", "-a", "-c", "-P",
            "--show-features", "--show-ring", "--show-channels", "--statistics",
            "-s", "-K", "-G", "-A", "-C", "-r", "-p", "-f",
            "--change", "--offload", "--set-ring", "--set-channels",
        )},
        max_positional=8,
        allow_unknown_args=True,
    ),
    "bluetoothctl": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={**_flags("devices", "list", "show", "info")},
        max_positional=2,
    ),
    "hostapd": ToolSpec(risk=RiskClass.PRIVILEGED, allow_unknown_args=True, max_positional=3),
    "dnsmasq": ToolSpec(risk=RiskClass.PRIVILEGED, allow_unknown_args=True, max_positional=4),
    "dhclient": ToolSpec(risk=RiskClass.PRIVILEGED, allow_unknown_args=True, max_positional=3),
    "dhcpcd": ToolSpec(risk=RiskClass.PRIVILEGED, allow_unknown_args=True, max_positional=3),
    "wpa_supplicant": ToolSpec(risk=RiskClass.PRIVILEGED, allow_unknown_args=True, max_positional=4),
    "wpa_passphrase": ToolSpec(risk=RiskClass.PRIVILEGED, max_positional=3),
    "wpa_cli": ToolSpec(risk=RiskClass.PRIVILEGED, allow_unknown_args=True, max_positional=4),
    "wpa_sycophant": ToolSpec(risk=RiskClass.PRIVILEGED, allow_unknown_args=True, max_positional=4),

    # ==== additional wireless & bluetooth assessment tools (HITL: NETWORK) ====
    "airdecloak-ng": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "airolib-ng": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "besside-ng": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "easside-ng": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "packetforge-ng": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "airbase-ng": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "airtun-ng": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "airserv-ng": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "buddy-ng": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "ivstools": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "airdriver-ng": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "cowpatty": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "asleap": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "eapmd5pass": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "hcitool": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "hcidump": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "bluelog": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "blueranger": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "bluesnarfer": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "blue_hydra": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "gatttool": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "sdptool": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "hciconfig": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "hcirename": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "kismet_capture": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "kismet_logtools": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),

    # ==== registered aliases, OSINT, AD/SMB, RE, and skill tools ====
    "locate": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-i", "-c", "-n", "-r", "-b")}, max_positional=2),
    "bc": ToolSpec(risk=RiskClass.SAFE_READ, flags={**_flags("-l", "-q")}, max_positional=2),
    "expr": ToolSpec(risk=RiskClass.SAFE_READ, max_positional=4),
    "checksec": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={**_flags("--dir", "--format", "--output"),
               "--file": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG),
               "-f": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG)},
        max_positional=2,
    ),
    "analyzeHeadless": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={**_flags("-deleteProject", "-overwrite", "-noanalysis", "-recursive", "-readOnly"),
               "-import": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG),
               "-postScript": FlagSpec(takes_value=True, value_rule=_PLAIN_ARG),
               "-preScript": FlagSpec(takes_value=True, value_rule=_PLAIN_ARG),
               "-scriptPath": FlagSpec(takes_value=True, value_rule=_PATH_SEARCH_ARG)},
        max_positional=4,
    ),
    "shodan": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={**_flags("search", "host", "info", "count", "stats", "scan", "--fields", "--limit", "--separator")},
        max_positional=3,
    ),
    "crackmapexec": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={**_flags("smb", "winrm", "ssh", "ldap", "mssql", "ftp", "rdp", "wmi",
                        "-u", "-p", "-H", "-d", "--shares", "--users", "--groups",
                        "--local-auth", "--continue-on-success", "-M", "--port"),
               "-x": FlagSpec(takes_value=True), "-X": FlagSpec(takes_value=True),
               "--exec-method": FlagSpec(takes_value=True)},
        forbid_combos=(("-x",), ("-X",), ("--exec-method",)),
        max_positional=3,
    ),
    "netexec": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={**_flags("smb", "winrm", "ssh", "ldap", "mssql", "ftp", "rdp", "wmi",
                        "-u", "-p", "-H", "-d", "--shares", "--users", "--groups",
                        "--local-auth", "--continue-on-success", "-M", "--port"),
               "-x": FlagSpec(takes_value=True), "-X": FlagSpec(takes_value=True),
               "--exec-method": FlagSpec(takes_value=True)},
        forbid_combos=(("-x",), ("-X",), ("--exec-method",)),
        max_positional=3,
    ),
    "nxc": ToolSpec(
        risk=RiskClass.NETWORK,
        flags={**_flags("smb", "winrm", "ssh", "ldap", "mssql", "ftp", "rdp", "wmi",
                        "-u", "-p", "-H", "-d", "--shares", "--users", "--groups",
                        "--local-auth", "--continue-on-success", "-M", "--port"),
               "-x": FlagSpec(takes_value=True), "-X": FlagSpec(takes_value=True),
               "--exec-method": FlagSpec(takes_value=True)},
        forbid_combos=(("-x",), ("-X",), ("--exec-method",)),
        max_positional=3,
    ),
    "ncrack": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "rpcclient": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "smbclient": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "smbmap": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=4),
    "enum4linux-ng": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "nbtscan": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "autorecon": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "responder": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "gau": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=2),
    "waybackurls": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=2),
    "arjun": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "paramspider": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "hakrawler": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=2),
    "xsser": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "dotdotpwn.pl": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "jaeles": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "volatility": ToolSpec(risk=RiskClass.SAFE_READ, allow_unknown_args=True, max_positional=4),
    "ROPgadget": ToolSpec(
        risk=RiskClass.SAFE_READ,
        flags={"--binary": FlagSpec(takes_value=True, value_rule=_PATH_READ_ARG)},
        allow_unknown_args=True, max_positional=3,
    ),
    "foremost": ToolSpec(risk=RiskClass.FILE_WRITE, allow_unknown_args=True, max_positional=3),
    "steghide": ToolSpec(risk=RiskClass.FILE_WRITE, allow_unknown_args=True, max_positional=3),
    "run_nmap": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "run_feroxbuster": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "run_httpx": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "run_dirsearch": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
    "run_katana": ToolSpec(risk=RiskClass.NETWORK, allow_unknown_args=True, max_positional=3),
}

# Version/help queries are restricted to registered non-privileged/non-destructive tools.
_VERSION_HELP_TOKENS = frozenset({
    "-h", "--help", "-V", "--version", "-Version", "--Version", "version", "help",
})
_NO_VERSION_DOWNGRADE_TOOLS = frozenset({
    "iptables", "rm", "rfkill", "ethtool", "hostapd", "dnsmasq", "dhclient",
    "dhcpcd", "wpa_supplicant", "wpa_passphrase", "wpa_cli", "wpa_sycophant",
    "xargs", "gdb", "radare2", "r2", "hashcat", "john", "crunch", "tcp_interact",
})

# Flags that take values, layered over the no-value defaults above.
_VALUE_FLAG_OVERRIDES: Dict[str, Tuple[str, ...]] = {
    "nmap": ("-p", "-T", "-D", "-e", "--source-port", "-g", "-mtu", "-oX", "-oN", "-oG", "--top-ports", "--min-rate"),
    "ping": ("-c", "-i", "-W", "-t"),
    "head": ("-n", "-c"),
    "tail": ("-n", "-f", "-c", "-F"),
    "medusa": ("-h", "-u", "-U", "-p", "-P", "-M", "-t", "-w", "-f", "-e", "-O"),
    "aireplay-ng": ("-0", "-1", "-3", "-9", "-a", "-b", "-h", "-x", "-t"),
    "whatweb": ("-a", "--log-json"),
    "sqlmap": ("-p", "--threads"),
    "nikto": ("-Tuning", "-maxtime"),
    "dirsearch": ("-t", "-e", "-x", "--timeout"),
    "wpscan": ("--enumerate",),
    "theHarvester": ("-b", "-s", "-n", "-c", "-f", "-l"),
    "aircrack-ng": ("-w", "-b", "-e", "-n", "-2", "-a"),
    "searchsploit": ("-w",),
    "curl": ("-m", "--max-time", "--connect-timeout", "-A", "-X", "-w"),
    "iw": ("dev", "scan", "phy", "reg"),
    "ip": ("addr", "a", "link", "route", "r", "neigh", "n", "maddr"),
    "iwlist": ("scan", "freq", "rate", "channels"),
    "tcpdump": ("-i", "-n", "-c", "-s", "-w", "-r", "-e", "-A", "-X"),
    "local_http_fetch": ("-m", "--method", "--data", "--max-bytes", "--timeout", "--headers"),
    "http_request": ("-m", "--data", "--timeout", "--headers"),
}

# Combined single-dash bundles of no-value short flags (e.g. curl -iv).
_BUNDLE_EXEMPT_TOKENS: Dict[str, Tuple[str, ...]] = {
    "curl": ("-iv", "-sS"),
    "wget": ("-qO-",),
    "nmap": ("-T4", "-T2"),
    "ls": ("-la",),
}

# Unknown/unregistered tools are never admitted through a generic fallback.
_GENERIC_RISK: Dict[str, RiskClass] = {}

HITL_RISK_CLASSES = (
    RiskClass.NETWORK,
    RiskClass.CODE_EXECUTION,
    RiskClass.FILE_WRITE,
    RiskClass.PRIVILEGED,
    RiskClass.DESTRUCTIVE,
)

# ── Network-state mutation classification (P3/P4-A) ───────────────────────────
# ``ip``/``iw``/``iwconfig``/``rfkill``/``ethtool``/``hciconfig`` sub-commands
# that change interface/route/neighbor/radio state require HITL; read-only
# inspection variants stay SAFE_READ (or NETWORK for hciconfig scan).

_IP_MUTATING_VERBS = {
    "set", "add", "del", "delete", "replace", "change",
    "flush", "append", "prepend", "ins", "inst",
}

_IWCONFIG_MUTATING_KEYS = {
    "essid", "mode", "channel", "freq", "rate", "txpower", "enc", "key",
    "ap", "commit", "nick", "retry", "rts", "frag", "power",
}

_ETHTOOL_MUTATING_FLAGS = {
    "-s", "-K", "-G", "-A", "-C", "-r", "-p", "-f",
    "--change", "--offload", "--set-ring", "--set-channels",
}

_HCICONFIG_MUTATING_VERBS = {
    "up", "down", "reset", "piscan", "noscan", "auth", "noauth",
    "encrypt", "noencrypt", "secmode", "name", "class", "ssp", "leadv",
}


def _network_state_mutation_risk(argv: List[str]) -> Optional[RiskClass]:
    """Return NETWORK/PRIVILEGED when the command mutates interface/route state, else None."""
    tool = argv[0] if argv else ""
    rest = argv[1:]
    if tool == "ip":
        if len(rest) >= 2 and rest[0] in ("link", "addr", "a", "route", "r",
                                          "neigh", "n", "maddr"):
            if rest[1] in _IP_MUTATING_VERBS:
                return RiskClass.NETWORK
        if len(rest) == 2 and rest[0] in ("neigh", "n") and rest[1] == "flush":
            return RiskClass.NETWORK
        return None
    if tool == "iw":
        if "set" in rest:
            return RiskClass.NETWORK
        return None
    if tool == "iwconfig":
        if len(rest) >= 2 and rest[1] in _IWCONFIG_MUTATING_KEYS:
            return RiskClass.NETWORK
        return None
    if tool == "rfkill":
        if not rest or rest == ["list"] or (len(rest) == 2 and rest[0] == "list"):
            return RiskClass.SAFE_READ
        return RiskClass.PRIVILEGED
    if tool == "ethtool":
        if any(a in _ETHTOOL_MUTATING_FLAGS or a.startswith("--set-") for a in rest):
            return RiskClass.PRIVILEGED
        return None
    if tool == "hciconfig":
        if any(a in _HCICONFIG_MUTATING_VERBS for a in rest):
            return RiskClass.PRIVILEGED
        return None
    return None

# ── Validation ────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class ValidatedExecRequest:
    argv: Tuple[str, ...]
    tool: str
    risk: RiskClass
    user: str
    source: str
    target: str = ""
    reason: str = ""
    require_hitl: bool = False
    no_hitl: bool = False  # reserved for policy-locked invocations; NEVER set for ssh (P0-4)
    original_command: str = ""  # for display/audit only — never executed
    vault_headers: Optional[Dict[str, str]] = None
    approval_token: Optional[str] = None
    require_token: bool = False
    mission_id: Optional[str] = None
    ssh_password: Optional[str] = field(default=None, repr=False)
    sudo_password: Optional[str] = field(default=None, repr=False)

    @property
    def hitl_required(self) -> bool:
        if self.no_hitl:
            return False
        return self.require_hitl or self.risk in HITL_RISK_CLASSES


@dataclass
class ExecRequest:
    argv: List[str]
    source: str = "unknown"
    user: str = "system"
    target: str = ""
    reason: str = ""
    timeout: int = 300
    require_hitl: bool = False
    tags: Dict[str, Any] = field(default_factory=dict)
    # P17: vaulted session headers (Authorization/Cookie) captured earlier in
    # the mission. Attached by the planner for same-host authenticated steps
    # ONLY; values never enter argv, audit text, or any serialization.
    vault_headers: Optional[Dict[str, str]] = None
    # P1-B: structured mission scope. Parsed once from the mission-owned
    # target (or supplied explicitly by the caller); authorization checks use
    # exact membership against this structure — never free-text matching.
    target_scope: Optional[TargetScope] = None
    # P1-F: stdin payload for stdin-filter tools (waybackurls/hakrawler).
    # Never shell text — forwarded verbatim to the child's stdin pipe.
    stdin_input: Optional[str] = None
    approval_token: Optional[str] = None
    require_token: bool = False
    mission_id: Optional[str] = None
    # Out-of-band SSH password delivered via private `sshpass -d <fd>` pipe;
    # never placed in child argv, environment, logs, or audit records.
    ssh_password: Optional[str] = field(default=None, repr=False)
    # Out-of-band remote sudo password delivered strictly to verified
    # ssh/sshpass remote `sudo -S` stdin; never embedded in command strings/argv.
    sudo_password: Optional[str] = field(default=None, repr=False)

    def __post_init__(self):
        if self.target_scope is None:
            self.target_scope = TargetScope.from_target(self.target)
        if self.target_scope and self.target_scope.loopback:
            self.timeout = min(self.timeout, 45)

    @classmethod
    def from_string(cls, command: str, **kw) -> "ExecRequest":
        try:
            parts = shlex.split(command)
        except ValueError as e:
            raise GateDenied(f"Unparseable command: {e}")
        if not parts:
            raise GateDenied("Empty command")
        return cls(argv=parts, **kw)


# ── Mission target scope (P1-B) ──────────────────────────────────────────────
# The mission target is parsed ONCE into a structured {hosts, cidrs} scope.
# Authorization decisions compare against this structure with exact netloc/IP
# membership — never against free text (a substring test such as
# ``host in target`` admitted "0.0.11" when the target was "10.0.0.11").


def _normalize_scope_host(token: str) -> str:
    """Normalize a host token: extract netloc from URL-shaped input, lowercase,
    strip IPv6 brackets and trailing dots. Raises ValueError on junk."""
    v = token.strip()
    if v.startswith("-") or not v:
        raise ValueError(f"not a host token: {token!r}")
    if "://" in v:
        from urllib.parse import urlsplit
        v = urlsplit(v).netloc or ""
        # netloc may carry credentials/port — reduce to hostname
        v = v.rsplit("@", 1)[-1]
    v = v.split("/", 1)[0]
    if v.startswith("["):                      # [::1]:2220 form
        v = v[1:].split("]", 1)[0]
    else:
        v = v.rsplit(":", 1)[0] if v.count(":") == 1 else v  # host:port
    v = v.rstrip(".").lower()
    if not v:
        raise ValueError(f"empty host in {token!r}")
    import re as _re
    if not _re.match(r"^[a-z0-9_.:-]+$", v):
        raise ValueError(f"malformed host {token!r}")
    return v


@dataclass(frozen=True)
class TargetScope:
    """Structured authorization scope derived from the mission target."""
    hosts: frozenset = frozenset()   # normalized hostnames / IP literals
    networks: tuple = ()             # ipaddress.ip_network objects
    loopback: bool = False           # scope includes loopback targets

    @classmethod
    def from_target(cls, target: Optional[str]) -> "TargetScope":
        import ipaddress
        hosts: set = set()
        networks: list = []
        loopback = False
        for tok in ((target or "").replace(",", " ").split()):
            tok = tok.rstrip("/")
            if "/" in tok and ":" not in tok.replace("/", "", 1):
                # CIDR notation — accept only valid networks
                try:
                    net = ipaddress.ip_network(tok, strict=False)
                except ValueError:
                    continue
                networks.append(net)
                continue
            try:
                h = _normalize_scope_host(tok)
            except ValueError:
                continue
            hosts.add(h)
            import ipaddress as _ipa
            try:
                ip = _ipa.ip_address(h)
            except ValueError:
                if h in ("localhost", "localhost.localdomain"):
                    loopback = True
                continue
            if ip.is_loopback or h == "::1":
                loopback = True
            else:
                networks.append(_ipa.ip_network(f"{ip}/{ip.max_prefixlen}"))
        return cls(hosts=frozenset(hosts), networks=tuple(networks),
                   loopback=loopback)

    def to_dict(self) -> dict:
        return {
            "hosts": sorted(str(h) for h in self.hosts),
            "networks": sorted(str(net) for net in self.networks),
            "loopback": bool(self.loopback),
            "provenance": "target_scope_v1",
        }

    def model_dump(self, mode: str = "json", **kwargs) -> dict:
        return self.to_dict()

    @classmethod
    def from_dict(cls, data: Optional[dict]) -> "TargetScope":
        import ipaddress
        if not data or not isinstance(data, dict):
            return cls()
        hosts = frozenset(str(h) for h in data.get("hosts", []))
        nets = []
        for n in data.get("networks", []):
            try:
                nets.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                pass
        loopback = bool(data.get("loopback", False))
        return cls(hosts=hosts, networks=tuple(nets), loopback=loopback)

    def contains(self, host: str) -> bool:

        """Exact membership test: hostname equality, IP literal containment,
        or loopback equivalence (only when the scope itself is loopback)."""
        import ipaddress
        try:
            h = _normalize_scope_host(host)
        except ValueError:
            return False
        if h in self.hosts:
            return True
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            return False
        if ip.is_loopback:
            return self.loopback
        return any(ip.version == n.version and ip in n for n in self.networks)


# ── SSH policy (in-scope destinations only; HITL always applies) ─────────────

_AUTHORIZED_SSH_HOSTS = frozenset({"bandit.labs.overthewire.org"})

_SSH_ALLOWED_OPTIONS = frozenset({
    "StrictHostKeyChecking", "UserKnownHostsFile", "LogLevel",
    "ConnectTimeout", "PreferredAuthentications",
})


def _validate_sshpass_secret(secret: str) -> str:
    if not isinstance(secret, str) or any(ch in secret for ch in ("\x00", "\n", "\r")):
        raise GateDenied("Invalid SSH credential format for pipe file-descriptor transport")
    if len(secret.encode("utf-8")) > 4096:
        raise GateDenied("SSH credential exceeds maximum pipe transport length (4096 bytes)")
    return secret


def _validate_sudo_secret(secret: str) -> str:
    if not isinstance(secret, str) or not secret or any(ch in secret for ch in ("\x00", "\n", "\r")):
        raise GateDenied("Invalid remote sudo credential format for stdin transport")
    if len(secret.encode("utf-8")) > 4096:
        raise GateDenied("Remote sudo credential exceeds maximum stdin transport length (4096 bytes)")
    return secret


_SUDO_BIN_PATTERN = r"(?:/(?:usr/)?bin/)?sudo\b"
_EMBEDDED_SUDO_PATTERNS = (
    _re.compile(rf"\b(?:echo|printf)\b[^\n;]*\|\s*{_SUDO_BIN_PATTERN}"),
    _re.compile(rf"{_SUDO_BIN_PATTERN}[^\n|;&]*<<<"),
    _re.compile(rf"<<<[^\n|;&]*{_SUDO_BIN_PATTERN}"),
    _re.compile(rf"{_SUDO_BIN_PATTERN}[^\n|;&]*<<"),
    _re.compile(rf"<<[^\n]*\|\s*{_SUDO_BIN_PATTERN}"),
    _re.compile(r"\bSUDO_ASKPASS\s*="),
)
_REMOTE_SUDO_INVOKE_RE = _re.compile(r"(?:^|[;&|(\s])(?:/(?:usr/)?bin/)?sudo(?:\s|$)")
_SSH_VALUE_FLAGS = frozenset({"-p", "-o", "-i", "-L", "-R", "-D", "-W"})


def _contains_embedded_sudo_password(remote_cmd: str) -> bool:
    if not remote_cmd or "sudo" not in remote_cmd:
        return False
    return any(pat.search(remote_cmd) for pat in _EMBEDDED_SUDO_PATTERNS)


def _remote_cmd_invokes_sudo(remote_cmd: str) -> bool:
    if not remote_cmd or "sudo" not in remote_cmd:
        return False
    return bool(_REMOTE_SUDO_INVOKE_RE.search(remote_cmd))


def _scan_ssh_argv(argv: List[str]) -> Tuple[Optional[str], List[str], Optional[int], set]:
    """Extract (dest, ssh_flags, remote_start_idx, boolean_flags_seen) from ssh argv."""
    rest = argv[1:]
    dest = None
    remote_start_idx = None
    flags_seen: set = set()
    i = 0
    while i < len(rest):
        a = rest[i]
        if a in _SSH_VALUE_FLAGS:
            if i + 1 >= len(rest):
                raise GateDenied(f"ssh {a} requires a value")
            flags_seen.add(a)
            i += 2
            continue
        if a.startswith("-") and a != "-":
            flags_seen.add(a)
            i += 1
            continue
        if dest is None:
            dest = a
            remote_start_idx = i + 2  # index inside original argv
            break
        i += 1
    return dest, argv[1:remote_start_idx - 1] if remote_start_idx else rest, remote_start_idx, flags_seen


def _validate_and_prepare_remote_sudo_command(remote_cmd: str) -> str:
    """Ensure remote SSH command safely places sudo -S as the sole stdin consumer."""
    if not remote_cmd or not remote_cmd.strip():
        raise GateDenied("Out-of-band sudo_password requires a remote sudo command")
    if any(c in remote_cmd for c in ("\x00", "\n", "\r")):
        raise GateDenied("Remote sudo command contains invalid control characters")
    if _contains_embedded_sudo_password(remote_cmd):
        raise GateDenied(
            "Embedded sudo password in remote SSH command is prohibited; supply sudo credentials out-of-band"
        )

    # Scan outside quotes: disallow chaining (;, &&, ||), input redirection (<),
    # command substitution ($( / `), and keep only an optional downstream stdout pipe.
    sudo_segment = remote_cmd
    suffix = ""
    in_single = False
    in_double = False
    escaped = False
    idx = 0
    while idx < len(remote_cmd):
        ch = remote_cmd[idx]
        if escaped:
            escaped = False
            idx += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            idx += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in (";", "<", "`"):
                raise GateDenied(
                    f"Remote sudo command contains unsafe shell construct {ch!r} incompatible with out-of-band sudo stdin transport"
                )
            if ch == "&":
                raise GateDenied(
                    "Remote sudo command chaining/backgrounding ('&'/'&&') is not permitted with out-of-band sudo stdin transport"
                )
            if ch == "$" and idx + 1 < len(remote_cmd) and remote_cmd[idx + 1] == "(":
                raise GateDenied(
                    "Command substitution in remote sudo command is prohibited"
                )
            if ch == "|":
                if idx + 1 < len(remote_cmd) and remote_cmd[idx + 1] == "|":
                    raise GateDenied(
                        "Remote sudo command chaining ('||') is not permitted with out-of-band sudo stdin transport"
                    )
                sudo_segment = remote_cmd[:idx].rstrip()
                suffix = remote_cmd[idx:]
                break
        idx += 1

    try:
        sudo_toks = shlex.split(sudo_segment)
    except ValueError as e:
        raise GateDenied(f"Unparseable remote sudo command: {e}")
    if not sudo_toks or sudo_toks[0] not in ("sudo", "/usr/bin/sudo", "/bin/sudo"):
        raise GateDenied(
            "Out-of-band sudo_password can only target a direct remote sudo invocation"
        )

    _SUDO_VAL_FLAGS = {
        "-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt",
        "-r", "--role", "-t", "--type", "-C", "--close-from", "-D", "--chdir",
        "-R", "--chroot", "-T", "--command-timeout", "-U", "--other-user",
    }
    has_stdin_flag = False
    has_action_or_cmd = False
    ti = 1
    while ti < len(sudo_toks):
        tok = sudo_toks[ti]
        if tok == "--":
            has_action_or_cmd = ti + 1 < len(sudo_toks)
            break
        if tok in ("-n", "--non-interactive", "-A", "--askpass", "-b", "--background"):
            raise GateDenied(
                f"Remote sudo option {tok!r} is incompatible with out-of-band stdin password transport"
            )
        if tok in ("-S", "--stdin"):
            has_stdin_flag = True
            ti += 1
            continue
        if tok in ("-l", "--list", "-v", "--validate"):
            has_action_or_cmd = True
            ti += 1
            continue
        if tok in _SUDO_VAL_FLAGS:
            ti += 2
            continue
        if tok.startswith("--") and "=" in tok:
            ti += 1
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            cluster = tok[1:]
            if any(c in ("n", "A", "b") for c in cluster):
                raise GateDenied(
                    f"Remote sudo flag cluster {tok!r} is incompatible with out-of-band stdin password transport"
                )
            if "S" in cluster:
                has_stdin_flag = True
            if any(c in ("l", "v") for c in cluster):
                has_action_or_cmd = True
            ti += 1
            continue
        has_action_or_cmd = True
        break

    if not has_action_or_cmd:
        raise GateDenied("Remote sudo command requires a target command or action flag")

    if not has_stdin_flag:
        sudo_segment = _re.sub(
            r"^(\s*(?:/(?:usr/)?bin/)?sudo)\b",
            r"\1 -S",
            sudo_segment.lstrip(),
            count=1,
        )
    return f"{sudo_segment}{(' ' + suffix) if suffix else ''}"


def _prepare_ssh_remote_sudo_argv(argv: List[str]) -> List[str]:
    """Validate SSH flags for stdin sudo transport and normalize `sudo -S`."""
    dest, _opt_slice, remote_start_idx, flags_seen = _scan_ssh_argv(argv)
    if not dest or remote_start_idx is None or remote_start_idx >= len(argv):
        raise GateDenied("Out-of-band sudo_password requires an SSH destination and remote sudo command")
    for bad_flag in ("-n", "-N", "-f", "-tt", "-t"):
        if bad_flag in flags_seen:
            raise GateDenied(
                f"SSH option {bad_flag!r} cannot be combined with out-of-band remote sudo stdin transport"
            )
    remote_cmd = " ".join(argv[remote_start_idx:])
    prepared_remote = _validate_and_prepare_remote_sudo_command(remote_cmd)
    return [*argv[:remote_start_idx], prepared_remote]


def _sshpass_inner_ssh(
    argv: List[str],
    *,
    allow_out_of_band_password: bool = False,
) -> List[str]:
    """Extract the `ssh ...` invocation wrapped by sshpass.

    Caller-supplied password-file/env/fd flags (-f/-d/-e/-P) are always rejected
    (they could read arbitrary local secrets or open file descriptors).
    """
    rest = argv[1:]
    if not rest:
        raise GateDenied("sshpass requires a password and an ssh command")
    saw_inline_pw = False
    i = 0
    while i < len(rest):
        a = rest[i]
        if a in ("-p", "--password"):
            if i + 1 >= len(rest):
                raise GateDenied(f"sshpass {a} requires a value")
            saw_inline_pw = True
            i += 2
            continue
        if a.startswith("-p") and len(a) > 2:
            saw_inline_pw = True
            i += 1
            continue
        if a.startswith("--password="):
            saw_inline_pw = True
            i += 1
            continue
        if a in ("-f", "--file", "-d", "-e", "-P", "--passphrase") or a.startswith(("-f", "-d", "-e")):
            raise GateDenied(f"sshpass {a} is not allowed through the gate")
        break
    if allow_out_of_band_password and saw_inline_pw:
        raise GateDenied("sshpass must not supply both inline -p and out-of-band ssh_password")
    if not allow_out_of_band_password and not saw_inline_pw:
        raise GateDenied("sshpass requires a password and an ssh command")
    inner = rest[i:]
    if not inner or inner[0] != "ssh":
        raise GateDenied("sshpass must wrap an 'ssh' invocation")
    return inner


def _extract_sshpass_transport(
    argv: List[str],
    inner: List[str],
    ssh_password: Optional[str],
) -> Tuple[List[str], str]:
    """Extract SSH password into out-of-band pipe secret and strip inline -p from argv."""
    if ssh_password is not None:
        return ["sshpass", *inner], _validate_sshpass_secret(ssh_password)

    rest = argv[1:]
    extracted: Optional[str] = None
    i = 0
    while i < len(rest):
        a = rest[i]
        if a in ("-p", "--password") and i + 1 < len(rest):
            extracted = rest[i + 1]
            i += 2
            continue
        if a.startswith("-p") and len(a) > 2:
            extracted = a[2:]
            i += 1
            continue
        if a.startswith("--password="):
            extracted = a.split("=", 1)[1]
            i += 1
            continue
        break
    if extracted is None:
        raise GateDenied("sshpass requires a password and an ssh command")
    return ["sshpass", *inner], _validate_sshpass_secret(extracted)


def _check_ssh(argv: List[str], scope: TargetScope) -> None:
    """Scope and option policy for ssh invocations (incl. sshpass-wrapped).

    The destination must be an exact member of the mission's structured
    target scope (or the static benchmark allowlist). Raises
    :class:`GateDenied` for out-of-scope or dangerous invocations.

    P1-B: in-scope ssh is ALLOWED but never policy-locked — HITL approval
    always applies to remote shell access regardless of destination.
    """
    rest = argv[1:]
    dest = None
    remote_start_idx = None
    i = 0
    _value_flags = {"-p", "-o", "-i", "-L", "-R", "-D", "-W"}
    while i < len(rest):
        a = rest[i]
        if a in _value_flags:
            if i + 1 >= len(rest):
                raise GateDenied(f"ssh {a} requires a value")
            val = rest[i + 1]
            if a == "-o":
                _check_ssh_option(val)
            elif a == "-p" and not _is_port(val):
                raise GateDenied(f"ssh -p invalid port: {val[:40]!r}")
            i += 2
            continue
        if a.startswith("-") and a != "-":
            i += 1
            continue
        if dest is None:
            dest = a
            remote_start_idx = i + 2
            break
        i += 1
    if dest is None:
        raise GateDenied("ssh requires a destination host")
    if remote_start_idx is not None and remote_start_idx < len(argv):
        remote_cmd = " ".join(argv[remote_start_idx:])
        if _contains_embedded_sudo_password(remote_cmd):
            raise GateDenied(
                "Embedded sudo password in remote SSH command is prohibited; "
                "supply sudo credentials out-of-band via ExecRequest.sudo_password"
            )
    host = dest.rsplit("@", 1)[-1] if "@" in dest else dest
    try:
        normalized = _normalize_scope_host(host)
    except ValueError as e:
        raise GateDenied(f"ssh destination {host!r} is malformed: {e}")
    if normalized in _AUTHORIZED_SSH_HOSTS:
        return
    if not scope.contains(normalized):
        raise GateDenied(
            f"ssh destination {host!r} is outside the authorized mission scope")


def _check_ssh_option(val: str) -> None:
    if any(c in val for c in (";", "|", "`", "$", "\n", ">")):
        raise GateDenied(f"ssh option contains shell metacharacters: {val[:40]!r}")
    key = val.split("=", 1)[0]
    if key not in _SSH_ALLOWED_OPTIONS:
        raise GateDenied(f"ssh option not allowed: {val[:40]!r}")


_STANDALONE_SHELL_OPERATORS = frozenset({";", "&&", "||", "|"})


def _generic_value_check(risk: RiskClass, value: str, tool: str) -> None:
    """P1-C: generic value heuristics for UNKNOWN flag+value pairs on
    allow_unknown_args specs (sshpass/env/generic fallback).

    URL-like values are routed through the SSRF policy; path-like values are
    routed through SafePath as a read for SAFE_READ-classified tools and as a
    write for everything else. Known flags keep their own typed rules.
    """
    if not value or value.startswith(("-", "@")):
        return
    if value in _STANDALONE_SHELL_OPERATORS:
        raise GateDenied(f"{tool}: standalone shell operator {value!r} is not permitted in arguments")
    if _is_url(value):
        from app.core.url_policy import validate_url, SSRFError
        try:
            validate_url(value)
        except SSRFError as e:
            raise GateDenied(f"{tool}: URL policy for {value[:60]!r}: {e}")
        return
    if "/" in value or value.startswith("."):
        from app.core.paths import check_operation, SafePathError
        op = "read" if risk == RiskClass.SAFE_READ else "write"
        try:
            check_operation(value, op)
        except SafePathError as e:
            raise GateDenied(f"{tool}: SafePath ({op}) for {value[:60]!r}: {e}")


# ── Interpreter-in-disguise policy (P1-A) ─────────────────────────────────────
# awk/sed/env are GTFOBins-class primitives. Their benign uses stay SAFE_READ,
# but any construct that executes programs, writes files, or wraps an
# interpreter is denied outright — the planner never needs them and a HITL
# prompt would still execute arbitrary code on approval.
#
#  * awk:  system(), coprocess |&, pipe-getline, output redirection to files
#          (`print > "f"`, `print >> "f"`, `print > ("f")`). External program
#          text via -f is also denied (it cannot be scanned inline).
#  * sed:  GNU `e` command / `e` modifier, w/W file-write commands, and
#          -i/--in-place rewrites.
#  * env:  assignments are restricted to safe variable names; the wrapped
#          command is REVALIDATED through the full gate so an env wrapper can
#          never exceed the privileges of the wrapped tool itself.

import re as _p1a_re

_AWK_EXEC_RES = (
    _p1a_re.compile(r"system\s*\("),
    _p1a_re.compile(r"\|&"),
    _p1a_re.compile(r"\|\s*getline"),
    _p1a_re.compile(r">>?\s*\(\s*\""),
    _p1a_re.compile(r">>?\s*\""),
)

# `\be\b` matches the standalone GNU e-command without matching words like
# "delete"; the w/W forms require a filename argument to follow.
_SED_EXEC_RES = (
    _p1a_re.compile(r"\be\b"),
    _p1a_re.compile(r"\bw\s+\S"),
    _p1a_re.compile(r"\bW\s+\S"),
)


def _sed_has_exec_modifier(token: str) -> bool:
    """Detect the s///e substitution modifier (executes the replacement as shell).

    Delimiter-aware mini-scan: finds ``s`` commands at statement boundaries,
    skips escaped content and the RE/pattern sections, then inspects the
    trailing modifier letters for ``e`` (covers s/../../e, s/../../ge, y///e).
    """
    i = 0
    n = len(token)
    while i < n:
        if token[i] == "s" and (i == 0 or token[i - 1] in ";{\\/\n ") \
                and i + 1 < n:
            delim = token[i + 1]
            if not delim.isalnum() and delim != "\\":
                j = i + 2
                seen_delims = 0
                while j < n and seen_delims < 2:
                    c = token[j]
                    if c == "\\":
                        j += 2
                        continue
                    if c == delim:
                        seen_delims += 1
                    j += 1
                    if seen_delims == 2:
                        break
                else:
                    return False
                if seen_delims < 2:
                    return False
                mods = ""
                while j < n and token[j].isalpha():
                    mods += token[j]
                    j += 1
                if "e" in mods.lower():
                    return True
                i = max(j, i + 1)
                continue
        i += 1
    return False


_ENV_FORBIDDEN_TOKEN_RE = _p1a_re.compile(r"[;&|`$()<>\n]")

_ENV_FORBIDDEN_VARS = frozenset({
    # PATH injection redirects execvp of the wrapped command; LD_*/PYTHONPATH
    # inject code; BASH_ENV/ENV source arbitrary scripts; SHELL/IFS break out
    # of downstream quoting assumptions.
    "PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
    "PYTHONPATH", "PYTHONSTARTUP", "BASH_ENV", "ENV", "SHELL", "IFS",
})


def _check_env_var_name(name: str) -> None:
    if not _p1a_re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
        raise GateDenied(f"env: invalid variable name {name[:40]!r}")
    if name in _ENV_FORBIDDEN_VARS:
        raise GateDenied(f"env unsetting '{name}' is not allowed")


def _awk_pipe_exec_risk(tok: str) -> bool:
    """F-2: single-pipe coprocess detection (``print … | "cmd"``).

    ``system(`` and ``|&`` were scanned, but the plain output-coprocess
    executed commands under SAFE_READ. Returns True when a '|' occurs
    outside string literals and is not provably confined to a /regex/
    literal. Regex alternation (/err|warn/) and logical-or (||) stay
    allowed; ambiguous division-vs-regex contexts fail closed.
    """
    i, n = 0, len(tok)
    prev_sig = ""            # last significant char before the current position
    in_regex = False
    while i < n:
        c = tok[i]
        if in_regex:
            if c == "\\":
                i += 2
                continue
            if c == "/":
                in_regex = False
                prev_sig = "/"
            i += 1
            continue
        if c == '"':
            i += 1
            while i < n and tok[i] != '"':
                i += 2 if tok[i] == "\\" else 1
            i += 1
            continue
        if c == "'":
            i += 1
            while i < n and tok[i] != "'":
                i += 1
            i += 1
            continue
        # regex START is only valid after these; otherwise '/' is division —
        # an unrecognized context fails closed (treated as regex opener).
        if c == "/" and prev_sig in ("", "(", "=", "{", ";", "!", "&", "|",
                                     "?", ":", ",", ">", "<", "+", "-", "%",
                                     "^", "~", "\n"):
            in_regex = True
            i += 1
            continue
        if c == "|":
            if i + 1 < n and tok[i + 1] == "|":
                i += 2
                prev_sig = "|"
                continue
            return True
        if not c.isspace():
            prev_sig = c
        i += 1
    return False


def _check_awk_program_text(rest: List[str]) -> None:
    for tok in rest:
        for pattern in _AWK_EXEC_RES:
            if pattern.search(tok):
                raise GateDenied(
                    f"awk program text contains an execution/write construct "
                    f"({pattern.pattern!r}): {tok[:60]!r}")
        if _awk_pipe_exec_risk(tok):
            raise GateDenied(
                f"awk program text contains a coprocess pipe construct: "
                f"{tok[:60]!r}")
    if "-f" in rest or any(tok.startswith("-f") for tok in rest):
        raise GateDenied("awk -f (program from file) is not allowed through the gate")


def _check_sed_program_text(rest: List[str]) -> None:
    if "-i" in rest or "--in-place" in rest or any(
            tok.startswith("--in-place=") for tok in rest):
        raise GateDenied("sed -i/--in-place writes files and is not allowed")
    for tok in rest:
        if tok.startswith("-"):
            continue
        if _sed_has_exec_modifier(tok):
            raise GateDenied(
                f"sed script contains the s///e execution modifier: {tok[:60]!r}")
        for pattern in _SED_EXEC_RES:
            if pattern.search(tok):
                raise GateDenied(
                    f"sed script contains an execution/write construct "
                    f"({pattern.pattern!r}): {tok[:60]!r}")


def _validate_env_invocation(req: "ExecRequest", argv: List[str]) -> "ValidatedExecRequest":
    """env [OPTIONS] [VAR=val ...] [--] cmd [args ...]

    Bare ``env`` / assignment-only forms print the environment (SAFE_READ).
    A wrapped command is recursively validated by the FULL gate, so the
    wrapper inherits exactly the wrapped tool's risk class — ``env python3``
    dies on the interpreter ban, ``env FOO=bar ls -la`` stays no-HITL.

    P1-C: env's OWN options are parsed here — unknown flags were previously
    forwarded into the wrapped-command recursion where they masqueraded as
    the tool name and escaped all policy on the generic fallback spec.
    """
    rest = list(argv[1:])
    # env options: -i/-0/--ignore-environment take no value; -u NAME takes one.
    while rest:
        tok = rest[0]
        if tok == "--":
            rest.pop(0)
            break
        if tok in ("-i", "-0", "--ignore-environment"):
            rest.pop(0)
            continue
        if tok == "-u":
            if len(rest) < 2:
                raise GateDenied("env -u requires a variable name")
            _check_env_var_name(rest[1])
            del rest[0:2]
            continue
        if tok.startswith("--unset="):
            _check_env_var_name(tok.split("=", 1)[1])
            rest.pop(0)
            continue
        if tok.startswith("-") and tok != "-":
            raise GateDenied(f"env option not allowed: {tok[:40]!r}")
        break
    assignments = []
    _assign_re = _p1a_re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
    while rest and _assign_re.match(rest[0]):
        name = rest[0].split("=", 1)[0]
        if name in _ENV_FORBIDDEN_VARS:
            raise GateDenied(f"env assignment of '{name}' is not allowed")
        assignments.append(rest.pop(0))
    # A literal shell-operator token inside an env wrapper signals shell
    # intent that the argv gate cannot honor — reject outright.
    for tok in rest:
        if _ENV_FORBIDDEN_TOKEN_RE.search(tok):
            raise GateDenied(
                f"env wrapped command contains a shell metacharacter: {tok[:40]!r}")
    if not rest:
        return ValidatedExecRequest(
            argv=tuple(argv), tool="env", risk=RiskClass.SAFE_READ,
            user=req.user or "system", source=req.source, target=req.target,
            reason=req.reason, require_hitl=req.require_hitl,
            original_command=shlex.join(argv),
            vault_headers=getattr(req, "vault_headers", None))
    sub = validate_exec_request(ExecRequest(
        argv=rest, source=req.source, user=req.user, target=req.target,
        reason=req.reason, require_hitl=req.require_hitl,
        timeout=req.timeout,
        tags=dict(getattr(req, "tags", None) or {}),
        target_scope=getattr(req, "target_scope", None),
        approval_token=getattr(req, "approval_token", None),
        require_token=getattr(req, "require_token", False),
        mission_id=getattr(req, "mission_id", None)))
    return ValidatedExecRequest(
        argv=tuple(argv), tool="env", risk=sub.risk,
        user=sub.user, source=req.source, target=req.target,
        reason=req.reason, require_hitl=sub.require_hitl,
        no_hitl=sub.no_hitl, original_command=shlex.join(argv),
        vault_headers=getattr(req, "vault_headers", None),
        approval_token=sub.approval_token,
        require_token=sub.require_token,
        mission_id=sub.mission_id)


def validate_exec_request(req: ExecRequest) -> ValidatedExecRequest:
    """Validate argv against typed schemas. Raises :class:`GateDenied`."""
    argv = req.argv
    if not argv or not argv[0]:
        raise GateDenied("Empty execution request")
    tool = argv[0]

    # Host bypass defense 1: Prohibit direct execution of scripts or file paths on host
    if tool.startswith(("/", "./", "../")) or any(tool.endswith(ext) for ext in (".sh", ".py", ".pl", ".rb", ".js", ".bash", ".dash", ".zsh", ".exe", ".bin")):
        raise GateDenied(f"Direct execution of script or file path '{tool}' on host is prohibited. Use sandbox_python for custom test execution.")

    # Host bypass defense 2: Comprehensive interpreter & shell blocking on host
    import re as _re
    _FORBIDDEN_INTERPRETER_RE = _re.compile(
        r"^(python[0-9.]*|pypy[0-9.]*|perl[0-9.]*|ruby[0-9.]*|bash|sh|dash|ash|zsh|ksh|csh|tcsh|fish|busybox|node[0-9.]*|nodejs|deno|bun|php[0-9.]*|lua[0-9.]*|pwsh|powershell|expect|tclsh)$",
        _re.IGNORECASE
    )
    if _FORBIDDEN_INTERPRETER_RE.match(tool):
        raise GateDenied(f"Interpreter '{tool}' is not permitted through the host execution gate. Use sandbox_python for custom test execution.")

    _FORBIDDEN_PRIVILEGED_BIN_RE = _re.compile(
        r"^(sudo|su|chroot|nsenter|systemctl|service)$",
        _re.IGNORECASE
    )
    if _FORBIDDEN_PRIVILEGED_BIN_RE.match(tool):
        raise GateDenied(f"Privileged command '{tool}' is not permitted through the host execution gate.")

    spec = TOOL_SPECS.get(tool)
    if spec is None:
        raise GateDenied(f"Unknown or unregistered tool '{tool}' is not permitted by execution gate policy.")

    req_sudo_pw = getattr(req, "sudo_password", None)
    if req_sudo_pw is not None and tool not in ("ssh", "sshpass"):
        raise GateDenied(
            f"Out-of-band remote sudo_password transport is only permitted for ssh/sshpass invocations, not {tool!r}"
        )

    def _reject_safe_read_downgrade(resolved_risk: RiskClass) -> None:
        if resolved_risk == RiskClass.SAFE_READ:
            return
        tags = getattr(req, "tags", None) or {}
        if isinstance(tags, dict):
            for k in ("action", "risk", "risk_class", "capability", "policy_class"):
                v = str(tags.get(k, "") or "").strip().upper()
                if v in ("SAFE_READ", "READ_ONLY", "READONLY"):
                    raise GateDenied(
                        f"Caller cannot downgrade {resolved_risk.value} tool '{tool}' via label {k}={tags.get(k)!r}"
                    )

    # Version/help queries: only permitted for registered tools not in the
    # forbidden/sensitive set; PRIVILEGED tools retain PRIVILEGED risk.
    if (
        argv[1:]
        and all(a in _VERSION_HELP_TOKENS for a in argv[1:])
        and tool not in _NO_VERSION_DOWNGRADE_TOOLS
        and spec.risk not in (RiskClass.CODE_EXECUTION, RiskClass.DESTRUCTIVE)
    ):
        vh_risk = spec.risk if spec.risk == RiskClass.PRIVILEGED else RiskClass.SAFE_READ
        vh_hitl = vh_risk in HITL_RISK_CLASSES or bool(req.require_hitl)
        _reject_safe_read_downgrade(vh_risk)
        return ValidatedExecRequest(
            argv=tuple(argv), tool=tool, risk=vh_risk,
            user=req.user or "system", source=req.source, target=req.target,
            reason=req.reason, require_hitl=vh_hitl, original_command=shlex.join(argv),
            approval_token=getattr(req, "approval_token", None),
            require_token=getattr(req, "require_token", False),
            mission_id=getattr(req, "mission_id", None),
        )

    # Pre-validation (Autonomous Hardening): validate command executable and structure
    try:
        from app.nexus.command_validator import validate_command_before_execution, STATUS_VALID
        _c_res = validate_command_before_execution(argv, mission_target=req.target)
        if _c_res.status != STATUS_VALID:
            raise GateDenied(f"Command pre-validation failed: {_c_res.reason} (status={_c_res.status})")
    except GateDenied:
        raise
    except Exception:
        pass

    if tool == "sshpass":
        # Revalidate the inner ssh invocation with the full ssh policy
        # (host allowlist, -o allowlist, tunneling ban) and strip any password
        # from argv into out-of-band pipe descriptor transport.
        req_ssh_pw = getattr(req, "ssh_password", None)
        inner = _sshpass_inner_ssh(argv, allow_out_of_band_password=(req_ssh_pw is not None))
        _dest, _opts, inner_remote_idx, _flags = _scan_ssh_argv(inner)
        if req_ssh_pw is None and inner_remote_idx is not None and inner_remote_idx < len(inner):
            inner_remote_cmd = " ".join(inner[inner_remote_idx:])
            if _remote_cmd_invokes_sudo(inner_remote_cmd):
                raise GateDenied(
                    "Legacy inline sshpass -p cannot be combined with remote sudo commands; "
                    "use structured ExecRequest.ssh_password and ExecRequest.sudo_password transport"
                )
        clean_argv, transport_secret = _extract_sshpass_transport(argv, inner, req_ssh_pw)
        sub = validate_exec_request(ExecRequest(
            argv=inner, source=req.source, user=req.user, target=req.target,
            reason=req.reason, require_hitl=req.require_hitl, timeout=req.timeout,
            tags=dict(getattr(req, "tags", None) or {}),
            target_scope=getattr(req, "target_scope", None),
            stdin_input=getattr(req, "stdin_input", None),
            approval_token=getattr(req, "approval_token", None),
            require_token=getattr(req, "require_token", False),
            mission_id=getattr(req, "mission_id", None),
            sudo_password=req_sudo_pw))
        clean_argv = ["sshpass", *sub.argv]
        from app.core.secret_redaction import redact_sshpass_commands, redact_sudo_commands
        raw_orig = getattr(req, "original_command", "") or shlex.join(clean_argv)
        safe_orig = redact_sudo_commands(redact_sshpass_commands(raw_orig))
        return ValidatedExecRequest(
            argv=tuple(clean_argv), tool="sshpass", risk=sub.risk, user=sub.user,
            source=sub.source, target=sub.target, reason=req.reason,
            require_hitl=sub.require_hitl, no_hitl=sub.no_hitl,
            original_command=safe_orig,
            approval_token=getattr(req, "approval_token", None),
            require_token=getattr(req, "require_token", False),
            mission_id=getattr(req, "mission_id", None),
            ssh_password=transport_secret,
            sudo_password=sub.sudo_password,
        )

    _overrides = _VALUE_FLAG_OVERRIDES.get(tool)
    if _overrides:
        _merged = dict(spec.flags)
        for n in _overrides:
            existing = _merged.get(n)
            _merged[n] = FlagSpec(takes_value=True,
                                  value_rule=existing.value_rule if existing else None)
        spec = ToolSpec(risk=spec.risk, flags=_merged,
                        positional=spec.positional, max_positional=spec.max_positional,
                        forbid_combos=spec.forbid_combos, min_args=spec.min_args,
                        allow_unknown_args=spec.allow_unknown_args)
    for _bundle in _BUNDLE_EXEMPT_TOKENS.get(tool, ()):
        if _bundle not in spec.flags:
            spec = ToolSpec(risk=spec.risk,
                            flags={**spec.flags, _bundle: FlagSpec(takes_value=False)},
                            positional=spec.positional, max_positional=spec.max_positional,
                            forbid_combos=spec.forbid_combos, min_args=spec.min_args,
                            allow_unknown_args=spec.allow_unknown_args)

    # Host bypass defense 3: Debugger shell escapes in gdb, radare2, r2
    if tool in ("gdb", "radare2", "r2"):
        for a in argv[1:]:
            if "shell " in a or a.startswith("!") or "python" in a:
                raise GateDenied(f"Debugger shell/interpreter escape construct is not permitted: {a[:50]!r}")

    # Host bypass defense 4: Utility forwarding in xargs
    if tool == "xargs":
        _xargs_val_flags = {"-d", "-I", "-L", "-l", "-n", "-P", "-s", "-a", "-E", "--delimiter", "--replace", "--max-args", "--max-procs", "--arg-file"}
        _xi = 1
        _sub_start = None
        while _xi < len(argv):
            _xtok = argv[_xi]
            if _xtok == "--":
                _sub_start = _xi + 1
                break
            if _xtok in _xargs_val_flags:
                _xi += 2
                continue
            if _xtok.startswith("-"):
                _xi += 1
                continue
            _sub_start = _xi
            break
        if _sub_start is not None and _sub_start < len(argv):
            _sub_argv = argv[_sub_start:]
            _sub_tool = _sub_argv[0]
            if (
                _FORBIDDEN_INTERPRETER_RE.match(_sub_tool)
                or _FORBIDDEN_PRIVILEGED_BIN_RE.match(_sub_tool)
                or _sub_tool.startswith(("/", "./", "../"))
            ):
                raise GateDenied(f"xargs forwarding to interpreter/script '{_sub_tool}' is prohibited")
            if _sub_tool not in TOOL_SPECS:
                raise GateDenied(f"xargs forwarding to unregistered tool '{_sub_tool}' is prohibited")
            _sub_valid = validate_exec_request(ExecRequest(
                argv=_sub_argv, source=req.source, user=req.user, target=req.target,
                reason=req.reason, target_scope=getattr(req, "target_scope", None),
                tags=dict(getattr(req, "tags", None) or {}),
            ))
            if _sub_valid.risk in (RiskClass.CODE_EXECUTION, RiskClass.DESTRUCTIVE):
                raise GateDenied(f"xargs forwarding to {_sub_valid.risk.value} tool '{_sub_tool}' is prohibited")

    # P1-A: interpreter-in-disguise primitives (see block above the helpers).
    if tool == "awk":
        _check_awk_program_text(argv[1:])
    elif tool == "sed":
        _check_sed_program_text(argv[1:])
    elif tool == "env":
        return _validate_env_invocation(req, argv)

    mutation_risk = _network_state_mutation_risk(argv)
    if mutation_risk is not None:
        _allow_mut_unknown = spec.allow_unknown_args or tool in ("ip", "iw", "iwconfig")
        spec = ToolSpec(risk=mutation_risk, flags=spec.flags, max_positional=8,
                        allow_unknown_args=_allow_mut_unknown, positional=spec.positional)
    _reject_safe_read_downgrade(spec.risk)
    if tool in ("ncat",):
        # netcat-style exec primitives rejected by spec forbid_combos — enforce here too
        pass

    rest: List[str] = argv[1:]
    if len(rest) + 1 < spec.min_args:
        raise GateDenied(f"Tool '{tool}' requires more arguments")

    values_consumed = 0
    positional_used = 0
    positional_values: List[str] = []
    i = 0
    _ssh_dest_seen = False
    _after_dd = False
    # argparse-style walk with value-taking flags.
    while i < len(rest):
        arg = rest[i]
        if not _after_dd and arg == "--":
            # P1-C: the separator only switches flag parsing off — every
            # post-`--` token is still a positional subject to max_positional
            # and the spec's positional value rules (SafePath/host/...).
            _after_dd = True
            i += 1
            continue
        if not _after_dd and arg.startswith("-") and arg != "-":
            if tool == "ssh" and _ssh_dest_seen:
                # remote command token (runs on the authorized host) — pass through
                positional_used += 1
                i += 1
                continue
            fs = spec.flags.get(arg)
            # P17: `--flag=value` attached-value form — normalize to
            # (`--flag`, `value`) so spec lookup and value rules apply.
            if fs is None and "=" in arg and arg.startswith("--"):
                eq_name, eq_val = arg.split("=", 1)
                fs = spec.flags.get(eq_name)
                if fs is not None:
                    rest[i:i + 1] = [eq_name, eq_val]
                    continue
            if fs is None and spec.allow_unknown_args:
                # Pass-through tokens (e.g. sshpass wrapping `ssh ...`): the
                # wrapped sub-command is revalidated on its own after this walk.
                if i + 1 < len(rest) and not rest[i + 1].startswith("-"):
                    # P1-C: unknown flag+value pairs still get generic value
                    # heuristics — URL-like values must pass validate_url,
                    # path-like values must pass SafePath for the tool's risk
                    # class (read for SAFE_READ tools, write otherwise).
                    _generic_value_check(spec.risk, rest[i + 1], tool)
                    i += 2
                else:
                    i += 1
                continue
            if fs is None:
                raise GateDenied(f"Flag not allowed for {tool}: {arg!r}")
            flag_name = arg
            if fs.takes_value:
                if i + 1 >= len(rest):
                    raise GateDenied(f"Flag {flag_name} requires a value")
                value = rest[i + 1]
                err = (fs.value_rule.check(value, req.target_scope)
                       if fs.value_rule else None)
                if err:
                    raise GateDenied(f"{tool} {flag_name}: {err}")
                i += 2
            else:
                i += 1
            values_consumed += 1
            continue
        # positional
        positional_used += 1
        positional_values.append(arg)
        if spec.max_positional and positional_used > spec.max_positional:
            raise GateDenied(f"Too many positional arguments for {tool}")
        if tool != "ssh" and arg in _STANDALONE_SHELL_OPERATORS:
            raise GateDenied(
                f"{tool}: standalone shell operator {arg!r} is not permitted in arguments"
            )
        if spec.positional:
            if tool == "ssh" and positional_used == 1:
                err = spec.positional[0].check(arg)
                if err:
                    raise GateDenied(f"{tool} positional #{positional_used}: {err}")
                _ssh_dest_seen = True
            elif not (tool == "ssh"):
                rule = spec.positional[min(positional_used - 1, len(spec.positional) - 1)]
                err = rule.check(arg, req.target_scope)
                if err:
                    raise GateDenied(f"{tool} positional #{positional_used}: {err}")
        i += 1

    for combo in spec.forbid_combos:
        present = [c for c in combo if c in rest]
        if present:
            raise GateDenied(f"Dangerous option combination for {tool}: {present}")

    # curl/wget value-level protections for readable-file uploads via @
    if tool == "curl":
        i = 0
        while i < len(rest):
            arg = rest[i]
            if arg == "--config" or arg.startswith("--config="):
                raise GateDenied("curl --config is not allowed (arbitrary file read)")
            if arg in ("--data-binary", "--data", "-d", "-F", "--form", "-T", "--upload-file", "--key", "--cert", "--cacert"):
                if i + 1 < len(rest):
                    value = rest[i + 1]
                    if value == "@" or value.startswith("@"):
                        raise GateDenied(f"curl {arg} @file is not allowed (arbitrary file read/exfiltration)")
                elif arg.startswith(("--data-binary=", "--data=")):
                    if rest[i].split("=", 1)[1].startswith("@"):
                        raise GateDenied(f"curl {arg} @file is not allowed")
            if arg.startswith(("-F", "--form")):
                value = arg.split("=", 1)[1] if "=" in arg else (rest[i + 1] if i + 1 < len(rest) else "")
                if value.startswith("@"):
                    raise GateDenied("curl -F @file is not allowed (arbitrary file read/exfiltration)")
                if "filename=" in value and ";" in value:
                    raise GateDenied("curl -F filename= form disallowed")
            i += 1
    if tool == "wget" and any(a in rest for a in ("-i", "--post-file")):
        raise GateDenied("wget -i/--post-file not allowed (arbitrary file read)")
    if tool == "ssh":
        # P1-B: exact structured-scope membership; HITL is never skipped for
        # remote shell access.
        _check_ssh(argv, req.target_scope or TargetScope())
    if tool == "sqlmap" and any(a in rest for a in ("--os-shell", "--os-pwn", "--os-smbrelay", "--sql-shell", "--file-read", "--file-write", "--file-dest", "--eval")):
        raise GateDenied("sqlmap os-shell/file/eval options are not allowed through the gate")
    if tool == "socat":
        # socat exec primitives are address-typed (EXEC:/SYSTEM:) — never allowed.
        if any(a.upper().startswith(("EXEC:", "SYSTEM:", "OPENSSL:")) for a in rest):
            raise GateDenied("socat EXEC:/SYSTEM:/OPENSSL: addresses not allowed through the gate")
        if "-e" in rest:
            raise GateDenied("socat -e is not allowed through the gate")
    if tool == "nmap":
        # --script accepts script names/bases only — never paths (P1-H: restricted script paths).
        import re as _re
        _script_val = None
        for _i, _a in enumerate(rest):
            if _a == "--script":
                _script_val = rest[_i + 1] if _i + 1 < len(rest) else None
            elif _a.startswith("--script="):
                _script_val = _a.split("=", 1)[1]
            if _script_val is not None:
                for _seg in _script_val.split(","):
                    if not _re.match(r"^[a-zA-Z0-9_*+\-\.]+$", _seg) or ".." in _seg:
                        raise GateDenied(f"nmap --script value not a script name: {_seg[:40]!r}")
                _script_val = None

    if tool == "local_http_fetch":
        # P4-B.3 scope: the sandboxed loopback/lab fetcher may only be used
        # when the mission target itself is loopback OR a lab-private range
        # (Docker bridge 172.17/16, standard RFC1918, etc). Never for
        # arbitrary remote/internet targets.
        _req_target = (req.target or "").strip()
        if _req_target:
            _host_part = _req_target.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
            _target_is_lab = _host_part in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "localhost.localdomain")
            if not _target_is_lab and _host_part:
                import ipaddress as _ipa
                try:
                    _tip = _ipa.ip_address(_host_part)
                    _target_is_lab = _tip.is_private
                except ValueError:
                    pass
            if not _target_is_lab:
                raise GateDenied(
                    f"local_http_fetch: mission target {_req_target!r} does not permit localhost "
                    "access (not a loopback or lab-private address — use this tool only for local/lab targets)")

    if tool == "browser_observe":
        # P5 scope: browser navigation is clamped to the mission target's own
        # host (scheme + host + port equality). Stricter than the SSRF policy
        # alone: the driver also intercepts every request (incl. redirects
        # and subresources) and aborts anything that leaves this host.
        _req_target = (req.target or "").strip()
        if not _req_target:
            raise GateDenied("browser_observe requires a mission target")
        _argv_url = next((a for a in (argv or []) if a.startswith(("http://", "https://"))), "")
        if not _argv_url:
            raise GateDenied("browser_observe requires an http(s) URL argument")
        from urllib.parse import urlsplit
        _target_norm = _req_target if "://" in _req_target else f"http://{_req_target}"
        _th = (urlsplit(_target_norm).hostname or "").lower().rstrip(".")
        _uh = (urlsplit(_argv_url).hostname or "").lower().rstrip(".")
        if not _th or not _uh or _uh != _th:
            raise GateDenied(
                f"browser_observe URL {_argv_url[:60]!r} is not on the mission target host")
        _tp = urlsplit(_target_norm).port
        _up = urlsplit(_argv_url).port
        if _tp is not None and _up is not None and _tp != _up:
            raise GateDenied(
                f"browser_observe URL port {_up} differs from mission target port {_tp}")

    if tool in ("tcp_interact", "tcp_client", "tcp_hex"):
        if len(positional_values) < 2:
            raise GateDenied(f"{tool} requires host and port arguments")
        host_arg = positional_values[0]
        port_arg = positional_values[1]
        try:
            norm_host = _normalize_scope_host(host_arg)
        except ValueError as e:
            raise GateDenied(f"{tool}: malformed destination host {host_arg!r}: {e}")

        _is_loopback = (
            norm_host in ("127.0.0.1", "localhost", "::1", "0.0.0.0", "localhost.localdomain")
            or norm_host.startswith("127.")
        )
        if not _is_loopback:
            import ipaddress as _ipa
            try:
                _tip = _ipa.ip_address(norm_host)
                _is_loopback = _tip.is_loopback
            except ValueError:
                pass

        if not _is_loopback:
            has_explicit_scope = (
                req.target_scope
                and bool(req.target_scope.hosts or req.target_scope.networks)
            )
            if has_explicit_scope and not req.target_scope.contains(norm_host):
                raise GateDenied(f"{tool}: destination {norm_host!r} is outside authorized mission scope")
            elif req.target and not req.target_scope.contains(norm_host):
                raise GateDenied(f"{tool}: destination {norm_host!r} is outside authorized mission scope")

        if _is_loopback and not req.require_hitl:
            return ValidatedExecRequest(
                argv=tuple(argv), tool=tool, risk=spec.risk,
                user=req.user or "system", source=req.source,
                target=req.target or f"{norm_host}:{port_arg}",
                reason=req.reason, require_hitl=False, no_hitl=True,
                original_command=shlex.join(argv),
            )

    if tool == "iptables":
        # Blue-team firewall actions are typed and audited: chain/target/source/
        # interface are validated here; -F/-P and unknown chains are denied.
        if "-F" in rest or "-P" in rest:
            raise GateDenied("iptables -F/-P are not allowed through the gate")
        for _flag, _label in (("-A", "add"), ("-D", "delete")):
            if _flag in rest:
                _idx = rest.index(_flag)
                _chain = rest[_idx + 1] if _idx + 1 < len(rest) else ""
                if _chain not in ("INPUT", "OUTPUT", "FORWARD"):
                    raise GateDenied(f"iptables chain not allowed: {_chain!r}")
        if "-j" in rest:
            _jdx = rest.index("-j")
            _target = rest[_jdx + 1] if _jdx + 1 < len(rest) else ""
            if _target not in ("DROP", "ACCEPT", "REJECT"):
                raise GateDenied(f"iptables target not allowed: {_target!r}")
        if "-s" in rest:
            _sdx = rest.index("-s")
            _src = rest[_sdx + 1] if _sdx + 1 < len(rest) else ""
            try:
                import ipaddress
                ipaddress.ip_address(_src)
            except ValueError:
                raise GateDenied(f"iptables -s must be an IP address, got {_src!r}")
        if "-i" in rest:
            _idx2 = rest.index("-i")
            _iface = rest[_idx2 + 1] if _idx2 + 1 < len(rest) else ""
            if _iface != "lo":
                raise GateDenied(f"iptables -i must be lo, got {_iface!r}")
        _risk = RiskClass.DESTRUCTIVE if ("-A" in rest or "-D" in rest) else RiskClass.PRIVILEGED
        return ValidatedExecRequest(
            argv=tuple(argv), tool=tool, risk=_risk,
            user=req.user or "system", source=req.source, target=req.target,
            reason=req.reason, require_hitl=True, original_command=shlex.join(argv),
            approval_token=getattr(req, "approval_token", None),
            require_token=getattr(req, "require_token", False),
            mission_id=getattr(req, "mission_id", None))

    validated_sudo_secret: Optional[str] = None
    if tool == "ssh" and req_sudo_pw is not None:
        validated_sudo_secret = _validate_sudo_secret(req_sudo_pw)
        if getattr(req, "stdin_input", None) is not None:
            raise GateDenied(
                "Cannot combine explicit stdin_input with out-of-band remote sudo_password"
            )
        argv = _prepare_ssh_remote_sudo_argv(list(argv))

    return ValidatedExecRequest(
        argv=tuple(argv),
        tool=tool,
        risk=spec.risk,
        user=req.user or "system",
        source=req.source,
        target=req.target,
        reason=req.reason,
        require_hitl=req.require_hitl,
        original_command=shlex.join(argv),
        vault_headers=getattr(req, "vault_headers", None),
        approval_token=getattr(req, "approval_token", None),
        require_token=getattr(req, "require_token", False),
        mission_id=getattr(req, "mission_id", None),
        sudo_password=validated_sudo_secret,
    )


# ── HITL ──────────────────────────────────────────────────────────────────────

async def _request_hitl(command_repr: str, reason: str, user: str) -> bool:
    try:
        from app.nexus.enterprise.gate import approval_store
        return await approval_store.request_approval(f"{reason} :: {command_repr}", user=user)
    except Exception:
        return False


# ── Audit (P1-G) ──────────────────────────────────────────────────────────────

def audit_exec_event(vreq: ValidatedExecRequest, *, decision: str,
                     hitl: str = "none", result: Optional[Dict[str, Any]] = None,
                     error: Optional[str] = None) -> None:
    """Emit a structured audit event. Never includes passwords/keys/tokens."""
    try:
        from app.services.audit import log_action, audit_event
        ev = {
            "actor": vreq.user,
            "source": vreq.source,
            "tool": vreq.tool,
            "argv": list(vreq.argv),
            "target": vreq.target,
            "risk_class": vreq.risk.value,
            "decision": decision,           # allow | deny
            "hitl": hitl,                   # none | approved | denied | timeout
            "result": (result or {}).get("returncode"),
            "error": error,
        }
        audit_event(vreq.user, f"exec:{vreq.source}:{vreq.tool}", ev)
    except Exception:
        pass


# ── Executor ──────────────────────────────────────────────────────────────────

def _parse_local_http_fetch_args(argv: List[str], timeout: int = 30) -> Tuple[str, str, Optional[str], Dict[str, str], int, int]:
    args = list(argv[1:]) if argv and argv[0] == "local_http_fetch" else list(argv)
    # Normalize positional arguments: local_http_fetch 127.0.0.1 3000 / or 127.0.0.1:3000/path
    if len(args) >= 3 and not args[0].startswith("-") and not args[0].startswith("http") and args[1].isdigit() and (args[2].startswith("/") or args[2] == "/"):
        args = [f"http://{args[0]}:{args[1]}{args[2]}"] + args[3:]
    elif len(args) >= 1 and not args[0].startswith("-") and not args[0].startswith("http"):
        if ":" in args[0] or args[0].startswith("localhost") or args[0].startswith("127."):
            args = [f"http://{args[0]}"] + args[1:]
    method = "GET"
    body = None
    headers = None
    max_bytes = 300_000
    fetch_timeout = min(int(timeout or 30), 30)
    url = ""
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-u", "--url") and i + 1 < len(args):
            url = args[i + 1]
            i += 2
            continue
        if a in ("-m", "--method") and i + 1 < len(args):
            method = args[i + 1]
            i += 2
            continue
        if a == "--data" and i + 1 < len(args):
            body = args[i + 1]
            i += 2
            continue
        if a == "--max-bytes" and i + 1 < len(args):
            try:
                max_bytes = int(args[i + 1])
            except ValueError:
                pass
            i += 2
            continue
        if a in ("--timeout", "--max-time") and i + 1 < len(args):
            try:
                fetch_timeout = min(int(args[i + 1]), 30)
            except ValueError:
                pass
            i += 2
            continue
        if a == "--headers":
            if i + 1 < len(args):
                next_arg = args[i + 1]
                if next_arg.startswith(("http://", "https://", "-")):
                    i += 1
                    continue
                try:
                    parsed_h = json.loads(next_arg)
                    if isinstance(parsed_h, dict):
                        headers = parsed_h
                    elif isinstance(parsed_h, list):
                        headers = {}
                        for item in parsed_h:
                            if ":" in str(item):
                                hk, hv = str(item).split(":", 1)
                                headers[hk.strip()] = hv.strip()
                except Exception:
                    if ":" in next_arg:
                        hk, hv = next_arg.split(":", 1)
                        headers = {hk.strip(): hv.strip()}
                    else:
                        headers = None
                i += 2
                continue
            else:
                i += 1
                continue
        if a in ("-I", "--head"):
            method = "HEAD"
            i += 1
            continue
        if a in ("-i", "--include"):
            i += 1
            continue
        if a in ("-v", "--verbose", "-s", "--silent", "-q", "--quiet", "-k", "--insecure"):
            i += 1
            continue
        if a.startswith("-"):
            i += 1
            continue
        if not url:
            url = a
        i += 1
    return url, method, body, dict(headers or {}), max_bytes, fetch_timeout


async def _exec_local_http_fetch(argv: List[str], timeout: int = 30,
                                 vault_headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Real execution for the typed ``local_http_fetch`` capability: an
    SSRF-policy-enforcing HTTP client. Never spawns a subprocess."""
    from app.core.url_policy import fetch_with_policy, SSRFError
    url, method, body, headers, max_bytes, fetch_timeout = _parse_local_http_fetch_args(argv, timeout)

    _vault_injected = False
    if vault_headers:
        headers = dict(headers or {})
        for _hk, _hv in vault_headers.items():
            if _hk in ("Authorization", "Cookie") and isinstance(_hv, str) and _hv:
                if _hk not in headers:
                    headers[_hk] = _hv
                    _vault_injected = True
    if not url:
        return {"returncode": 1, "stdout": "", "stderr": "local_http_fetch: no URL provided",
                "output": "local_http_fetch: no URL provided"}
    try:
        headers = dict(headers or {})
        _has_ct = any(str(k).lower() == "content-type" for k in headers)
        if body is not None and method.upper() in ("POST", "PUT", "PATCH") \
                and not _has_ct:
            # P17: JSON-looking bodies pass through raw with the JSON content
            # type — JSON-API probing (NoSQLi operators, REST logins) no
            # longer requires the caller to know the --headers trick. Any
            # other body keeps the classic form encoding.
            if body.lstrip().startswith(("{", "[")):
                headers["Content-Type"] = "application/json"
            else:
                from urllib.parse import urlencode
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                body = urlencode({part.split("=", 1)[0]: part.split("=", 1)[1] if "=" in part else ""
                                  for part in body.split("&")})
        resp = await fetch_with_policy(url, method=method, body=body,
                                       headers=headers, timeout=fetch_timeout,
                                       max_bytes=max_bytes, allow_loopback=True)
        status = int(resp.get("status") or 0)
        ok = 100 <= status < 600
        resp_headers = resp.get("headers", {}) or {}
        ct = ""
        for hk, hv in resp_headers.items():
            if str(hk).lower() == "content-type":
                ct = str(hv)
                break
        resp_body = resp.get("body", "") or ""
        import hashlib
        resp_hash = hashlib.sha256(resp_body.encode("utf-8", errors="replace")).hexdigest()[:16]
        return {
            "returncode": 0 if ok else 1,
            # P15: explicit target HTTP status — lets downstream
            # classification distinguish an authoritative application
            # refusal from a tool crash.
            "http_status": status,
            # P17: fact of vault injection (never the value)
            "vault_injected": _vault_injected,
            "stdout": resp_body,
            "stderr": "" if (200 <= status < 400) else f"HTTP {status}",
            "output": resp_body,
            "headers": resp_headers,
            "content_type": ct,
            "response_hash": resp_hash,
            "final_url": resp.get("final_url", url),
        }
    except SSRFError as e:
        return {"returncode": -2, "stdout": "", "stderr": f"[POLICY] {e}",
                "output": f"[POLICY] {e}"}
    except Exception as e:
        return {"returncode": 1, "stdout": "", "stderr": str(e), "output": str(e)}


async def _exec_browser_observe(argv: List[str], timeout: int = 120,
                                vault_headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Real execution for the typed ``browser_observe`` capability: one
    bounded, metadata-first observation of a single in-scope page via the
    CDP driver (app/services/browser_agent.py). The step was already
    validated: host equality with the mission target, URL policy, no shell
    operators. The driver re-applies URL policy and clamps redirects and
    subresources to the observed host; cookie values never leave the
    browser."""
    url = argv[-1] if argv else ""
    if not url:
        return {"returncode": 1, "stdout": "", "stderr": "browser_observe: no URL provided",
                "output": "browser_observe: no URL provided"}
    t0 = time.time()
    try:
        from app.services.browser_agent import observe_mission_page
        from app.nexus.browser_intelligence import (
            BROWSER_MAX_SECONDS, BROWSER_PAGE_TIMEOUT_MS)
        _page_ms = min(BROWSER_PAGE_TIMEOUT_MS, timeout * 1000)
        observe_kwargs = {
            "timeout_ms": _page_ms,
            "max_requests": min(60, int(BROWSER_MAX_SECONDS * 2)),
        }
        # Keep the direct observer callable compatible with metadata-only
        # implementations that predate authenticated browser sessions.
        if vault_headers:
            observe_kwargs["extra_headers"] = vault_headers
        dump = await observe_mission_page(url, **observe_kwargs)
        return {
            "returncode": 0,
            "stdout": dump,
            "output": dump,
            "stderr": "",
            "execution_time": round(time.time() - t0, 2),
        }
    except Exception as e:
        return {"returncode": 1, "stdout": "",
                "stderr": f"[browser] error {e}",
                "output": f"[browser] error {e}",
                "execution_time": round(time.time() - t0, 2)}


async def _exec_tcp_interact(argv: List[str], timeout: int = 10,
                             stdin_input: Optional[str] = None) -> Dict[str, Any]:
    """Execute typed tcp_interact via tcp_interact_service under controlled conditions."""
    from app.services.tcp_interact_service import tcp_interact, parse_steps
    host = argv[1]
    port = int(argv[2])
    steps_json = None
    to = timeout
    i = 3
    while i < len(argv):
        if argv[i] == "--steps" and i + 1 < len(argv):
            steps_json = argv[i + 1]
            i += 2
        elif argv[i] == "--timeout" and i + 1 < len(argv):
            try:
                to = float(argv[i + 1])
            except ValueError:
                pass
            i += 2
        else:
            i += 1
    if not steps_json and stdin_input:
        steps_json = stdin_input
    if not steps_json:
        return {"returncode": 1, "stdout": "", "stderr": "tcp_interact: missing steps",
                "output": "[!] tcp_interact: missing steps"}
    try:
        steps = parse_steps(steps_json)
        res = await tcp_interact(host, port, steps, timeout=float(to))
        out_str = json.dumps(res, indent=2)
        return {"returncode": 0, "stdout": out_str, "stderr": "", "output": out_str}
    except PermissionError as e:
        return {"returncode": 1, "stdout": "", "stderr": str(e),
                "output": f"[!] {e}"}
    except Exception as e:
        return {"returncode": 1, "stdout": "", "stderr": str(e),
                "output": f"[!] tcp error: {e}"}


async def _exec_tcp_client(argv: List[str], timeout: int = 10,
                           stdin_input: Optional[str] = None) -> Dict[str, Any]:
    """Execute typed tcp_client via tcp_interact_service."""
    from app.services.tcp_interact_service import tcp_request
    host = argv[1]
    port = int(argv[2])
    data = stdin_input or ""
    to = timeout
    i = 3
    while i < len(argv):
        if argv[i] == "--data" and i + 1 < len(argv):
            data = argv[i + 1]
            i += 2
        elif argv[i] == "--timeout" and i + 1 < len(argv):
            try:
                to = float(argv[i + 1])
            except ValueError:
                pass
            i += 2
        else:
            i += 1
    try:
        res = await tcp_request(host, port, send_data=data, timeout=float(to))
        out_str = res.get("output", "")
        return {"returncode": 0, "stdout": out_str, "stderr": "", "output": out_str}
    except PermissionError as e:
        return {"returncode": 1, "stdout": "", "stderr": str(e),
                "output": f"[!] {e}"}
    except Exception as e:
        return {"returncode": 1, "stdout": "", "stderr": str(e),
                "output": f"[!] tcp error: {e}"}


async def _exec_tcp_hex(argv: List[str], timeout: int = 10) -> Dict[str, Any]:
    """Execute typed tcp_hex via tcp_interact_service."""
    from app.services.tcp_interact_service import tcp_hex
    host = argv[1]
    port = int(argv[2])
    to = timeout
    i = 3
    while i < len(argv):
        if argv[i] == "--timeout" and i + 1 < len(argv):
            try:
                to = float(argv[i + 1])
            except ValueError:
                pass
            i += 2
        else:
            i += 1
    try:
        res = await tcp_hex(host, port, timeout=float(to))
        out_str = res.get("hex", "")
        return {"returncode": 0, "stdout": out_str, "stderr": "", "output": out_str}
    except PermissionError as e:
        return {"returncode": 1, "stdout": "", "stderr": str(e),
                "output": f"[!] {e}"}
    except Exception as e:
        return {"returncode": 1, "stdout": "", "stderr": str(e),
                "output": f"[!] tcp error: {e}"}


async def _run_argv(argv: List[str], timeout: int,
                    callback: Optional[Callable] = None,
                    vault_headers: Optional[Dict[str, str]] = None,
                    stdin_input: Optional[str] = None,
                    ssh_password: Optional[str] = None) -> Dict[str, Any]:
    """Launch argv without a shell (create_subprocess_exec form)."""
    if argv and argv[0] == "local_http_fetch":
        return await _exec_local_http_fetch(argv, timeout=timeout,
                                            vault_headers=vault_headers)
    if argv and argv[0] == "sandbox_python":
        from app.services.container_runner import run_in_sandbox
        script_arg = next((a for a in argv[1:] if not a.startswith("-")), "")
        extra_args = [a for a in argv[1:] if a != script_arg]
        async def _sandbox_cb(chunk: str) -> None:
            if callback:
                await callback("tool_output", {"output": chunk})
        return await run_in_sandbox(script_arg, argv=extra_args, timeout=timeout, callback=_sandbox_cb)
    if argv and argv[0] == "http_request":
        from app.core.http_request import run_http_request
        return await run_http_request(argv)
    if argv and argv[0] == "browser_observe":
        return await _exec_browser_observe(argv, timeout=timeout, vault_headers=vault_headers)
    if argv and argv[0] == "tcp_interact":
        return await _exec_tcp_interact(argv, timeout=timeout, stdin_input=stdin_input)
    if argv and argv[0] == "tcp_client":
        return await _exec_tcp_client(argv, timeout=timeout, stdin_input=stdin_input)
    if argv and argv[0] == "tcp_hex":
        return await _exec_tcp_hex(argv, timeout=timeout)
    if argv and vault_headers:
        tool_name = argv[0]
        # Fix #7: Central safe translation layer for external scanners and HTTP tools
        if tool_name in ("curl", "ffuf", "dirsearch", "nuclei", "sqlmap"):
            _tool_argv = list(argv)
            for _hk, _hv in vault_headers.items():
                if _hk in ("Authorization", "Cookie") and isinstance(_hv, str) and _hv:
                    if not any(f"{_hk.lower()}:" in a.lower() for a in _tool_argv):
                        _tool_argv[1:1] = ["-H", f"{_hk}: {_hv}"]
            argv = _tool_argv
    # When container isolation is enforced, unisolated host subprocess execution is strictly refused.
    _is_container_iso = (
        getattr(config, "AEGISCORE_CONTAINER_ISOLATION", False)
        or os.environ.get("AEGISCORE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
        or os.environ.get("HEXSTRIKE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
    )
    if _is_container_iso:
        raise GateDenied(
            f"Container isolation is enforced: host subprocess execution of {argv[0]!r} is prohibited. "
            "Execute within isolated container using sandbox_python or an authorized in-process tool."
        )

    from app.services.kali import run_kali_tool
    kali_kwargs: Dict[str, Any] = {}
    if stdin_input is not None:
        kali_kwargs["stdin_input"] = stdin_input
    if ssh_password is not None:
        kali_kwargs["fd_secret"] = ssh_password
    if callback is None:
        return await run_kali_tool(argv, timeout=timeout, **kali_kwargs)
    async def _stream(chunk: str) -> None:
        await callback("tool_output", {"output": chunk})
    return await run_kali_tool(argv, timeout=timeout, callback=_stream, **kali_kwargs)


async def exec_gate(req: ExecRequest, *, callback: Optional[Callable] = None,
                    audit: bool = True, skip_hitl: bool = False) -> Dict[str, Any]:
    """Full pipeline: validate → HITL → execute → audit.

    Returns executor result enriched with ``gated`` True and policy metadata.
    Raises :class:`GateDenied` on policy rejection.
    """
    start = time.time()
    try:
        vreq = validate_exec_request(req)
    except GateDenied as e:
        # Denials must always be audited (P1-G).
        try:
            from app.services.audit import audit_event
            audit_event(req.user or "system", "exec:denied",
                        {"actor": req.user or "system", "source": req.source,
                         "tool": req.argv[0] if req.argv else "", "argv": list(req.argv),
                         "target": req.target, "decision": "deny", "hitl": "none",
                         "risk_class": "rejected", "error": str(e)})
        except Exception:
            pass
        raise

    if audit:
        audit_exec_event(vreq, decision="validate", hitl="none")

    _inprocess_or_container_caps = (
        "local_http_fetch",
        "sandbox_python",
        "http_request",
        "browser_observe",
        "tcp_interact",
        "tcp_client",
        "tcp_hex",
    )
    _is_container_iso = (
        getattr(config, "AEGISCORE_CONTAINER_ISOLATION", False)
        or os.environ.get("AEGISCORE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
        or os.environ.get("HEXSTRIKE_CONTAINER_ISOLATION", "").lower() in ("1", "true", "yes")
    )
    if _is_container_iso and vreq.argv and vreq.argv[0] not in _inprocess_or_container_caps:
        _iso_err = (
            f"Container isolation is enforced: host subprocess execution of {vreq.argv[0]!r} is prohibited. "
            "Execute within isolated container using sandbox_python or an authorized in-process tool."
        )
        if audit:
            audit_exec_event(vreq, decision="deny", hitl="none", error=_iso_err)
        raise GateDenied(_iso_err)

    hitl_result = "none"
    from app.core.unrestricted import is_production_deployment
    # Security invariant: unrestricted-mode configuration can NEVER disable HITL,
    # and skip_hitl is never honored in production, for PRIVILEGED/DESTRUCTIVE
    # operations, when a cryptographic token is required/supplied, or outside
    # verified pytest/ssh-retry internal paths.
    _effective_skip_hitl = bool(
        skip_hitl
        and not getattr(vreq, "require_token", False)
        and not getattr(vreq, "approval_token", None)
        and not is_production_deployment()
        and vreq.risk not in (RiskClass.PRIVILEGED, RiskClass.DESTRUCTIVE)
        and (
            bool(os.environ.get("PYTEST_CURRENT_TEST"))
            or vreq.source in ("planner:ssh-retry", "planner:sudo-retry")
        )
    )
    if vreq.hitl_required and not _effective_skip_hitl:
        if vreq.approval_token or getattr(vreq, "require_token", False):
            if not vreq.approval_token:
                if audit:
                    audit_exec_event(vreq, decision="deny", hitl="denied", error="Missing required HITL approval token")
                raise GateDenied(f"Execution denied: Missing required HITL approval token for {vreq.original_command!r}")

            from app.nexus.enterprise.gate import verify_hitl_approval_token
            from app.core.tenant_context import get_current_tenant_context

            ambient_ctx = get_current_tenant_context()
            org_id = ambient_ctx.organization_id if ambient_ctx and ambient_ctx.is_valid else ""
            ws_id = ambient_ctx.workspace_id if ambient_ctx and ambient_ctx.is_valid else ""
            expected_mission = getattr(vreq, "mission_id", None)
            expected_target = vreq.target or None

            valid, err, payload = verify_hitl_approval_token(
                token=vreq.approval_token,
                expected_action=vreq.original_command,
                expected_organization_id=org_id,
                expected_workspace_id=ws_id,
                expected_mission_id=expected_mission,
                expected_target=expected_target,
                strict_context=True,
            )
            if not valid:
                if audit:
                    audit_exec_event(vreq, decision="deny", hitl="denied", error=f"HITL token verification failed: {err}")
                raise GateDenied(f"Execution denied: HITL approval token invalid ({err}) for {vreq.original_command!r}")
            approved = True
            hitl_result = "approved"
            audit_exec_event(vreq, decision="hitl", hitl=hitl_result)
        else:
            approved = await _request_hitl(
                vreq.original_command,
                f"risk={vreq.risk.value} source={vreq.source}",
                vreq.user,
            )
            hitl_result = "approved" if approved else ("timeout" if approved is None else "denied")
            audit_exec_event(vreq, decision="hitl", hitl=hitl_result)
            if not approved:
                if audit:
                    audit_exec_event(vreq, decision="deny", hitl=hitl_result, error="HITL denied")
                raise GateDenied(f"Execution denied: HITL approval not granted for {vreq.original_command!r}")

    # P17/P1-F: optional kwargs are passed ONLY when present, so legacy
    # _run_argv implementations (and test doubles) with the original
    # signature keep working unchanged.
    _vault_headers = getattr(vreq, "vault_headers", None)
    _stdin = getattr(req, "stdin_input", None)
    _ssh_pw = getattr(vreq, "ssh_password", None)
    _sudo_pw = getattr(vreq, "sudo_password", None)
    _sudo_stdin = f"{_sudo_pw}\n" if _sudo_pw is not None else None
    run_kwargs: Dict[str, Any] = {}
    if _vault_headers:
        run_kwargs["vault_headers"] = _vault_headers
    if _sudo_stdin is not None:
        run_kwargs["stdin_input"] = _sudo_stdin
    elif _stdin:
        run_kwargs["stdin_input"] = _stdin
    if _ssh_pw is not None:
        run_kwargs["ssh_password"] = _ssh_pw
    try:
        result = await _run_argv(list(vreq.argv), timeout=req.timeout, callback=callback, **run_kwargs)
    finally:
        _ssh_pw = None
        _sudo_pw = None
        _sudo_stdin = None
        run_kwargs.pop("stdin_input", None)
        run_kwargs.pop("ssh_password", None)
    result["gated"] = True
    result["source"] = vreq.source
    result["risk_class"] = vreq.risk.value
    result["elapsed"] = round(time.time() - start, 2)

    if audit:
        audit_exec_event(vreq, decision="allow", hitl=hitl_result, result=result)
    return result
