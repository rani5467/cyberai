import asyncio
import logging
import re
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status as http_status
from sqlalchemy.orm import Session
from app.db import models, session
from app.api.auth import get_current_user
from app.core.deps import require_admin, require_user
from app.core.tenant_context import (
    TenantContext,
    background_tenant_context,
    require_workspace,
)
from app.services import kali
from app.services.audit import log_action
from app.core.rate_limiter import limiter
from app.api.ws import broadcast
import shlex

_logger = logging.getLogger(__name__)

router = APIRouter(prefix="/terminal", tags=["terminal"])

ALLOWED_COMMANDS = {
    # Reconnaissance / Scanning
    "nmap", "masscan", "rustscan",
    "nikto", "whatweb", "wpscan", "gobuster", "dirb", "dirbuster", "ffuf", "wfuzz", "dalfox", "nuclei",
    "enum4linux", "fierce", "dnsenum", "dnsrecon", "whois", "dig", "host", "nslookup", "theHarvester", "recon-ng",
    "ping", "traceroute", "arp-scan", "netdiscover",
    "run_nmap", "run_feroxbuster", "run_httpx", "run_dirsearch", "run_katana",
    "feroxbuster", "httpx", "dirsearch", "katana",
    # Exploitation
    "sqlmap", "hydra", "medusa", "hashcat", "john", "crunch", "searchsploit",
    "msfvenom",
    # Wireless — aircrack-ng suite
    "aircrack-ng", "airmon-ng", "airodump-ng", "aireplay-ng", "airdecap-ng",
    "airdecloak-ng", "airolib-ng", "besside-ng", "easside-ng", "packetforge-ng",
    "airbase-ng", "airtun-ng", "airserv-ng", "buddy-ng", "ivstools", "airdriver-ng",
    # Wireless — WPA/WPS
    "reaver", "wash", "bully", "pixiewps", "cowpatty", "asleap", "eapmd5pass",
    # Wireless — handshake capture
    "hcxdumptool", "hcxpcapngtool",
    # Wireless — deauth/jamming
    "mdk3", "mdk4",
    # Wireless — automated
    "wifite",
    # Wireless — MAC
    "macchanger",
    # Network
    "iw", "ip", "iwconfig", "iwlist", "iwgetid", "ss", "netstat", "route", "iproute2",
    "rfkill", "ethtool", "wpa_supplicant", "wpa_passphrase", "wpa_cli", "wpa_sycophant",
    "hostapd", "dnsmasq", "dhclient", "dhcpcd",
    "openssl", "ssh", "sshpass", "ssh-keygen",
    # Bluetooth
    "hcitool", "hcidump", "bluelog", "blueranger", "bluesnarfer", "blue_hydra", "gatttool",
    "sdptool", "hciconfig", "hcirename",
    # Remote access (pentesting) — ncat/socat schemas forbid exec/tunnel primitives
    "sshpass", "socat", "ncat", "proxychains",
    # TCP multi-step interaction protocol
    "tcp_interact",
    "curl", "wget",
    # Frameworks
    "bettercap", "kismet", "kismet_capture", "kismet_logtools",
    # Forensics / RE
    "tshark", "tcpdump", "capinfos",
    "strings", "binwalk", "exiftool", "file",
    "objdump", "nm", "readelf", "gdb", "radare2", "r2",
    # Utility
    "ls", "cat", "grep", "awk", "sed", "echo", "whoami", "id", "env",
    "find", "locate", "which", "head", "tail", "sort", "uniq", "wc",
    "cut", "tr", "base64", "md5sum", "sha1sum", "sha256sum",
    "xargs", "printf", "bc", "expr",
    # File operations
    "mkdir", "cp", "mv", "touch", "rm", "ln", "tee",
    # Archive/compression
    "unzip", "zipinfo", "tar", "gzip", "gunzip", "bunzip2", "7z", "7za", "7zr",
    "xz", "unxz",
    # Binary/hex
    "xxd", "hexdump", "od",
}

_INJECTION_PATTERNS = re.compile(r'[;&|`$(){}\n]')

COMMAND_CATEGORIES = {
    "Reconnaissance": [
        "nmap", "masscan", "rustscan", "nikto", "whatweb", "wpscan", "gobuster", "dirb",
        "dirbuster", "ffuf", "wfuzz", "dalfox", "nuclei", "enum4linux", "fierce", "dnsenum",
        "dnsrecon", "whois", "dig", "host", "nslookup", "theHarvester", "recon-ng",
        "ping", "traceroute", "arp-scan", "netdiscover", "feroxbuster", "httpx", "dirsearch", "katana"
    ],
    "Exploitation": [
        "sqlmap", "hydra", "medusa", "hashcat", "john", "crunch", "searchsploit", "msfvenom"
    ],
    "Wireless": [
        "aircrack-ng", "airmon-ng", "airodump-ng", "aireplay-ng", "airdecap-ng",
        "airdecloak-ng", "airolib-ng", "besside-ng", "easside-ng", "packetforge-ng",
        "airbase-ng", "airtun-ng", "airserv-ng", "buddy-ng", "ivstools", "airdriver-ng",
        "reaver", "wash", "bully", "pixiewps", "cowpatty", "asleap", "eapmd5pass",
        "hcxdumptool", "hcxpcapngtool", "mdk3", "mdk4", "wifite", "macchanger"
    ],
    "Network": [
        "iw", "ip", "iwconfig", "iwlist", "iwgetid", "ss", "netstat", "route", "iproute2",
        "rfkill", "ethtool", "wpa_supplicant", "wpa_passphrase", "wpa_cli", "wpa_sycophant",
        "hostapd", "dnsmasq", "dhclient", "dhcpcd", "openssl", "ssh", "sshpass", "ssh-keygen",
        "socat", "ncat", "proxychains", "curl", "wget", "tcp_interact", "bettercap", "kismet"
    ],
    "Bluetooth": [
        "hcitool", "hcidump", "bluelog", "blueranger", "bluesnarfer", "blue_hydra",
        "gatttool", "sdptool", "hciconfig", "hcirename"
    ],
    "Forensics & RE": [
        "tshark", "tcpdump", "capinfos", "strings", "binwalk", "exiftool", "file",
        "objdump", "nm", "readelf", "gdb", "radare2", "r2"
    ],
    "Utility": [
        "ls", "cat", "grep", "awk", "sed", "echo", "whoami", "id", "env",
        "find", "locate", "which", "head", "tail", "sort", "uniq", "wc",
        "cut", "tr", "base64", "md5sum", "sha1sum", "sha256sum",
        "xargs", "printf", "bc", "expr", "mkdir", "cp", "mv", "touch", "rm", "ln", "tee",
        "unzip", "zipinfo", "tar", "gzip", "gunzip", "bunzip2", "7z", "7za", "7zr",
        "xz", "unxz", "xxd", "hexdump", "od"
    ]
}

@router.get("/commands")
async def get_allowed_commands(user=Depends(get_current_user)):
    """Return categorized catalog of allowed terminal commands for autocomplete and hinting."""
    return {
        "commands": sorted(list(ALLOWED_COMMANDS)),
        "categories": COMMAND_CATEGORIES,
        "total": len(ALLOWED_COMMANDS)
    }

def _resolve_terminal_scope(
    ctx: TenantContext,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> tuple[str, str]:
    ctx.validate()
    if not ctx.organization_id or not str(ctx.organization_id).strip():
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail="TENANT_ORGANIZATION_REQUIRED: Active organization context required",
        )
    if not ctx.workspace_id or not str(ctx.workspace_id).strip():
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail="TENANT_WORKSPACE_REQUIRED: Active workspace context required",
        )
    org_id = str(ctx.organization_id).strip()
    ws_id = str(ctx.workspace_id).strip()
    if organization_id is not None and str(organization_id).strip() != org_id:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Explicit organization_id does not match active TenantContext",
        )
    if workspace_id is not None and str(workspace_id).strip() != ws_id:
        raise HTTPException(
            status_code=http_status.HTTP_403_FORBIDDEN,
            detail="CROSS_TENANT_DENIED: Explicit workspace_id does not match active TenantContext",
        )
    return org_id, ws_id


async def _suggest_with_verified_context(
    command_str: str,
    output_snippet: str,
    user_id: int,
    organization_id: str,
    workspace_id: str,
    request_id: Optional[str] = None,
) -> None:
    """Generate and broadcast AI terminal suggestion under a DB-revalidated TenantContext."""
    from app.services import ai_service

    bg_db = session.SessionLocal()
    try:
        with background_tenant_context(
            db=bg_db,
            user_id=user_id,
            organization_id=organization_id,
            workspace_id=workspace_id,
            request_id=request_id,
        ) as bg_ctx:
            analysis_prompt = (
                f"Command: {command_str}\n"
                f"Output: {output_snippet}\n\n"
                "Task: Provide a 1-sentence tactical suggestion for the next command. "
                "Use <|execute|> for the suggested command."
            )
            ai_res = await ai_service.call_local_gemma(analysis_prompt)
            suggestion = ai_res.get("response", "Command execution logged.")
            next_cmd = ai_res.get("command", "")
            await broadcast(
                "terminal",
                {
                    "type": "AI_SUGGESTION",
                    "suggestion": suggestion,
                    "next_command": next_cmd,
                },
                organization_id=bg_ctx.organization_id,
                workspace_id=bg_ctx.workspace_id,
            )
    except Exception as _e:
        _logger.warning("AI suggestion call failed: %s", _e)
    finally:
        bg_db.close()


@router.get("/history")
async def get_terminal_history(
    limit: int = 50,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    user=Depends(get_current_user),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Retrieve terminal command executions strictly scoped to active organization and workspace."""
    org_id, ws_id = _resolve_terminal_scope(ctx, organization_id, workspace_id)
    query = (
        db.query(models.AuditLog)
        .filter(
            models.AuditLog.action == "terminal_exec",
            models.AuditLog.organization_id == org_id,
            models.AuditLog.workspace_id == ws_id,
        )
        .order_by(models.AuditLog.id.desc())
    )

    user_role = getattr(user, "role", "")
    username = getattr(user, "username", "")
    if user_role != "admin" and username != "root":
        query = query.filter(models.AuditLog.username == username)

    logs = query.limit(min(max(1, limit), 100)).all()
    return {
        "history": [
            {
                "id": l.id,
                "command": l.command,
                "status": l.status,
                "target": l.target,
                "username": l.username,
                "timestamp": l.timestamp.isoformat() if l.timestamp else None,
            }
            for l in logs
        ],
        "total": len(logs),
    }


@router.post("/exec")
@limiter.limit("30/minute")
async def terminal_exec(
    request: Request,
    body: dict,
    user: models.User = Depends(require_admin),
    ctx: TenantContext = Depends(require_workspace),
    db: Session = Depends(session.get_db),
):
    """Execute Kali Linux command (restricted to security tools).

    Every command is validated by the central execution gate (typed argv
    schemas, risk classification, HITL for non-SAFE_READ classes).
    """
    org_id, ws_id = _resolve_terminal_scope(
        ctx,
        body.get("organization_id") if isinstance(body, dict) else None,
        body.get("workspace_id") if isinstance(body, dict) else None,
    )
    command_str = body.get("command", "").strip()
    now_iso = datetime.now().isoformat()
    if not command_str:
        return {"output": "", "status": "empty", "timestamp": now_iso}

    if _INJECTION_PATTERNS.search(command_str):
        log_action(
            user.username,
            "terminal_exec",
            command=command_str,
            status="blocked",
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
            db=db,
        )
        return {
            "output": "Command rejected: shell metacharacters not allowed in terminal endpoint",
            "status": "blocked",
            "command": command_str,
            "timestamp": now_iso
        }

    parts = shlex.split(command_str)
    if not parts:
        return {"output": "Empty command after parsing", "status": "empty", "timestamp": now_iso}
    base_cmd = parts[0].lower()

    if base_cmd not in ALLOWED_COMMANDS:
        msg = f"⛔ Commande '{base_cmd}' non autorisée par la politique de sécurité NEXUS."
        log_action(
            user.username,
            "terminal_exec",
            command=command_str,
            status="blocked",
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
            db=db,
        )
        await broadcast(
            "terminal",
            {"type": "SPV_ALERT", "reason": msg, "command": command_str},
            organization_id=org_id,
            workspace_id=ws_id,
        )
        return {"output": msg, "status": "blocked", "command": command_str, "timestamp": now_iso}

    # ── Central execution gate (P1-B) ──
    # P0-4: the raw command must NEVER be passed as the authorization target —
    # scope matching would then admit any host mentioned anywhere in the
    # command. The terminal has no mission context, so no target scope is
    # granted; ssh destinations outside the static allowlist are denied.
    from app.core.exec_gate import ExecRequest, exec_gate, GateDenied
    try:
        result = await exec_gate(
            ExecRequest(argv=parts, source="terminal", user=user.username,
                        target="", timeout=120)
        )
        exec_status = result.get("status", "success") if isinstance(result, dict) else "success"
        log_action(
            user.username,
            "terminal_exec",
            command=command_str,
            status=exec_status,
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
            db=db,
        )
    except GateDenied as e:
        log_action(
            user.username,
            "terminal_exec",
            command=command_str,
            status="blocked",
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
            db=db,
        )
        await broadcast(
            "terminal",
            {"type": "SPV_ALERT", "reason": str(e), "command": command_str},
            organization_id=org_id,
            workspace_id=ws_id,
        )
        return {"output": f"⛔ {e}", "status": "blocked", "command": command_str, "timestamp": now_iso}
    except Exception as e:
        log_action(
            user.username,
            "terminal_exec",
            command=command_str,
            status="error",
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
            db=db,
        )
        return {"output": f"Error: {e}", "status": "error", "command": command_str, "timestamp": now_iso}

    if not isinstance(result, dict):
        result = {"output": str(result), "status": "success"}

    result["command"] = command_str
    result["timestamp"] = now_iso

    # --- LIVE AI TACTICAL SUGGESTION (non-blocking, verified background TenantContext) ---
    if result.get("status") != "blocked":
        asyncio.create_task(
            _suggest_with_verified_context(
                command_str=command_str,
                output_snippet=str(result.get("output", ""))[:1000],
                user_id=user.id,
                organization_id=org_id,
                workspace_id=ws_id,
                request_id=ctx.request_id,
            )
        )

    return result

@router.get("/suggestions")
async def get_suggestions(target: str = None, user=Depends(get_current_user)):
    """Get suggested skill names based on the skills directory.

    P-AUDIT BYPASS-13 fix: the old response included a 'command' field of the
    form 'python3 <skill_file> <target>' — suggesting interpreter invocations
    that are explicitly banned by ExecGate.  The response now omits runnable
    command strings entirely; callers must use the MCP or mission planner APIs
    to invoke skills, which route through the canonical execution boundary.
    """
    import os
    skills_dir = "backend/app/skills"
    if not os.path.exists(skills_dir):
        skills_dir = "app/skills"

    skills = []
    if os.path.exists(skills_dir):
        for f in os.listdir(skills_dir):
            if f.endswith(".py") and f != "__init__.py":
                skills.append({
                    "name": f.replace(".py", "").replace("_", " ").title(),
                    "file": f,
                    "type": "Skill Module",
                })

    return {"suggestions": skills}
