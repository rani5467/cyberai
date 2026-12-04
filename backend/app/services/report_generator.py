import hashlib
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from app.core.paths import safe_read_text, safe_write_text
from app.core.secret_redaction import redact_all_credentials, redact_retrieved_credentials

# Legacy shared directory retained only as root anchor; legacy files in reports/
# are never listed, read, migrated, or served to tenant report operations.
REPORTS_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "..", "reports")


def _resolve_reports_scope(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> tuple[str, str]:
    """Resolve and validate (organization_id, workspace_id) from active TenantContext.

    Fails closed on missing, expired, invalid, workspace-less, or mismatched context.
    Never falls back to LEGACY_ORG_ID or LEGACY_WS_ID.
    """
    from app.core.tenant_context import current_tenant_ctx, get_current_tenant_context

    raw_ctx = current_tenant_ctx.get(None)
    if raw_ctx is None:
        raise ValueError(
            "TENANT_CONTEXT_REQUIRED: Active validated TenantContext is required for report access"
        )

    active_ctx = get_current_tenant_context()
    if active_ctx is None or not getattr(active_ctx, "is_valid", False):
        raise ValueError(
            "TENANT_CONTEXT_EXPIRED: Active validated TenantContext is required for report access"
        )

    if ctx is not None:
        if not getattr(ctx, "is_valid", False):
            raise ValueError("TENANT_CONTEXT_EXPIRED: Provided TenantContext is invalid or expired")
        if (
            getattr(ctx, "organization_id", None) != getattr(active_ctx, "organization_id", None)
            or getattr(ctx, "workspace_id", None) != getattr(active_ctx, "workspace_id", None)
            or getattr(ctx, "user_id", None) != getattr(active_ctx, "user_id", None)
        ):
            raise ValueError(
                "CROSS_TENANT_DENIED: Provided TenantContext does not match active TenantContext"
            )

    ctx_org = getattr(active_ctx, "organization_id", None)
    if not ctx_org or not isinstance(ctx_org, str) or not ctx_org.strip():
        raise ValueError(
            "TENANT_ORGANIZATION_REQUIRED: Active TenantContext must include a valid organization_id"
        )

    ctx_ws = getattr(active_ctx, "workspace_id", None)
    if not ctx_ws or not isinstance(ctx_ws, str) or not ctx_ws.strip():
        raise ValueError(
            "TENANT_WORKSPACE_REQUIRED: Active TenantContext must include a valid workspace_id"
        )

    clean_org = ctx_org.strip()
    clean_ws = ctx_ws.strip()

    if organization_id is not None:
        if not isinstance(organization_id, str) or not organization_id.strip():
            raise ValueError("TENANT_ORGANIZATION_MISMATCH: Explicit organization_id cannot be empty")
        if organization_id.strip() != clean_org:
            raise ValueError(
                f"CROSS_TENANT_DENIED: Explicit organization_id ({organization_id.strip()}) "
                f"does not match active TenantContext organization ({clean_org})"
            )

    if workspace_id is not None:
        if not isinstance(workspace_id, str) or not workspace_id.strip():
            raise ValueError("TENANT_WORKSPACE_MISMATCH: Explicit workspace_id cannot be empty")
        if workspace_id.strip() != clean_ws:
            raise ValueError(
                f"CROSS_TENANT_DENIED: Explicit workspace_id ({workspace_id.strip()}) "
                f"does not match active TenantContext workspace ({clean_ws})"
            )

    return clean_org, clean_ws


def _get_reports_root_dir() -> str:
    env_dir = os.environ.get("AEGISCORE_REPORTS_DIR", "").strip()
    root = os.path.abspath(env_dir) if env_dir else os.path.abspath(REPORTS_DIR)
    os.makedirs(root, exist_ok=True)
    return root


def get_tenant_reports_dir(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    """Return isolated per-tenant directory under <root>/tenants/; legacy root reports are quarantined."""
    org_id, ws_id = _resolve_reports_scope(organization_id, workspace_id, ctx=ctx)
    root = Path(_get_reports_root_dir()).resolve()
    tenants_root = (root / "tenants").resolve()
    safe_org = re.sub(r"[^a-zA-Z0-9_-]", "_", org_id).strip("_-")[:24] or "org"
    safe_ws = re.sub(r"[^a-zA-Z0-9_-]", "_", ws_id).strip("_-")[:24] or "ws"
    scope_hash = hashlib.sha256(f"{org_id}\0{ws_id}".encode("utf-8")).hexdigest()[:16]
    tenant_dir = (tenants_root / f"{safe_org}__{safe_ws}__{scope_hash}").resolve()
    if not tenant_dir.is_relative_to(tenants_root):
        raise ValueError("INVALID_TENANT_REPORTS_PATH: Resolved path escapes reports root")
    os.makedirs(tenant_dir, exist_ok=True)
    return str(tenant_dir)


def resolve_tenant_report_file(
    filename: str,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> Path:
    """Resolve a report filename strictly inside the active tenant's report directory."""
    tenant_dir = Path(
        get_tenant_reports_dir(organization_id=organization_id, workspace_id=workspace_id, ctx=ctx)
    ).resolve()
    clean_name = (filename or "").strip()
    if (
        not clean_name
        or "/" in clean_name
        or "\\" in clean_name
        or ".." in clean_name
        or clean_name in (".", "..")
    ):
        raise ValueError("INVALID_REPORT_FILENAME: Report filename must not contain path traversal")
    if not clean_name.endswith((".md", ".html", ".pdf", ".txt")):
        raise ValueError("INVALID_REPORT_FORMAT: Unsupported report file format")
    candidate = Path(os.path.realpath(str(tenant_dir / clean_name)))
    if not candidate.is_relative_to(tenant_dir) or candidate.parent != tenant_dir:
        raise ValueError("CROSS_TENANT_DENIED: Report path escapes active tenant reports directory")
    return candidate


def _ensure_dir():
    os.makedirs(_get_reports_root_dir(), exist_ok=True)


class ReportGenerator:
    def __init__(self, title: str = "Security Assessment Report", author: str = "AegisCore"):
        self.title = title
        self.author = author
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.sections: list[dict] = []
        self.findings: list[dict] = []
        self.summary: dict = {}

    def add_section(self, name: str, content: str):
        self.sections.append({"name": name, "content": content})

    def add_finding(self, finding: dict):
        self.findings.append(finding)

    def set_summary(self, total: int, critical: int, high: int, medium: int, low: int, info: int = 0):
        self.summary = {"total": total, "critical": critical, "high": high, "medium": medium, "low": low, "info": info}

    def generate_markdown(self) -> str:
        lines = []
        lines.append(f"# {self.title}")
        lines.append(f"**Author:** {self.author}  ")
        lines.append(f"**Date:** {self.timestamp}  ")
        lines.append("")
        if self.summary:
            lines.append("## Executive Summary")
            lines.append("")
            lines.append(f"| Severity | Count |")
            lines.append(f"|----------|-------|")
            for sev in ["critical", "high", "medium", "low", "info"]:
                lines.append(f"| {sev.capitalize()} | {self.summary.get(sev, 0)} |")
            lines.append(f"| **Total** | **{self.summary.get('total', 0)}** |")
            lines.append("")
        for section in self.sections:
            lines.append(f"## {section['name']}")
            lines.append("")
            lines.append(section["content"])
            lines.append("")
        if self.findings:
            lines.append("## Findings")
            lines.append("")
            for f in self.findings:
                sev = f.get("severity", "info").upper()
                lines.append(f"### [{sev}] {f.get('title', 'Finding')}")
                lines.append("")
                if f.get("target"):
                    lines.append(f"- **Target:** {f['target']}")
                if f.get("source"):
                    lines.append(f"- **Source:** {f['source']}")
                if f.get("cvss_score"):
                    lines.append(f"- **CVSS:** {f['cvss_score']}")
                if f.get("description"):
                    lines.append(f"- **Description:** {f['description']}")
                if f.get("remediation"):
                    lines.append(f"- **Remediation:** {f['remediation']}")
                if f.get("evidence"):
                    lines.append(f"- **Evidence:**")
                    lines.append("```")
                    lines.append(f['evidence'][:500])
                    lines.append("```")
                lines.append("")
        return "\n".join(lines)

    def generate_html(self) -> str:
        md = self.generate_markdown()
        html_body = md.replace('\n', '<br>\n')
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{self.title}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 900px; margin: 2em auto; padding: 0 1em; line-height: 1.6; color: #333; }}
h1 {{ color: #1a1a2e; border-bottom: 2px solid #e94560; padding-bottom: 0.3em; }}
h2 {{ color: #16213e; margin-top: 2em; border-bottom: 1px solid #ccc; }}
h3 {{ color: #0f3460; }}
pre {{ background: #f4f4f4; padding: 1em; border-radius: 4px; overflow-x: auto; }}
code {{ background: #f4f4f4; padding: 0.2em 0.4em; border-radius: 3px; }}
table {{ border-collapse: collapse; width: 100%; margin: 1em 0; }}
th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
th {{ background: #1a1a2e; color: white; }}
.severity-CRITICAL {{ color: #d32f2f; font-weight: bold; }}
.severity-HIGH {{ color: #f57c00; font-weight: bold; }}
.severity-MEDIUM {{ color: #fbc02d; }}
.severity-LOW {{ color: #388e3c; }}
</style>
</head>
<body>
{html_body}
</body>
</html>"""
        return html

    def save(
        self,
        fmt: str = "md",
        organization_id: Optional[str] = None,
        workspace_id: Optional[str] = None,
        ctx: Optional[Any] = None,
    ) -> str:
        tenant_dir = get_tenant_reports_dir(
            organization_id=organization_id,
            workspace_id=workspace_id,
            ctx=ctx,
        )
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        ext = "md" if fmt == "md" else "html"
        path = os.path.join(tenant_dir, f"report_{ts}_{uuid.uuid4().hex[:6]}.{ext}")
        content = self.generate_markdown() if fmt == "md" else self.generate_html()
        content = redact_retrieved_credentials(redact_all_credentials(content))
        safe_write_text(path, content, root=Path(tenant_dir).resolve())  # SafePath write enforcement
        return path


async def generate_report(
    findings_json: str = "[]",
    title: str = "Security Assessment Report",
    fmt: str = "md",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    org_id, ws_id = _resolve_reports_scope(
        organization_id=organization_id,
        workspace_id=workspace_id,
        ctx=ctx,
    )
    try:
        findings = json.loads(findings_json) if isinstance(findings_json, str) else findings_json
    except json.JSONDecodeError:
        return json.dumps({"error": "Invalid findings JSON"})
    gen = ReportGenerator(title=title)
    counts = {"total": len(findings), "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info").lower()
        counts[sev] = counts.get(sev, 0) + 1
        gen.add_finding(f)
    gen.set_summary(**counts)
    gen.add_section("Methodology", "Automated security assessment performed by AegisCore using multi-phase scanning, exploitation, and analysis pipelines.")
    path = gen.save(fmt, organization_id=org_id, workspace_id=ws_id, ctx=ctx)
    content = gen.generate_markdown() if fmt == "md" else gen.generate_html()
    content = redact_retrieved_credentials(redact_all_credentials(content))
    return json.dumps({
        "path": path,
        "filename": os.path.basename(path),
        "title": title,
        "format": fmt,
        "finding_count": len(findings),
        "content": content[:3000],
        "organization_id": org_id,
        "workspace_id": ws_id,
    }, indent=2)


async def generate_evidence_report(
    evidence_log_path: str = "",
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    from app.services import ctf_logger

    org_id, ws_id = ctf_logger._resolve_evidence_scope(
        organization_id=organization_id,
        workspace_id=workspace_id,
        ctx=ctx,
    )
    tenant_dir = Path(
        ctf_logger.get_tenant_evidence_dir(
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
        )
    ).resolve()
    default_log = Path(
        ctf_logger.get_tenant_evidence_log_path(
            organization_id=org_id,
            workspace_id=ws_id,
            ctx=ctx,
        )
    ).resolve()

    if evidence_log_path and str(evidence_log_path).strip():
        raw_path = Path(str(evidence_log_path).strip()).expanduser()
        candidate_input = raw_path if raw_path.is_absolute() else (tenant_dir / raw_path)
        candidate = Path(os.path.realpath(str(candidate_input)))
        if not candidate.is_relative_to(tenant_dir):
            raise ValueError(
                "CROSS_TENANT_DENIED: evidence_log_path must reside inside the active tenant workspace evidence directory"
            )
        target_path = candidate
    else:
        target_path = default_log

    if not target_path.exists():
        return json.dumps({"error": "Evidence log not found for active tenant workspace"})

    try:
        content = safe_read_text(str(target_path), root=tenant_dir)
    except Exception as e:
        return json.dumps({"error": f"Evidence log unreadable: {e}"})
    redacted_content = redact_retrieved_credentials(redact_all_credentials(content))
    gen = ReportGenerator(title="Evidence Log Report")
    gen.add_section(
        "Raw Evidence Log",
        redacted_content[:5000] if len(redacted_content) > 5000 else redacted_content,
    )
    path = gen.save("md", organization_id=org_id, workspace_id=ws_id, ctx=ctx)
    return json.dumps(
        {
            "path": path,
            "filename": os.path.basename(path),
            "size": len(redacted_content),
            "organization_id": org_id,
            "workspace_id": ws_id,
        },
        indent=2,
    )


def list_reports(
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    ctx: Optional[Any] = None,
) -> str:
    tenant_dir = get_tenant_reports_dir(
        organization_id=organization_id,
        workspace_id=workspace_id,
        ctx=ctx,
    )
    files = [
        f
        for f in os.listdir(tenant_dir)
        if f.endswith((".md", ".html")) and os.path.isfile(os.path.join(tenant_dir, f))
    ]
    files.sort(reverse=True)
    return json.dumps({"reports_dir": tenant_dir, "reports": files[:50]}, indent=2)
