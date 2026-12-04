"""
AegisCore Core TenantContext & Database Membership Verification Engine.

Phase 3B.2.1 Architecture Standard & Security Hardening.
Provides immutable, request-scoped TenantContext container, ContextVar management,
ContextLifecycle tracking for child task protection, database-verified membership
enforcement, and deterministic selector resolution.
"""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import AsyncGenerator, Generator, Optional

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.security import get_current_user
from app.db import models
from app.db.session import get_db

# ── Context Lifecycle Tracking ───────────────────────────────────────────────

class ContextLifecycle:
    """
    Tracks the active lifecycle of a TenantContext.
    Prevents child asyncio tasks or detached workers from reusing stale or
    out-of-scope context after the parent request has completed or been cancelled.
    """

    def __init__(self, context_type: str = "request"):
        self.context_type = context_type
        self.is_active = True
        self.closed_reason: Optional[str] = None

    def close(self, reason: str = "completed"):
        """Marks the context lifecycle as closed."""
        self.is_active = False
        self.closed_reason = reason

    def __repr__(self) -> str:
        return f"<ContextLifecycle active={self.is_active} type={self.context_type}>"


# ── Request-Scoped ContextVar ────────────────────────────────────────────────
current_tenant_ctx: ContextVar[Optional[TenantContext]] = ContextVar(
    "current_tenant_ctx", default=None
)


def get_current_tenant_context() -> Optional[TenantContext]:
    """
    Retrieve the active request or execution boundary TenantContext.
    Returns None if no context is bound or if the bound context lifecycle has expired.
    """
    ctx = current_tenant_ctx.get(None)
    if ctx is not None and not ctx.is_valid:
        return None
    return ctx


def get_validated_tenant_context() -> TenantContext:
    """
    Retrieve and validate the active TenantContext for the current execution frame.
    Raises HTTPException(401) if no context is active or if its lifecycle has expired.
    Security-sensitive gates and background execution paths must use this rather than
    blindly trusting a detached or captured TenantContext object reference.
    """
    ctx = get_current_tenant_context()
    if ctx is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="TENANT_CONTEXT_REQUIRED: No active verified tenant context",
        )
    return ctx


@dataclass(frozen=True)
class TenantContext:
    """Immutable, authoritative tenant security context."""

    user_id: int
    username: str
    organization_id: Optional[str]
    workspace_id: Optional[str]
    organization_role: Optional[str]
    workspace_role: Optional[str]
    request_id: Optional[str] = None
    scope: str = "workspace"
    lifecycle: ContextLifecycle = field(default_factory=ContextLifecycle, compare=False, hash=False)

    @property
    def is_workspace_scoped(self) -> bool:
        """Returns True if this context contains a verified active workspace."""
        return self.workspace_id is not None

    @property
    def is_organization_scoped(self) -> bool:
        """Returns True if this context contains a verified active organization."""
        return self.organization_id is not None

    @property
    def is_org_owner(self) -> bool:
        """Returns True if the authenticated user holds the owner role in this organization."""
        return self.organization_role == "owner"

    @property
    def is_valid(self) -> bool:
        """Returns True only while the context lifecycle has not expired/closed."""
        return self.lifecycle.is_active

    def validate(self) -> TenantContext:
        """
        Asserts that this TenantContext instance is currently active and valid.
        Raises HTTPException(401) if the context lifecycle has expired or been closed.
        Security-sensitive execution paths must invoke this or get_current_tenant_context()
        rather than blindly reading dataclass fields from captured or detached references.
        """
        if not self.is_valid:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="TENANT_CONTEXT_EXPIRED: Context lifecycle is no longer active",
            )
        return self


@contextmanager
def background_tenant_context(
    db: Session,
    user_id: int,
    organization_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    request_id: Optional[str] = None,
) -> Generator[TenantContext, None, None]:
    """
    Establish a verified background execution TenantContext.
    Revalidates user and database memberships against cyberai.db at job start.
    Never treats serialized or inherited request context as proof of authorization.
    Guarantees independent lifecycle closure and ContextVar reset.
    """
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Background job execution denied: user is inactive or nonexistent",
        )

    lifecycle = ContextLifecycle(context_type="background")
    ctx = resolve_tenant_context(
        db=db,
        current_user=user,
        org_selector=organization_id,
        ws_selector=workspace_id,
        request_id=request_id or f"bg-{uuid.uuid4().hex[:8]}",
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    try:
        yield ctx
    finally:
        lifecycle.close(reason="background_job_completed")
        current_tenant_ctx.reset(token)


def resolve_optional_tenant_context(
    db: Session,
    current_user: models.User,
    org_selector: Optional[str] = None,
    ws_selector: Optional[str] = None,
    request_id: Optional[str] = None,
    lifecycle: Optional[ContextLifecycle] = None,
) -> Optional[TenantContext]:
    """
    Resolve TenantContext when an organization/workspace selector or default exists.

    Returns None only when no tenant selector or persisted default is configured
    (TENANT_SELECTION_REQUIRED). Propagates 403/401 when an unauthorized or
    inactive organization/workspace is targeted.
    """
    try:
        return resolve_tenant_context(
            db=db,
            current_user=current_user,
            org_selector=org_selector,
            ws_selector=ws_selector,
            request_id=request_id,
            lifecycle=lifecycle,
        )
    except HTTPException as exc:
        if (
            exc.status_code == status.HTTP_400_BAD_REQUEST
            and isinstance(exc.detail, str)
            and exc.detail.startswith("TENANT_SELECTION_REQUIRED")
        ):
            return None
        raise


def resolve_tenant_context(
    db: Session,
    current_user: models.User,
    org_selector: Optional[str] = None,
    ws_selector: Optional[str] = None,
    request_id: Optional[str] = None,
    lifecycle: Optional[ContextLifecycle] = None,
) -> TenantContext:
    """
    Authoritative resolution engine for TenantContext.
    Verifies user status and database memberships in cyberai.db.
    Applies deterministic selector resolution across Cases A, B, C, D.
    Never falls back to legacy UUIDs, global tenants, or administrative bypasses.
    """
    if current_user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    if not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user account",
        )

    ctx_lifecycle = lifecycle or ContextLifecycle(context_type="request")

    # Sanitize string selectors
    org_id = org_selector.strip() if org_selector and org_selector.strip() else None
    ws_id = ws_selector.strip() if ws_selector and ws_selector.strip() else None

    # ── CASE A: Both selectors provided ─────────────────────────────────────
    if org_id and ws_id:
        org = db.query(models.Organization).filter(models.Organization.id == org_id).first()
        if not org or org.is_archived or org.status != "active":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized organization selection",
            )

        org_mem = (
            db.query(models.OrganizationMembership)
            .filter(
                models.OrganizationMembership.user_id == current_user.id,
                models.OrganizationMembership.organization_id == org.id,
            )
            .first()
        )
        if not org_mem or org_mem.status != "active":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized organization selection",
            )

        ws = db.query(models.Workspace).filter(models.Workspace.id == ws_id).first()
        if not ws or ws.is_archived:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized workspace selection",
            )

        if ws.organization_id != org.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Workspace does not belong to selected organization",
            )

        ws_mem = (
            db.query(models.WorkspaceMembership)
            .filter(
                models.WorkspaceMembership.user_id == current_user.id,
                models.WorkspaceMembership.workspace_id == ws.id,
            )
            .first()
        )
        if not ws_mem:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized workspace selection",
            )

        return TenantContext(
            user_id=current_user.id,
            username=current_user.username,
            organization_id=org.id,
            workspace_id=ws.id,
            organization_role=org_mem.role,
            workspace_role=ws_mem.role,
            request_id=request_id,
            scope="workspace",
            lifecycle=ctx_lifecycle,
        )

    # ── CASE B: Organization selector only ──────────────────────────────────
    if org_id and not ws_id:
        org = db.query(models.Organization).filter(models.Organization.id == org_id).first()
        if not org or org.is_archived or org.status != "active":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized organization selection",
            )

        org_mem = (
            db.query(models.OrganizationMembership)
            .filter(
                models.OrganizationMembership.user_id == current_user.id,
                models.OrganizationMembership.organization_id == org.id,
            )
            .first()
        )
        if not org_mem or org_mem.status != "active":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized organization selection",
            )

        return TenantContext(
            user_id=current_user.id,
            username=current_user.username,
            organization_id=org.id,
            workspace_id=None,
            organization_role=org_mem.role,
            workspace_role=None,
            request_id=request_id,
            scope="organization",
            lifecycle=ctx_lifecycle,
        )

    # ── CASE C: Workspace selector only ─────────────────────────────────────
    if ws_id and not org_id:
        ws = db.query(models.Workspace).filter(models.Workspace.id == ws_id).first()
        if not ws or ws.is_archived:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized workspace selection",
            )

        org = (
            db.query(models.Organization)
            .filter(models.Organization.id == ws.organization_id)
            .first()
        )
        if not org or org.is_archived or org.status != "active":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized workspace selection",
            )

        org_mem = (
            db.query(models.OrganizationMembership)
            .filter(
                models.OrganizationMembership.user_id == current_user.id,
                models.OrganizationMembership.organization_id == org.id,
            )
            .first()
        )
        if not org_mem or org_mem.status != "active":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized workspace selection",
            )

        ws_mem = (
            db.query(models.WorkspaceMembership)
            .filter(
                models.WorkspaceMembership.user_id == current_user.id,
                models.WorkspaceMembership.workspace_id == ws.id,
            )
            .first()
        )
        if not ws_mem:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized workspace selection",
            )

        return TenantContext(
            user_id=current_user.id,
            username=current_user.username,
            organization_id=org.id,
            workspace_id=ws.id,
            organization_role=org_mem.role,
            workspace_role=ws_mem.role,
            request_id=request_id,
            scope="workspace",
            lifecycle=ctx_lifecycle,
        )

    # ── CASE D: No selectors provided ───────────────────────────────────────
    default_org_id = (
        current_user.default_org_id.strip()
        if current_user.default_org_id and current_user.default_org_id.strip()
        else None
    )
    default_ws_id = (
        current_user.default_ws_id.strip()
        if current_user.default_ws_id and current_user.default_ws_id.strip()
        else None
    )

    if not default_org_id and not default_ws_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_SELECTION_REQUIRED: No tenant selector or default configured",
        )

    # Sub-case D1: Persisted default_org_id is configured
    if default_org_id:
        org = db.query(models.Organization).filter(models.Organization.id == default_org_id).first()
        if not org or org.is_archived or org.status != "active":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Default organization is invalid or inactive",
            )

        org_mem = (
            db.query(models.OrganizationMembership)
            .filter(
                models.OrganizationMembership.user_id == current_user.id,
                models.OrganizationMembership.organization_id == org.id,
            )
            .first()
        )
        if not org_mem or org_mem.status != "active":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Default organization membership is invalid or suspended",
            )

        # Check if default_ws_id is also configured
        if default_ws_id:
            ws = db.query(models.Workspace).filter(models.Workspace.id == default_ws_id).first()
            if not ws or ws.is_archived:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Default workspace is invalid or inactive",
                )

            if ws.organization_id != org.id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Workspace default does not belong to selected organization",
                )

            ws_mem = (
                db.query(models.WorkspaceMembership)
                .filter(
                    models.WorkspaceMembership.user_id == current_user.id,
                    models.WorkspaceMembership.workspace_id == ws.id,
                )
                .first()
            )
            if not ws_mem:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Unauthorized workspace selection",
                )

            return TenantContext(
                user_id=current_user.id,
                username=current_user.username,
                organization_id=org.id,
                workspace_id=ws.id,
                organization_role=org_mem.role,
                workspace_role=ws_mem.role,
                request_id=request_id,
                scope="workspace",
                lifecycle=ctx_lifecycle,
            )

        # Only default_org_id was configured
        return TenantContext(
            user_id=current_user.id,
            username=current_user.username,
            organization_id=org.id,
            workspace_id=None,
            organization_role=org_mem.role,
            workspace_role=None,
            request_id=request_id,
            scope="organization",
            lifecycle=ctx_lifecycle,
        )

    # Sub-case D2: Only default_ws_id is configured (default_org_id is None)
    if default_ws_id:
        ws = db.query(models.Workspace).filter(models.Workspace.id == default_ws_id).first()
        if not ws or ws.is_archived:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Default workspace is invalid or inactive",
            )

        org = (
            db.query(models.Organization)
            .filter(models.Organization.id == ws.organization_id)
            .first()
        )
        if not org or org.is_archived or org.status != "active":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Default workspace organization is invalid or inactive",
            )

        org_mem = (
            db.query(models.OrganizationMembership)
            .filter(
                models.OrganizationMembership.user_id == current_user.id,
                models.OrganizationMembership.organization_id == org.id,
            )
            .first()
        )
        if not org_mem or org_mem.status != "active":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Default organization membership is invalid or suspended",
            )

        ws_mem = (
            db.query(models.WorkspaceMembership)
            .filter(
                models.WorkspaceMembership.user_id == current_user.id,
                models.WorkspaceMembership.workspace_id == ws.id,
            )
            .first()
        )
        if not ws_mem:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized workspace selection",
            )

        return TenantContext(
            user_id=current_user.id,
            username=current_user.username,
            organization_id=org.id,
            workspace_id=ws.id,
            organization_role=org_mem.role,
            workspace_role=ws_mem.role,
            request_id=request_id,
            scope="workspace",
            lifecycle=ctx_lifecycle,
        )

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="TENANT_SELECTION_REQUIRED: Unresolvable tenant context",
    )


async def get_tenant_context(
    request: Request,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AsyncGenerator[TenantContext, None]:
    """
    FastAPI dependency resolving and binding TenantContext to request lifecycle.
    Guarantees ContextLifecycle closure and ContextVar reset on completion or exception.
    """
    req_id = request.headers.get("X-Request-ID") or request.headers.get("X-Correlation-ID")
    org_header = request.headers.get("X-Organization-ID")
    ws_header = request.headers.get("X-Workspace-ID")

    lifecycle = ContextLifecycle(context_type="request")
    ctx = resolve_tenant_context(
        db=db,
        current_user=current_user,
        org_selector=org_header,
        ws_selector=ws_header,
        request_id=req_id,
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    try:
        yield ctx
    finally:
        lifecycle.close(reason="request_completed")
        current_tenant_ctx.reset(token)


async def require_workspace(
    ctx: TenantContext = Depends(get_tenant_context),
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AsyncGenerator[TenantContext, None]:
    """
    FastAPI generator dependency ensuring request possesses verified active workspace context.
    If context is organization-scoped, attempts to resolve user default_ws_id.
    Explicitly manages ContextVar lifecycle for upgraded context with guaranteed finally reset.
    Fails closed if workspace context cannot be verified.
    """
    if ctx.workspace_id:
        yield ctx
        return

    # If context was organization-only, attempt to resolve configured default_ws_id
    default_ws_id = (
        current_user.default_ws_id.strip()
        if current_user.default_ws_id and current_user.default_ws_id.strip()
        else None
    )
    if default_ws_id:
        ws = db.query(models.Workspace).filter(models.Workspace.id == default_ws_id).first()
        if not ws or ws.is_archived:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Default workspace is invalid or inactive",
            )
        if ws.organization_id != ctx.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Workspace default does not belong to selected organization",
            )
        ws_mem = (
            db.query(models.WorkspaceMembership)
            .filter(
                models.WorkspaceMembership.user_id == current_user.id,
                models.WorkspaceMembership.workspace_id == ws.id,
            )
            .first()
        )
        if not ws_mem:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized workspace selection",
            )

        ws_ctx = TenantContext(
            user_id=ctx.user_id,
            username=ctx.username,
            organization_id=ctx.organization_id,
            workspace_id=ws.id,
            organization_role=ctx.organization_role,
            workspace_role=ws_mem.role,
            request_id=ctx.request_id,
            scope="workspace",
            lifecycle=ctx.lifecycle,
        )
        token = current_tenant_ctx.set(ws_ctx)
        try:
            yield ws_ctx
        finally:
            current_tenant_ctx.reset(token)
        return

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="TENANT_SELECTION_REQUIRED: Workspace context required",
    )


def require_organization(
    ctx: TenantContext = Depends(get_tenant_context),
) -> TenantContext:
    """FastAPI dependency ensuring request possesses verified active organization context."""
    if not ctx.organization_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_SELECTION_REQUIRED: Organization context required",
        )
    return ctx
