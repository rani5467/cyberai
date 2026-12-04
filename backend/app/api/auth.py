import re
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from app.db import models, session
from app.core import security, config
from app.core.rate_limiter import limiter
from pydantic import BaseModel

router = APIRouter(prefix="/auth", tags=["auth"])

class Token(BaseModel):
    access_token: str
    token_type: str
    role: str
    plan: str

@router.post("/login", response_model=Token)
async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(session.get_db)):
    user = db.query(models.User).filter(models.User.username == form_data.username).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if not security.verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    
    token = security.create_access_token({"sub": user.username, "role": user.role})
    return {"access_token": token, "token_type": "bearer", "role": user.role, "plan": user.plan}

get_current_user = security.get_current_user

@router.get("/me")
async def me(current_user: models.User = Depends(get_current_user)):
    return {
        "id": current_user.id,
        "username": current_user.username,
        "role": current_user.role,
        "plan": current_user.plan,
        "email": current_user.email,
        "default_org_id": current_user.default_org_id,
        "default_ws_id": current_user.default_ws_id,
    }


@router.get("/context")
async def auth_context(
    request: Request,
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(session.get_db),
):
    """Return authenticated user identity, authorized org/workspace memberships,
    resolved active tenant context, and server-calculated canonical RBAC permissions."""
    from app.core.rbac import ROLE_PERMISSIONS_ORG, ROLE_PERMISSIONS_WS
    from app.core.tenant_context import resolve_optional_tenant_context

    org_rows = (
        db.query(models.Organization, models.OrganizationMembership.role)
        .join(
            models.OrganizationMembership,
            models.OrganizationMembership.organization_id == models.Organization.id,
        )
        .filter(
            models.OrganizationMembership.user_id == current_user.id,
            models.OrganizationMembership.status == "active",
            models.Organization.status == "active",
            models.Organization.is_archived == False,
        )
        .order_by(models.Organization.name.asc(), models.Organization.id.asc())
        .all()
    )

    organizations = [
        {
            "id": org.id,
            "slug": org.slug,
            "name": org.name,
            "plan": org.plan,
            "status": org.status,
            "role": org_role,
        }
        for org, org_role in org_rows
    ]

    ws_rows = (
        db.query(models.Workspace, models.WorkspaceMembership.role)
        .join(
            models.WorkspaceMembership,
            models.WorkspaceMembership.workspace_id == models.Workspace.id,
        )
        .join(
            models.Organization,
            models.Organization.id == models.Workspace.organization_id,
        )
        .join(
            models.OrganizationMembership,
            (models.OrganizationMembership.organization_id == models.Organization.id)
            & (models.OrganizationMembership.user_id == current_user.id),
        )
        .filter(
            models.WorkspaceMembership.user_id == current_user.id,
            models.Workspace.is_archived == False,
            models.Organization.status == "active",
            models.Organization.is_archived == False,
            models.OrganizationMembership.status == "active",
        )
        .order_by(models.Workspace.name.asc(), models.Workspace.id.asc())
        .all()
    )

    workspaces = [
        {
            "id": ws.id,
            "organization_id": ws.organization_id,
            "slug": ws.slug,
            "name": ws.name,
            "environment": ws.environment,
            "role": ws_role,
        }
        for ws, ws_role in ws_rows
    ]

    req_id = request.headers.get("X-Request-ID") or request.headers.get("X-Correlation-ID")
    org_header = request.headers.get("X-Organization-ID")
    ws_header = request.headers.get("X-Workspace-ID")

    ctx = resolve_optional_tenant_context(
        db=db,
        current_user=current_user,
        org_selector=org_header,
        ws_selector=ws_header,
        request_id=req_id,
    )

    active_context = None
    if ctx is not None:
        try:
            org_perms = (
                sorted(ROLE_PERMISSIONS_ORG.get(ctx.organization_role, frozenset()))
                if ctx.is_organization_scoped and ctx.organization_role
                else []
            )
            ws_perms = (
                sorted(ROLE_PERMISSIONS_WS.get(ctx.workspace_role, frozenset()))
                if ctx.is_workspace_scoped and ctx.workspace_role
                else []
            )
            effective_permissions = sorted(set(org_perms) | set(ws_perms))
            active_context = {
                "organization_id": ctx.organization_id,
                "workspace_id": ctx.workspace_id,
                "organization_role": ctx.organization_role,
                "workspace_role": ctx.workspace_role,
                "scope": ctx.scope,
                "org_permissions": org_perms,
                "ws_permissions": ws_perms,
                "effective_permissions": effective_permissions,
            }
        finally:
            ctx.lifecycle.close(reason="auth_context_resolved")

    return {
        "user": {
            "id": current_user.id,
            "username": current_user.username,
            "role": current_user.role,
            "plan": current_user.plan,
            "email": current_user.email,
            "default_org_id": current_user.default_org_id,
            "default_ws_id": current_user.default_ws_id,
        },
        "organizations": organizations,
        "workspaces": workspaces,
        "active_context": active_context,
        "tenant_selection_required": active_context is None,
    }

ALLOWED_REGISTER_ROLES = {"analyst"}

class RegisterRequest(BaseModel):
    username: str
    password: str
    email: str = ""
    role: str = "analyst"

class RefreshResponse(BaseModel):
    access_token: str
    token_type: str

@router.post("/register")
@limiter.limit("5/hour")
async def register(request: Request, req: RegisterRequest, db: Session = Depends(session.get_db)):
    """Register a new user account."""
    existing = db.query(models.User).filter(models.User.username == req.username).first()
    if existing:
        raise HTTPException(status_code=400, detail="Username already exists")
    if req.role not in ALLOWED_REGISTER_ROLES:
        raise HTTPException(status_code=400, detail="Invalid role")
    if len(req.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    if not re.search(r'[A-Za-z]', req.password) or not re.search(r'[0-9]', req.password):
        raise HTTPException(status_code=400, detail="Password must contain at least one letter and one digit")
    user = models.User(
        username=req.username,
        hashed_password=security.hash_password(req.password),
        role="analyst",
        email=req.email,
    )
    db.add(user)
    db.commit()
    return {"status": "created", "username": req.username, "role": req.role}

from app.core.rbac import Permission, check_permission, log_rbac_denial
from app.core.tenant_context import TenantContext, get_tenant_context


def _resolve_org_admin_user_mgmt(
    ctx: TenantContext,
    db: Session,
    permission: str,
    target_resource_id: Optional[str] = None,
) -> str:
    """Enforce active TenantContext and org owner/admin RBAC for user management endpoints."""
    ctx.validate()
    org_id = str(getattr(ctx, "organization_id", "") or "").strip()
    if not org_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="TENANT_ORGANIZATION_REQUIRED: Active organization context required",
        )
    if ctx.organization_role not in ("owner", "admin") or not check_permission(ctx, permission):
        log_rbac_denial(
            db,
            ctx,
            permission,
            target_resource_type="user",
            target_resource_id=target_resource_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Organization admin access required",
        )
    return org_id


@router.get("/users")
async def list_users(
    current_user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    """List users belonging to the authenticated active organization (org owner/admin only)."""
    org_id = _resolve_org_admin_user_mgmt(ctx, db, Permission.ORG_MEMBERS_READ.value)
    rows = (
        db.query(models.User, models.OrganizationMembership.role)
        .join(
            models.OrganizationMembership,
            models.OrganizationMembership.user_id == models.User.id,
        )
        .filter(
            models.OrganizationMembership.organization_id == org_id,
            models.OrganizationMembership.status == "active",
        )
        .order_by(models.User.username.asc())
        .all()
    )
    return {
        "users": [
            {
                "username": u.username,
                "role": u.role,
                "organization_role": org_role,
                "email": u.email,
                "is_active": u.is_active,
            }
            for u, org_role in rows
        ]
    }

@router.delete("/users/{username}")
async def delete_user(
    username: str,
    current_user: models.User = Depends(get_current_user),
    ctx: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(session.get_db),
):
    """Delete a single-organization user within the active organization (org owner/admin only)."""
    org_id = _resolve_org_admin_user_mgmt(
        ctx,
        db,
        Permission.ORG_MEMBERS_REMOVE.value,
        target_resource_id=username,
    )
    if username == current_user.username:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    user = db.query(models.User).filter(models.User.username == username).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    membership = (
        db.query(models.OrganizationMembership)
        .filter(
            models.OrganizationMembership.user_id == user.id,
            models.OrganizationMembership.organization_id == org_id,
            models.OrganizationMembership.status == "active",
        )
        .first()
    )
    if membership is None:
        raise HTTPException(
            status_code=403,
            detail="CROSS_TENANT_DENIED: User does not belong to the active organization",
        )
    other_org_memberships = (
        db.query(models.OrganizationMembership)
        .filter(
            models.OrganizationMembership.user_id == user.id,
            models.OrganizationMembership.organization_id != org_id,
        )
        .count()
    )
    if other_org_memberships > 0:
        raise HTTPException(
            status_code=403,
            detail="CROSS_TENANT_DENIED: Cannot delete user belonging to other organizations",
        )
    if membership.role in ("owner", "admin"):
        remaining_admins = (
            db.query(models.OrganizationMembership)
            .filter(
                models.OrganizationMembership.organization_id == org_id,
                models.OrganizationMembership.status == "active",
                models.OrganizationMembership.role.in_(("owner", "admin")),
                models.OrganizationMembership.user_id != user.id,
            )
            .count()
        )
        if remaining_admins == 0:
            raise HTTPException(
                status_code=400,
                detail="LAST_ORG_ADMIN: Cannot delete the last active organization admin",
            )
    org_ws_ids = [
        ws_id
        for (ws_id,) in db.query(models.Workspace.id)
        .filter(models.Workspace.organization_id == org_id)
        .all()
    ]
    if org_ws_ids:
        db.query(models.WorkspaceMembership).filter(
            models.WorkspaceMembership.user_id == user.id,
            models.WorkspaceMembership.workspace_id.in_(org_ws_ids),
        ).delete(synchronize_session=False)
    db.query(models.OrganizationMembership).filter(
        models.OrganizationMembership.user_id == user.id,
        models.OrganizationMembership.organization_id == org_id,
    ).delete(synchronize_session=False)
    db.delete(user)
    db.commit()
    return {"status": "deleted", "username": username}

@router.post("/refresh")
async def refresh_token(current_user: models.User = Depends(get_current_user)):
    """Issue a new access token using the current valid one."""
    from app.core import security
    new_token = security.create_access_token({"sub": current_user.username, "role": current_user.role})
    return RefreshResponse(access_token=new_token, token_type="bearer")
