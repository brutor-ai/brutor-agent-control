# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
End User Management Endpoints (Admin) - Multi-Tenant with Unified Audit Logging
Allows administrators to view and manage end users with tenant isolation
"""

import io
import csv
from typing import Any, Dict, List, Optional, Union

from app.core.model_base import BrutorModel

from app.api.v1.models.admin.pagination import PageInfo
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.operation_permissions import credential
from app.core.sync_bridge import block_on
from app.constants.tenant import TenantResourceTypes
from app.services.tenant import address, mails
from app.services.tenant.tenant_service import TenantService
from app.database import get_db
from app.database.models.admin import TenantAdmin
from app.database.models.end_user import EndUser
from app.core.admin_user.admin_principal import AdminPrincipal

from app.core.admin_user.dependencies import (
    acting_tenant_id,
    require_permission,
    get_current_admin,
    get_audit_logger
)
from app.core.admin_user.permissions import Permission
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.end_user.services.authentication import EndUserAuthentication
from app.api.v1.models.admin.end_user import (
    CreateEndUserRequest,
    CreateFederationLinkRequest,
    DeleteFederationLinkResponse,
    FederationLink,
    FederationLinkList,
    UserDetailResponse,
    UserStatusUpdate,
)
from app.api.v1.models.admin.resource_group import SetPrimaryGroupRequest
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.middleware.trusted_proxies import client_ip
from app.services import admin_audit



class EndUserListPage(BrutorModel):
    """One page of the end users, with where it sits in the whole list."""

    users: List[Dict[str, Any]]
    pagination: PageInfo
    filters: Dict[str, Any]


def _end_user_or_404(db: Session, user_id: int, tenant_id: str) -> EndUser:
    """End user `user_id` of `tenant_id`, or 404."""
    user = db.query(EndUser).filter(EndUser.id == user_id, EndUser.tenant_id == tenant_id).first()
    if user is None:
        raise HTTPException(status_code=404, detail=f"User {user_id} not found in tenant {tenant_id}")
    return user


def _failed(
    request: Request,
    db: Session,
    admin: Any,
    admin_type: Any,
    error: BaseException,
    *,
    action: str,
    before: Optional[Dict[str, Any]],
    details: Dict[str, Any],
    what: str,
) -> HTTPException:
    """A change of an end user that failed: roll its transaction back (so
    nothing of it stands), audit the attempt, and answer the failure. A
    database that cannot be reached is 503, any other failure 500; neither
    answer carries the error's text."""
    db.rollback()
    admin_audit.record(
        request, db, admin, admin_type,
        action=action,
        resource_type=TenantResourceTypes.END_USERS.value,
        before=before,
        # Nothing changed: the record's state after is its state before.
        after=before,
        details={**details, "error": type(error).__name__},
        outcome=admin_audit.FAILED,
    )
    unreachable = isinstance(error, OperationalError)
    return HTTPException(
        status_code=503 if unreachable else 500,
        detail=f"{what} failed{' (the database is unreachable)' if unreachable else ''}; nothing was changed.",
    )

def create_end_user_router(
    end_user_auth: EndUserAuthentication,
    logger: BrutorLogger
) -> APIRouter:
    """
    Create end-user management router with multi-tenant support

    Tenant isolation:
    - Tenant admins: Only manage end users within their tenant
    - System admins: Can manage end users across tenants (must specify tenant_id)
    """
    router = APIRouter(
        prefix="/admin/end-users",
        tags=["End User Management (Admin)"]
    )

    @router.get(
        "",
        response_model=EndUserListPage,
        summary="List all end users",
        description="""
        List end users.
        
        Tenant isolation:
        - Tenant admins: Only see their tenant's end users
        - System admins: See all end users or filter by tenant_id
        """
    )
    def list_end_users(
        request: Request,
        tenant_id: Optional[str] = Query(None, description="Filter by tenant (system admins only)"),
        search: Optional[str] = Query(None, description="Case-insensitive substring of the username, email or display name"),
        active_only: bool = Query(False, description="Filter active users only"),
        verified_only: bool = Query(False, description="Filter verified users only"),
        limit: int = Query(100, ge=1, le=1000, description="Max users to return"),
        offset: int = Query(0, ge=0, description="Pagination offset"),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_READ))
    ):
        """List all end users with optional filtering and tenant isolation"""
        admin, admin_type = admin_and_type

        # Eager load admin attributes for exception handlers
        admin_id = admin.id
        admin_tenant_id = acting_tenant_id(request, admin)
        admin_username = admin.username
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            users, total = block_on(end_user_auth.list_gateway_users(
                tenant_id=admin_tenant_id,
                search=search,
                active_only=active_only,
                verified_only=verified_only,
                limit=limit,
                offset=offset,
                db=db
            ))

            logger.info("End users listed", context={
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "admin_username": admin_username,
                "tenant_id": admin_tenant_id,
                "total_users": len(users),
                "total_count": total,
                "search": search,
                "active_only": active_only,
                "verified_only": verified_only
            })

            return {
                "users": users,
                "pagination": {
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                    "returned": len(users)
                },
                "filters": {
                    "tenant_id": admin_tenant_id,
                    "search": search,
                    "active_only": active_only,
                    "verified_only": verified_only
                }
            }

        except Exception as e:
            # get_db() handles rollback automatically
            logger.error("Failed to list end users", context={
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(
                status_code=500,
                detail=f"Failed to list users: {str(e)}"
            )

    # ── Create End User ────────────────────────────────────────────

    @router.post(
        "",
        response_model=Dict[str, Any],
        summary="Create end user",
        description="Create a new end user from the admin console. Optionally sends a welcome email."
    )
    def create_end_user(
        req: CreateEndUserRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_UPDATE)),
    ):
        """Create a new end user within the admin's tenant."""
        from app.database.models.end_user import EndUser
        from app.database.models.resource_group_membership import ResourceGroupMembership
        import bcrypt

        admin_obj, admin_type = admin_and_type
        admin_id = admin_obj.id

        # Resolve tenant_id
        if admin_type == "system":
            raise HTTPException(400, "System admins must use tenant-specific endpoints")
        effective_tenant_id = acting_tenant_id(request, admin_obj)

        # Check tenant quota
        TenantService.check_quota(db, effective_tenant_id, TenantResourceTypes.END_USERS)

        # Check duplicate username/email. Both are unique per tenant without
        # regard to case (unique indexes on the lower-cased values), so the
        # check is too; the index is what holds against a concurrent insert.
        from app.database.names import same_name

        if db.query(EndUser.id).filter(
            EndUser.tenant_id == effective_tenant_id, same_name(EndUser.username, req.username)
        ).first():
            raise HTTPException(409, f"Username '{req.username}' already exists")
        if req.email and db.query(EndUser.id).filter(
            EndUser.tenant_id == effective_tenant_id, same_name(EndUser.email, req.email)
        ).first():
            raise HTTPException(409, f"Email '{req.email}' already exists")

        # Hash password. bcrypt (cost 12) is ~80ms of pure CPU; this is a
        # threadpool handler, so it stays off the event loop.
        from app.core.password_rule import check_password

        password_hash = (
            bcrypt.hashpw(check_password(req.password).encode('utf-8'), bcrypt.gensalt())
        ).decode("utf-8")

        # Resolve default role if not specified
        from app.database.models.admin import TenantRole

        role_id = req.role_id
        if role_id and not db.query(TenantRole).filter(
            TenantRole.id == role_id,
            TenantRole.tenant_id == effective_tenant_id,
        ).first():
            raise HTTPException(404, f"Role '{role_id}' not found")
        if not role_id:
            default_role = db.query(TenantRole).filter(
                TenantRole.tenant_id == effective_tenant_id,
                TenantRole.name == "Tenant User"
            ).first()
            if default_role:
                role_id = default_role.id

        # Create user
        user = EndUser(
            tenant_id=effective_tenant_id,
            username=req.username,
            email=req.email,
            display_name=req.display_name or req.username,
            password_hash=password_hash,
            role_id=role_id,
            is_active=True,
            is_verified=True,  # Admin-created users are pre-verified
            avatar_url=req.avatar_url,
        )
        db.add(user)
        db.flush()  # Get the user ID

        # Add to resource groups if specified.
        # First successful group becomes the user's primary group — matches
        # the API-key invariant of "one key -> one group" and provides a
        # clear default runtime scope.
        groups_added = []
        if req.group_ids:
            from app.database.models.resource_group import ResourceGroup
            for gid in req.group_ids:
                group = db.query(ResourceGroup).filter(
                    ResourceGroup.id == gid,
                    ResourceGroup.tenant_id == effective_tenant_id
                ).first()
                if group:
                    # NOTE: `id` is an Integer autoincrement PK (do NOT set it)
                    # and the model has a `role` column, not `membership_type`.
                    # The previous code set both — plus called the nonexistent
                    # `ulid.new()` (ulid-py API; this project uses python-ulid)
                    # — so this path 500'd on every create-with-groups. Matches
                    # the canonical construction in resource_groups.py /
                    # tenant_provisioning.py.
                    membership = ResourceGroupMembership(
                        tenant_id=effective_tenant_id,
                        user_id=user.id,
                        group_id=gid,
                        role="member",
                        added_by=admin_id,
                    )
                    db.add(membership)
                    groups_added.append(gid)
                    if user.primary_group_id is None:
                        user.primary_group_id = gid

        # The record of the creation, in the shape of every admin change
        # (`app/services/admin_audit`): written with the commit of the
        # creation it reports, dropped with its rollback.
        admin_audit.record(
            request, db, admin_obj, admin_type,
            action="create_end_user",
            resource_type=TenantResourceTypes.END_USERS.value,
            before=None,
            after=user,
            details={"groups_added": groups_added},
        )
        db.commit()

        # Send welcome email. The account is there either way: where the
        # tenant's mails are used up, the answer says that none was sent.
        held = mails.may_send(effective_tenant_id) if req.send_welcome_email and req.email else None
        if req.send_welcome_email and req.email and held is None:
            try:
                from app.services.email import EmailService
                email_svc = EmailService()
                # Get tenant display name
                from app.database.models.tenant import Tenant
                tenant = db.query(Tenant).filter(Tenant.id == effective_tenant_id).first()
                tenant_name = tenant.display_name if tenant else effective_tenant_id

                # SECURITY: never email the plaintext password. The admin set
                # it and shares it with the user out-of-band; the welcome email
                # only confirms the account (see EmailService.send_welcome_email).
                sent = block_on(email_svc.send_welcome_email(
                    to_email=req.email,
                    username=req.username,
                    display_name=req.display_name or req.username,
                    tenant_name=tenant_name,
                    tenant_id=effective_tenant_id,
                ))
                if sent:
                    logger.info("Welcome email sent", context={
                        "admin_id": admin_id, "user_id": str(user.id)
                    })
            except Exception as e:
                logger.error(f"Failed to send welcome email: {type(e).__name__}", context={
                    "admin_id": admin_id, "user_id": str(user.id)
                })
                # Non-blocking — user is already created

        return {
            "success": True,
            "user": user.to_dict(),
            "groups_added": groups_added,
            "welcome_email_sent": req.send_welcome_email and bool(req.email) and held is None,
            **({"welcome_email_held": held.message} if held is not None else {}),
        }

    # ── Get End User Details ──────────────────────────────────────

    @router.get(
        "/{user_id}",
        response_model=UserDetailResponse,
        summary="Get end user details",
        description="Get end user details (tenant isolation enforced)"
    )
    def get_end_user_details(
        user_id: int,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_READ))
    ):
        """Get detailed user information including OAuth clients and API keys with tenant verification"""
        admin, admin_type = admin_and_type

        # Eager load admin attributes
        admin_id = admin.id
        admin_tenant_id = acting_tenant_id(request, admin)
        admin_username = admin.username
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            # Get user info (includes tenant_id check in service)
            user = block_on(end_user_auth.get_gateway_user(user_id=user_id, tenant_id=admin_tenant_id, db=db))
            if not user:
                raise HTTPException(
                    status_code=404,
                    detail=f"User {user_id} not found in tenant {admin_tenant_id}"
                )

            logger.info("End user details accessed", context={
                "admin_id": admin_id,
                "admin_username": admin_username,
                "tenant_id": admin_tenant_id,
                "user_id": user_id
            })

            return UserDetailResponse(
                **user
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to get end user details", context={
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "user_id": user_id,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(
                status_code=500,
                detail=f"Failed to get user details: {str(e)}"
            )

    @router.patch(
        "/{user_id}/status",
        summary="Update end user status",
        description=(
            "Activate or deactivate an end user account. Deactivation ends every session and "
            "credential issued to the person so far. The change and its audit record are one "
            "transaction: the answer is 200 only once both are committed. A failure answers "
            "500 (503 when the database is unreachable), changes nothing, and is audited."
        ),
        responses={
            404: {"description": "No such end user in the tenant"},
            500: {"description": "The change failed; nothing was changed"},
            503: {"description": "The database is unreachable; nothing was changed"},
        },
    )
    def update_end_user_status(
        user_id: int,
        status_update: UserStatusUpdate,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_UPDATE)),
    ):
        """Update end user status with tenant isolation and audit logging"""
        admin, admin_type = admin_and_type
        tenant_id = acting_tenant_id(request, admin)
        action = "end_user_status_update"
        requested = {"is_active": status_update.is_active}

        user = _end_user_or_404(db, user_id, tenant_id)
        before = admin_audit.snapshot(user)
        try:
            updated = block_on(end_user_auth.update_gateway_user_status(
                user_id=user_id,
                is_active=status_update.is_active,
                tenant_id=tenant_id,
                db=db
            ))
            if updated is None:
                # Gone between the read and the write (deleted meanwhile).
                raise HTTPException(status_code=404, detail=f"User {user_id} not found in tenant {tenant_id}")
            admin_audit.record(
                request, db, admin, admin_type,
                action=action,
                resource_type=TenantResourceTypes.END_USERS.value,
                before=before,
                after=updated,
                details={"requested": requested},
            )
            db.commit()
        except HTTPException:
            raise
        except Exception as e:
            raise _failed(request, db, admin, admin_type, e, action=action, before=before,
                          details={"requested": requested}, what="The status change") from e

        logger.info("End user status updated", context={
            "admin_id": admin.id,
            "tenant_id": tenant_id,
            "user_id": user_id,
            "old_status": before.get("is_active"),
            "new_status": status_update.is_active
        })
        return {
            "message": "User status updated successfully",
            "user": updated.to_dict(),
        }

    @router.patch(
        "/{user_id}/primary-group",
        summary="Set primary resource group for an end user",
        description=(
            "Sets the primary (active) resource group for a portal user. "
            "This group is used as the default runtime scope when the "
            "user's requests do not explicitly carry an X-Resource-Group "
            "header. The user must already be a member of the group."
        ),
    )
    def set_primary_group(
        user_id: int,
        body: "SetPrimaryGroupRequest",
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        from app.database.models.end_user import EndUser
        from app.database.models.resource_group_membership import ResourceGroupMembership

        admin, admin_type = admin_and_type
        admin_tenant_id = acting_tenant_id(request, admin)

        user = db.query(EndUser).filter(
            EndUser.id == user_id,
            EndUser.tenant_id == admin_tenant_id,
        ).first()
        if not user:
            raise HTTPException(status_code=404, detail=f"User {user_id} not found")

        # User must be a current member of the target group.
        membership = db.query(ResourceGroupMembership).filter(
            ResourceGroupMembership.user_id == user_id,
            ResourceGroupMembership.group_id == body.group_id,
            ResourceGroupMembership.tenant_id == admin_tenant_id,
        ).first()
        if not membership:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"User {user_id} is not a member of group {body.group_id}. "
                    "Add the user to the group first."
                ),
            )

        previous = user.primary_group_id
        user.primary_group_id = body.group_id
        db.flush()

        audit.log(
            action="end_user_set_primary_group",
            admin=admin,
            admin_type=admin_type,
            tenant_id=admin_tenant_id,
            success=True,
            resource_type=TenantResourceTypes.END_USERS.value,
            resource_id=str(user_id),
            details={
                "previous_group_id": previous,
                "new_group_id": body.group_id,
            },
            db=db,
        )

        return {
            "user_id": user_id,
            "primary_group_id": body.group_id,
            "previous_primary_group_id": previous,
        }

    @router.delete(
        "/{user_id}",
        summary="Delete end user",
        description=(
            "Delete an end user and what the database removes with it: the rows that refer to the "
            "person and are deleted with it (API keys, group memberships, identity provider links, "
            "recovery codes, knowledge-base connector identities, ...) and the rows that are kept "
            "with the reference cleared (the owner of an agent identity, usage records, ...). The "
            "audit record names who deleted whom, when, the person as it was, and what was removed "
            "and cleared, with counts. The deletion and its record are one transaction: the answer "
            "is 200 only once both are committed. A failure answers 500 (503 when the database is "
            "unreachable), deletes nothing, and is audited."
        ),
        responses={
            404: {"description": "No such end user in the tenant"},
            500: {"description": "The deletion failed; nothing was deleted"},
            503: {"description": "The database is unreachable; nothing was deleted"},
        },
    )
    def delete_end_user(
        user_id: int,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_DELETE)),
    ):
        """Delete end user with tenant isolation, cascade cleanup, and audit logging"""
        admin, admin_type = admin_and_type
        admin_id = admin.id
        admin_tenant_id = acting_tenant_id(request, admin)
        admin_username = admin.username
        action = "end_user_delete"

        user = _end_user_or_404(db, user_id, admin_tenant_id)
        before = admin_audit.snapshot(user)
        username = user.username
        try:
            gone = block_on(end_user_auth.delete_gateway_user_account(user_id, tenant_id=admin_tenant_id, db=db))
            if gone is None:
                # Gone between the read and the write (deleted meanwhile).
                raise HTTPException(status_code=404, detail=f"User {user_id} not found in tenant {admin_tenant_id}")
            admin_audit.record(
                request, db, admin, admin_type,
                action=action,
                resource_type=TenantResourceTypes.END_USERS.value,
                before=before,
                after=None,
                details=gone,
            )
            db.commit()
        except HTTPException:
            raise
        except Exception as e:
            raise _failed(request, db, admin, admin_type, e, action=action, before=before,
                          details={}, what="The deletion") from e

        logger.info("End user deleted", context={
            "admin_id": admin_id,
            "tenant_id": admin_tenant_id,
            "deleted_user_id": user_id,
            "deleted_username": username,
            **gone,
        })

        return {
            "message": "User deleted successfully",
            "user_id": user_id,
            "username": username,
            "deleted_at": datetime.now(timezone.utc).isoformat(),
            "deleted_by": admin_username,
            **gone,
        }

    @router.get(
        "/export/csv",
        summary="Export end users to CSV",
        description="""
        Export end users to CSV.
        
        Tenant isolation:
        - Tenant admins: Export only their tenant's end users
        - System admins: Export all end users or filter by tenant_id
        """
    )
    def export_end_users_csv(
        request: Request,
        tenant_id: Optional[str] = Query(None, description="Filter by tenant (system admins only)"),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_READ))
    ):
        """Export all end users to CSV format with tenant isolation"""
        admin, admin_type = admin_and_type

        # Eager load admin attributes
        admin_id = admin.id
        admin_tenant_id = acting_tenant_id(request, admin)
        admin_username = admin.username
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            # Get all users
            users, total = block_on(end_user_auth.list_gateway_users(
                tenant_id=admin_tenant_id,
                limit=10000,
                offset=0,
                db=db
            ))

            # Create CSV
            output = io.StringIO()
            writer = csv.writer(output)

            # Write header
            writer.writerow([
                "ID", "Tenant ID", "Username", "Email", "Display Name",
                "Verified", "Active", "Created At", "Last Login"
            ])

            # Write data
            for user in users:
                writer.writerow([
                    user["id"],
                    user.get("tenant_id", ""),
                    user["username"],
                    user.get("email", ""),
                    user.get("display_name", ""),
                    "Yes" if user["is_verified"] else "No",
                    "Yes" if user["is_active"] else "No",
                    user["created_at"],
                    user.get("last_login", "Never")
                ])

            output.seek(0)

            logger.info("End users exported to CSV", context={
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "admin_username": admin_username,
                "tenant_id": admin_tenant_id,
                "user_count": len(users)
            })

            timestamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
            tenant_suffix = f"-{admin_tenant_id}" if admin_tenant_id else ""
            return StreamingResponse(
                iter([output.getvalue()]),
                media_type="text/csv",
                headers={
                    "Content-Disposition": (
                        f"attachment; filename=end-users{tenant_suffix}-{timestamp}.csv"
                    )
                }
            )

        except Exception as e:
            # get_db() handles rollback automatically
            logger.error("Failed to export end users", context={
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(
                status_code=500,
                detail=f"Failed to export users: {str(e)}"
            )

    @router.get(
        "/export/json",
        summary="Export end users to JSON",
        description="""
        Export end users to JSON.
        
        Tenant isolation:
        - Tenant admins: Export only their tenant's end users
        - System admins: Export all end users or filter by tenant_id
        """
    )
    def export_end_users_json(
        request: Request,
        tenant_id: Optional[str] = Query(None, description="Filter by tenant (system admins only)"),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_READ))
    ):
        """Export all end users to JSON format with tenant isolation"""
        admin, admin_type = admin_and_type

        # Eager load admin attributes
        admin_id = admin.id
        admin_tenant_id = acting_tenant_id(request, admin)
        admin_username = admin.username
        admin_type_value = admin_type.value if hasattr(admin_type, 'value') else str(admin_type)

        try:
            # Get all users
            users, total = block_on(end_user_auth.list_gateway_users(
                tenant_id=admin_tenant_id,
                limit=10000,
                offset=0,
                db=db
            ))

            logger.info("End users exported to JSON", context={
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "admin_username": admin_username,
                "tenant_id": admin_tenant_id,
                "user_count": len(users)
            })

            return {
                "users": users,
                "total": len(users),
                "tenant_id": admin_tenant_id,
                "exported_at": datetime.now(timezone.utc).isoformat() + "Z",
                "exported_by": admin_username
            }

        except Exception as e:
            # get_db() handles rollback automatically
            logger.error("Failed to export end users", context={
                "admin_id": admin_id,
                "admin_type": admin_type_value,
                "error": str(e)
            }, exc_info=True)
            raise HTTPException(
                status_code=500,
                detail=f"Failed to export users: {str(e)}"
            )

    # ── Photo Upload / Serve / Delete ────────────────────────────

    @router.post(
        "/{user_id}/photo",
        summary="Upload end user photo",
        description="Upload a profile photo for an end user (max 5MB, JPEG/PNG/WebP)."
    )
    def upload_end_user_photo(
        user_id: int,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        from app.database.models.end_user import EndUser
        import hashlib

        admin_obj, admin_type = admin_and_type
        if admin_type == "system":
            raise HTTPException(400, "Use tenant-specific endpoint")
        tenant_id = acting_tenant_id(request, admin_obj)

        user = db.query(EndUser).filter(
            EndUser.id == user_id, EndUser.tenant_id == tenant_id
        ).first()
        if not user:
            raise HTTPException(404, "User not found")

        form = block_on(request.form())
        file = form.get("file")
        if not file:
            raise HTTPException(400, "No file uploaded")

        data = block_on(file.read())
        if len(data) > 5 * 1024 * 1024:
            raise HTTPException(400, "File too large (max 5MB)")

        content_type = file.content_type or "image/jpeg"
        if content_type not in ("image/jpeg", "image/png", "image/webp", "image/gif"):
            raise HTTPException(400, f"Unsupported image type: {content_type}")

        photo_hash = hashlib.sha256(data).hexdigest()
        user.photo_data = data
        user.photo_mime_type = content_type
        user.photo_size = len(data)
        user.photo_hash = photo_hash
        # Embed the FULL hash as the photo capability token (was truncated to
        # 8 hex / 32 bits). The public photo route requires this `?h=` token,
        # so it can't be enumerated by integer id — full length makes the
        # token cryptographically unguessable.
        user.avatar_url = f"/v1/assets/users/end-user/{user_id}/photo?h={photo_hash}"
        db.commit()

        audit.log(
            action="upload_end_user_photo",
            db=db,
            admin=admin_obj,
            admin_id=admin_obj.id,
            admin_type=admin_type,
            success=True,
            resource_type=TenantResourceTypes.END_USERS.value,
            resource_id=str(user.id),
            tenant_id=tenant_id,
            details={
                "username": user.username,
                "content_type": content_type,
                "photo_size": len(data),
            },
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            request_method=request.method,
            request_path=str(request.url.path),
        )

        return {"success": True, "avatar_url": user.avatar_url}

    @router.delete(
        "/{user_id}/photo",
        summary="Delete end user photo"
    )
    def delete_end_user_photo(
        user_id: int,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_UPDATE)),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
    ):
        from app.database.models.end_user import EndUser

        admin_obj, admin_type = admin_and_type
        if admin_type == "system":
            raise HTTPException(400, "Use tenant-specific endpoint")
        tenant_id = acting_tenant_id(request, admin_obj)

        user = db.query(EndUser).filter(
            EndUser.id == user_id, EndUser.tenant_id == tenant_id
        ).first()
        if not user:
            raise HTTPException(404, "User not found")

        user.photo_data = None
        user.photo_mime_type = None
        user.photo_size = None
        user.photo_hash = None
        user.avatar_url = None
        db.commit()

        audit.log(
            action="delete_end_user_photo",
            db=db,
            admin=admin_obj,
            admin_id=admin_obj.id,
            admin_type=admin_type,
            success=True,
            resource_type=TenantResourceTypes.END_USERS.value,
            resource_id=str(user.id),
            tenant_id=tenant_id,
            details={"username": user.username},
            ip_address=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            request_method=request.method,
            request_path=str(request.url.path),
        )

        return {"success": True}

    # ------------------------------------------------------------------
    # Federation links: the identity provider subjects a person is. An MCP
    # client's access token from the gateway's OAuth facade for a linked
    # subject is that person's credential. The person makes a link by
    # connecting an OAuth MCP server in the Portal; an administrator makes
    # one here (the way in a Community gateway, which has no Portal).
    # ------------------------------------------------------------------

    def _tenant_person(request: Request, db: Session, admin_obj, admin_type, user_id: int, *, lock: bool):
        from app.database.models.end_user import EndUser

        if admin_type == "system":
            raise HTTPException(400, "Use tenant-specific endpoint")
        tenant_id = acting_tenant_id(request, admin_obj)
        q = db.query(EndUser).filter(EndUser.id == user_id, EndUser.tenant_id == tenant_id)
        user = (q.with_for_update() if lock else q).first()
        if not user:
            raise HTTPException(404, "User not found")
        return tenant_id, user

    def _link_conflict(db: Session, tenant_id: str, user_id: int, idp_server_id: str, subject: str) -> Optional[str]:
        """Why linking `subject` of `idp_server_id` to `user_id` conflicts
        with a link that exists, or None."""
        from app.database.models.end_user_idp_link import EndUserIdpLink

        holder = (
            db.query(EndUserIdpLink.end_user_id)
            .filter(EndUserIdpLink.tenant_id == tenant_id, EndUserIdpLink.idp_server_id == idp_server_id,
                    EndUserIdpLink.idp_subject == subject)
            .scalar()
        )
        if holder is not None and holder != user_id:
            return "federation_link_subject_taken"
        own = (
            db.query(EndUserIdpLink.id)
            .filter(EndUserIdpLink.end_user_id == user_id, EndUserIdpLink.idp_server_id == idp_server_id)
            .first()
        )
        return "federation_link_exists" if own is not None else None

    _CONFLICT_MESSAGES = {
        "federation_link_subject_taken": (
            "This subject of the identity provider is already linked to another person of the tenant. "
            "Remove that link first."
        ),
        "federation_link_exists": (
            "The person already has a link to this identity provider. Remove it first to link another subject."
        ),
    }

    @router.get(
        "/{user_id}/federation-links",
        response_model=FederationLinkList,
        summary="List an end user's federation links",
        description=(
            "The identity provider subjects linked to the end user, oldest first: an MCP client's access "
            "token from the gateway's OAuth facade for one of them is this person's credential."
        ),
    )
    def list_end_user_federation_links(
        user_id: int,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_READ)),
    ):
        admin_obj, admin_type = admin_and_type
        _, user = _tenant_person(request, db, admin_obj, admin_type, user_id, lock=False)
        return {"links": [link.to_dict() for link in user.federation_links]}

    @router.post(
        "/{user_id}/federation-links",
        response_model=FederationLink,
        status_code=201,
        summary="Link an identity provider subject to an end user",
        description=(
            "Link the subject an identity provider of the tenant knows the person as. From then on an MCP "
            "client's access token from the gateway's OAuth facade for that subject is this person's "
            "credential. A person links several identity providers, one subject each; a subject is one "
            "person's. A conflicting link is refused 409 (`federation_link_subject_taken`: another person "
            "has the subject; `federation_link_exists`: this person already has a link to the provider) and "
            "nothing is written. An identity provider of another tenant, or none, is 404. Audited, "
            "refusals included."
        ),
        responses={404: {"description": "No such person or identity provider in the tenant"},
                   409: {"description": "A conflicting link exists"}},
    )
    def create_end_user_federation_link(
        user_id: int,
        body: CreateFederationLinkRequest,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_UPDATE)),
    ):
        from sqlalchemy.exc import IntegrityError
        from app.database.models.end_user_idp_link import EndUserIdpLink, LINKED_BY_ADMINISTRATOR
        from app.database.models.idp_server import IdPServer

        admin_obj, admin_type = admin_and_type
        tenant_id, user = _tenant_person(request, db, admin_obj, admin_type, user_id, lock=True)
        idp = (
            db.query(IdPServer.id)
            .filter(IdPServer.id == body.idp_server_id, IdPServer.tenant_id == tenant_id)
            .first()
        )
        if idp is None:
            db.rollback()
            raise HTTPException(404, "Identity provider not found")

        def refuse(code: str):
            db.rollback()
            admin_audit.record(
                request, db, admin_obj, admin_type,
                action="end_user_federation_link_create",
                resource_type=TenantResourceTypes.END_USERS.value,
                before=None, after=None,
                resource_id=str(user_id), tenant_id=tenant_id,
                details={"reason": code, "idp_server_id": body.idp_server_id, "idp_subject": body.idp_subject},
                outcome=admin_audit.FAILED,
            )
            db.commit()
            raise Refusal(409, code, _CONFLICT_MESSAGES[code])

        conflict = _link_conflict(db, tenant_id, user_id, body.idp_server_id, body.idp_subject)
        if conflict:
            refuse(conflict)
        link = EndUserIdpLink(
            tenant_id=tenant_id, end_user_id=user.id, idp_server_id=body.idp_server_id,
            idp_subject=body.idp_subject, linked_by=LINKED_BY_ADMINISTRATOR,
            linked_by_admin=admin_obj.username,
        )
        db.add(link)
        try:
            db.flush()
        except IntegrityError:
            # A link made between the check and the insert (by the person in
            # the Portal, or another administrator): the unique keys decided.
            db.rollback()
            refuse(_link_conflict(db, tenant_id, user_id, body.idp_server_id, body.idp_subject)
                   or "federation_link_subject_taken")
        db.refresh(link)
        admin_audit.record(
            request, db, admin_obj, admin_type,
            action="end_user_federation_link_create",
            resource_type=TenantResourceTypes.END_USERS.value,
            before=None, after=link.to_dict(),
            resource_id=str(user_id), tenant_id=tenant_id,
        )
        db.commit()
        return link.to_dict()

    @router.delete(
        "/{user_id}/federation-links/{link_id}",
        response_model=DeleteFederationLinkResponse,
        summary="Remove an end user's federation link",
        description=(
            "Remove one identity provider subject linked to the end user, whoever made the link. An MCP "
            "client's access token for that subject is refused from its next call on. Audited. A link that "
            "is not this person's, or none, is 404."
        ),
    )
    def delete_end_user_federation_link(
        user_id: int,
        link_id: str,
        request: Request,
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        admin: AdminPrincipal = Depends(require_permission(Permission.END_USER_UPDATE)),
    ):
        from app.database.models.end_user_idp_link import EndUserIdpLink

        admin_obj, admin_type = admin_and_type
        tenant_id, _ = _tenant_person(request, db, admin_obj, admin_type, user_id, lock=False)
        link = (
            db.query(EndUserIdpLink)
            .filter(EndUserIdpLink.id == link_id, EndUserIdpLink.end_user_id == user_id,
                    EndUserIdpLink.tenant_id == tenant_id)
            .with_for_update()
            .first()
        )
        if link is None:
            db.rollback()
            raise HTTPException(404, "Federation link not found")
        removed = link.to_dict()
        db.delete(link)
        admin_audit.record(
            request, db, admin_obj, admin_type,
            action="end_user_federation_link_delete",
            resource_type=TenantResourceTypes.END_USERS.value,
            before=removed, after=None,
            resource_id=str(user_id), tenant_id=tenant_id,
        )
        db.commit()
        return {"success": True, "removed": removed}

    @router.get(
        "/{user_id}/photo",
        summary="Get end user photo",
        description="Serve the end user's profile photo (public, cacheable).",
        openapi_extra=credential("the photo's capability token (the `h` query parameter)"),
    )
    def get_end_user_photo(
        user_id: int,
        request: Request,
        h: Optional[str] = Query(None, description="Photo capability token (prefix of photo_hash)"),
        db: Session = Depends(get_db),
    ):
        """Serve photo, gated by the `?h=` capability token (a prefix of the
        photo_hash) — the canonical route is `/v1/assets/...`; this one
        mirrors it. The token stops enumeration of photos by integer id and
        cross-tenant scraping; 404 when absent/mismatched."""
        from app.database.models.end_user import EndUser
        from app.core.photo_token import photo_token_ok
        from fastapi.responses import Response

        user = db.query(EndUser).filter(EndUser.id == user_id).first()
        if not user or not user.photo_data or not photo_token_ok(user.photo_hash, h) or not address.shows(user.tenant_id):
            raise HTTPException(404, "Photo not found")

        # ETag conditional request
        etag = user.photo_hash or ""
        if_none_match = request.headers.get("if-none-match", "")
        if etag and if_none_match == etag:
            return Response(status_code=304)

        return Response(
            content=user.photo_data,
            media_type=user.photo_mime_type or "image/jpeg",
            headers={
                "Cache-Control": "public, max-age=86400",
                "ETag": etag,
            },
        )

    return router