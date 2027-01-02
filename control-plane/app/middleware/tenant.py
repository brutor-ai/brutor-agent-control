# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Tenant Middleware
FastAPI middleware for automatic tenant context injection
"""


import asyncio
import contextvars
from concurrent.futures import ThreadPoolExecutor

from fastapi import Request, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response, JSONResponse
from typing import Any, Callable

from app.constants.tenant import TenantDefault
from app.constants.http import HttpHeaders
from app.database import get_db
from app.services.tenant import address, standing
from app.services.tenant.tenant_service import TenantContext, TenantService
from app.core.logging_system import BrutorLogger

logger = BrutorLogger("tenant_middleware")


# The threads that find out whose a request is. Their own, and not the event
# loop's: those run the schedulers' ticks, and a few that wait for a slow
# address would keep every request of every tenant waiting.
_RESOLVERS = ThreadPoolExecutor(max_workers=16, thread_name_prefix="tenant-of-request")


async def _resolving(find: Callable[..., Any], *args: Any) -> Any:
    """`asyncio.to_thread` on those threads."""
    context = contextvars.copy_context()
    return await asyncio.get_running_loop().run_in_executor(_RESOLVERS, lambda: context.run(find, *args))


class TenantMiddleware(BaseHTTPMiddleware):
    """
    Middleware to automatically set tenant context for each request

    This middleware:
    1. Extracts tenant_id from the verified credential (JWT claim / API key /
       CLI session / service account token)
    2. Falls back to the X-Tenant-ID header
    3. Falls back to default tenant if neither available
    4. Validates tenant is active
    5. Sets tenant context for the request
    6. Adds tenant info to request.state for easy access

    Where tenants have an address each (`app/services/tenant/address.py`), the
    address has decided before this runs, and the header says the same. There
    is no default tenant then, and no answer names the tenant.
    """

    # Paths that don't require tenant context (public endpoints)
    EXCLUDED_PATHS = [
        '/health',
        '/healthz',
        '/docs',
        '/openapi.json',
        '/favicon.ico',
        # Sys Admin login endpoint (tenant is not used for system admin)
        '/v1/auth/system/login',
        # Tenant Admin login endpoint (before tenant is known)
        '/v1/auth/tenant/login',
        # Public tenant theme — the user portal calls this BEFORE any
        # user signs in so it can theme the login screen with the
        # tenant's brand. The endpoint itself does the tenant lookup
        # from the path parameter; the middleware mustn't 401 it.
        '/v1/public/tenants',
        # Content-Security-Policy reports: a browser sends them without
        # credentials, for no tenant.
        '/v1/csp-reports',
        # The token issuers and their public JWK Sets: read by whoever
        # verifies a token, before and without any tenant.
        '/v1/issuers',
    ]

    # Tenant management (the system administrator's, who names the tenant in
    # the path) and the caller's own tenant. Neither `X-Tenant-ID` nor the
    # default tenant says anything about these; a credential that belongs to
    # a tenant does, and is held to that tenant's state as on every route.
    CREDENTIAL_ONLY_PATHS = (
        '/v1/admin/tenants',
    )

    # The partner findings routes authenticate their own callers and must
    # answer every credential failure alike (401 `integration_credential_invalid`):
    # the tenant they act on is the one `X-Tenant-ID` names, taken only when
    # it is an active tenant, and never refused here (an unknown or a
    # suspended tenant is the route's 401, not this middleware's answer). A
    # tenant taken is gated by the maintenance mode as on every other route.
    HEADER_ONLY_PATHS = (
        '/v1/integrations/',
        '/v1/internal/integrations/',
    )

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """
        Process each request and inject tenant context

        Priority order for tenant resolution:
        1. Verified credential (tenant-admin JWT claim or API-key row)
        2. X-Tenant-ID header (system admins; header-only contexts)
        3. Default tenant (for backwards compatibility)

        Args:
            request: Incoming request
            call_next: Next middleware/endpoint handler

        Returns:
            Response from next handler
        """
        # Check if path is excluded
        if self._is_excluded_path(request.url.path, request.method):
            return await call_next(request)
        if request.url.path.startswith(self.HEADER_ONLY_PATHS):
            return await self._dispatch_header_only(request, call_next)

        credential_only = request.url.path.startswith(self.CREDENTIAL_ONLY_PATHS)

        db = None
        tenant_id = None
        tenant_source = None

        # The tenant lookup is synchronous SQLAlchemy + (potentially) JWT decode.
        # This middleware runs on EVERY request, so doing the DB work inline would
        # block the single Uvicorn event loop for the duration of each query under
        # load. Offload the blocking resolution to a worker thread; only the
        # contextvar / request.state mutations stay on the event loop so the
        # TenantContext propagates into the downstream handler.
        tenant_id_header = request.headers.get(HttpHeaders.X_TENANT_ID.value)
        try:
            db, tenant_id, tenant_source, tenant = await _resolving(
                self._resolve_tenant_blocking, request, tenant_id_header, credential_only
            )
            if tenant_id is None:
                db.close()
            else:
                # Set tenant context for this request (must run on the event-loop
                # task so the contextvar is visible to call_next downstream).
                TenantContext.set_tenant_id(tenant_id)

                # Store tenant in request.state for easy access
                request.state.tenant_id = tenant_id
                request.state.tenant = tenant
                request.state.tenant_source = tenant_source  # Track where tenant came from

                # Log tenant context with source
                logger.debug(f"Tenant context set for request", context={
                    'tenant_id': tenant_id,
                    'tenant_name': tenant.name if tenant is not None else None,
                    'tenant_source': tenant_source,
                    'path': request.url.path,
                    'method': request.method
                })

        except HTTPException as http_exc:
            # Clean up before returning error response
            if db:
                db.close()
            TenantContext.clear()
            # Return JSON response directly (HTTPException doesn't work in middleware)
            return JSONResponse(
                status_code=http_exc.status_code,
                content={"detail": http_exc.detail}
            )
        except Exception as e:
            # Clean up before returning error response
            if db:
                db.close()
            TenantContext.clear()
            logger.error(f"Error in tenant middleware during setup: {e}", exc_info=True)
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={"detail": "Error processing tenant context"}
            )

        if tenant_id is None:
            # No tenant's credential, on a path no other tenant is asked for.
            return await call_next(request)

        # Process request - this is outside the try block so exceptions from
        # call_next don't get caught by our error handlers
        try:
            response = await call_next(request)

            # Add tenant header to response (for debugging/tracking)
            if address.current() is None:
                response.headers[HttpHeaders.X_TENANT_ID.value] = tenant_id
                response.headers[HttpHeaders.X_TENANT_SOURCE.value] = tenant_source

            return response
        finally:
            # Always clean up after request processing
            if db:
                db.close()
            TenantContext.clear()

    async def _dispatch_header_only(self, request: Request, call_next: Callable) -> Response:
        tenant_id = request.headers.get(HttpHeaders.X_TENANT_ID.value)
        if tenant_id and await _resolving(self._active_tenant, tenant_id):
            TenantContext.set_tenant_id(tenant_id)
            request.state.tenant_id = tenant_id
            request.state.tenant_source = "header"
        try:
            return await call_next(request)
        finally:
            TenantContext.clear()

    @staticmethod
    def _active_tenant(tenant_id: str) -> bool:
        db = next(get_db())
        try:
            TenantService.validate_tenant_cached(db, tenant_id)
            return True
        except HTTPException:
            return False
        finally:
            db.close()

    def _resolve_tenant_blocking(self, request: Request, tenant_id_header, credential_only: bool = False):
        """
        Resolve the tenant for a request using synchronous DB access.

        This runs inside a worker thread (via ``asyncio.to_thread``) so the
        synchronous SQLAlchemy queries and any JWT/API-key decoding never block
        the event loop. Only header reads off ``request`` happen here — the body
        is never touched — so accessing ``request`` from the worker thread is safe.

        ``credential_only``: the tenant of the credential or none (``tenant_id``
        None), never the header's nor the default one.

        Returns a ``(db, tenant_id, tenant_source, tenant)`` tuple. The caller
        owns ``db`` and must close it once the request is done. On any failure the
        session is closed here before the exception propagates, so a thrown
        exception never leaks a connection.
        """
        db = next(get_db())
        try:
            tenant_id = None
            tenant_source = None

            # PRIORITY 1: a verified credential — tenant-admin JWT claim, or
            # the row of an API key, a CLI session or a service account's token. A signed tenant must win over one anyone can type
            # into a header (the core proxy makes the same choice). System
            # admins carry no tenant and fall through to the header, which
            # is how they name the tenant they act on.
            try:
                tenant_id, tenant_source = TenantService.get_tenant_from_request(request, db)
                if tenant_id:
                    logger.debug(f"Tenant ID found via {tenant_source}: {tenant_id}")
            except Exception as e:
                logger.debug(f"Could not extract tenant from request: {e}")

            # An address that is no tenant's, and nobody named one: the
            # installation's own people, before they have chosen a tenant.
            no_default = address.current() is not None and not tenant_id_header
            if not tenant_id and (credential_only or no_default):
                return db, None, None, None

            # What the standing of the credential's tenant allows on this
            # route. Not asked for a tenant that is only named below.
            if tenant_id:
                standing.of_request(db, tenant_id, request)

            # PRIORITY 2: X-Tenant-ID header, only when no credential named one
            if not tenant_id and tenant_id_header:
                tenant_id = tenant_id_header
                tenant_source = "header"
                logger.debug(f"Tenant ID found in {HttpHeaders.X_TENANT_ID.value} header: {tenant_id}")

            # PRIORITY 3: Use default tenant if neither header nor JWT available
            if not tenant_id:
                logger.debug("No tenant in header or JWT, using default tenant")
                default_tenant = TenantService.get_or_create_default_tenant(db)
                tenant_id = default_tenant.id
                tenant_source = TenantDefault.ID.value

            # The address's own tenant, for a caller who has shown nothing yet:
            # a sign-in asks for its standing itself, once it has proved right,
            # and a stranger learns nothing of it.
            here = address.current()
            if tenant_source == "header" and here is not None and here.tenant_id:
                return db, tenant_id, tenant_source, None

            # Validate tenant exists and is active. `None` means the read
            # model vouched for it within the last few seconds (no query).
            tenant = TenantService.validate_tenant_cached(db, tenant_id)

            return db, tenant_id, tenant_source, tenant
        except Exception:
            # Don't leak the connection if resolution fails (e.g. validate_tenant
            # raises HTTPException for a suspended/unknown tenant).
            db.close()
            raise

    def _is_excluded_path(self, path: str, method: str) -> bool:
        """
        Check if path should be excluded from tenant context

        Args:
            path: Request path
            method: Request method

        Returns:
            True if path is excluded and this would be a public endpoint
        """
        # Exact match
        if path in self.EXCLUDED_PATHS:
            return True

        # Prefix match
        for excluded_path in self.EXCLUDED_PATHS:
            if path.startswith(excluded_path):
                return True

        # Reading an icon is public (icons are non-sensitive, server_id is globally unique).
        # Storing and deleting one is a tenant's write like any other.
        if path.endswith('/icon') and method in ("GET", "HEAD"):
            return True

        return False