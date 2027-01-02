// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The tenant of a governed route's public answers, from the path
//!
//! A standard MCP client knows a server's URL and nothing else: it sends no
//! `X-Tenant-ID`, and before it has authorized it has no credential that
//! names a tenant. Two answers of a governed MCP or vMCP route are for that
//! client, and they need the tenant only to be found:
//!
//! - the route's RFC 9728 protected-resource metadata (its own
//!   `/.well-known/oauth-protected-resource` and the root-level form);
//! - the `401` to a call that carries **no credential at all**, which says
//!   where that metadata is (RFC 9728 §5.1).
//!
//! For those two, and only those, the tenant is the one the server id in the
//! path belongs to ([`tenant_of`]). It is never an authorization input: a
//! call that carries any credential is never answered with it, and nothing
//! past these two answers ever sees it (`routes::mcp`, `routes::vmcp`).
//!
//! What the answer reveals is what the metadata is for: that a server with
//! an authorization server exists. A server id that is unknown, disabled, of
//! a suspended or blocked tenant, or not even well formed is answered exactly
//! alike (same status, same body), with the same one database round trip, so
//! neither the answer nor its timing tells them apart ([`bindable`]).

use axum::http::HeaderMap;
use sqlx::PgPool;

use crate::services::SharedState;
use crate::services::mcp_access_token::RouteKind;
use crate::services::tenant_gate::Asked;

/// Where the metadata of the governed servers is read.
const PUBLIC_METADATA: &str = "/.well-known/oauth-protected-resource/v1/proxy/";

/// The longest id a server row has (`mcp_servers.id`, `virtual_servers.id`).
const MAX_ID_CHARS: usize = 255;

/// Whether `id` could be a server id at all: 1 to 255 characters, none a
/// control character (a NUL is not even storable in Postgres text), and one
/// path segment that is no dot-segment however it is encoded (`..`, `%2e`,
/// `a%2fb`: `services::dot_segments`), so the resource path of the metadata
/// names exactly the route it appears to.
pub fn well_formed(id: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= MAX_ID_CHARS
        && !id.chars().any(char::is_control)
        && crate::services::dot_segments::is_plain_segment(id)
}

/// The value to look `id` up with: itself when it is well formed, else the
/// empty string, which no server has. A malformed id is so looked up like an
/// unknown one, with the same query, instead of being refused early (which
/// would answer it faster) or sent to the database as it is (where a NUL is an
/// error, not "not found").
pub fn bindable(id: &str) -> &str {
    if well_formed(id) { id } else { "" }
}

/// Whether the request carries anything that is, or claims to be, a
/// credential: an `Authorization`, `X-Gateway-Authorization` or `X-API-Key`
/// header, a cookie, or a client certificate. Only a request with none of
/// these gets the path's tenant.
pub fn carries_credential(headers: &HeaderMap, caller: &crate::routes::request::Caller) -> bool {
    [
        axum::http::header::AUTHORIZATION.as_str(),
        "x-gateway-authorization",
        crate::constants::headers::X_API_KEY,
        axum::http::header::COOKIE.as_str(),
    ]
    .iter()
    .any(|name| headers.contains_key(*name))
        || caller.certificate().is_some()
}

/// The tenant whose enabled `kind` server `id` is, when that tenant is
/// served (not suspended, not blocked by the installation's tenant gate).
/// `None` for every other id, malformed ones included, after one lookup.
/// For the two public answers of the module doc, never for authorization.
pub async fn tenant_of(
    state: &SharedState,
    kind: RouteKind,
    id: &str,
) -> Result<Option<String>, sqlx::Error> {
    let tenant = lookup(&state.db, kind, bindable(id)).await?;
    let Some(tenant) = tenant else {
        return Ok(None);
    };
    if state.tenant_gate.gates() {
        // A stranger's question for the server's metadata, whatever it sent.
        let asked = Asked {
            method: "GET",
            path: PUBLIC_METADATA,
        };
        match state
            .tenant_gate
            .check(&state.db, &tenant, asked, None)
            .await
        {
            Ok(None) => {}
            // Blocked, or a gate that cannot decide: no tenant to answer for.
            Ok(Some(_)) | Err(_) => return Ok(None),
        }
    }
    Ok(Some(tenant))
}

/// The tenant by whose rules the calls of a request go that comes to a path
/// which resolves no tenant (`TenantRule::Open`): the one in the path, the one
/// whose MCP server the path names, or the one that is `named`. For where the
/// calls may lead (`services::outbound_policy`), never for authorization: a
/// request cannot reach more by it, only what that tenant's own settings name.
/// `None`: nobody's, and the calls enter no private network.
pub async fn whose_settings(
    state: &SharedState,
    path: &str,
    named: Option<String>,
) -> Option<String> {
    let first = |rest: &str| rest.split('/').next().map(str::to_string);
    if let Some(rest) = path.strip_prefix("/a2a/") {
        return first(rest);
    }
    let Some(rest) = path.strip_prefix("/v1/proxy/oauth/") else {
        return named;
    };
    let server = first(rest)?;
    match lookup(&state.db, RouteKind::Mcp, bindable(&server)).await {
        Ok(tenant) => tenant,
        Err(error) => {
            tracing::error!(%error, "whose an MCP server is could not be read");
            None
        }
    }
}

async fn lookup(db: &PgPool, kind: RouteKind, id: &str) -> Result<Option<String>, sqlx::Error> {
    let sql = match kind {
        RouteKind::Mcp => {
            "SELECT s.tenant_id FROM mcp_servers s JOIN tenants t ON t.id = s.tenant_id \
              WHERE s.id = $1 AND $1 <> '' AND s.enabled = true AND t.suspended = false"
        }
        RouteKind::Vmcp => {
            "SELECT s.tenant_id FROM virtual_servers s JOIN tenants t ON t.id = s.tenant_id \
              WHERE s.id = $1 AND $1 <> '' AND s.enabled = true AND t.suspended = false"
        }
    };
    sqlx::query_scalar(sql).bind(id).fetch_optional(db).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_is_well_formed_only_when_a_server_could_have_it() {
        assert!(well_formed("srv-1"));
        assert!(well_formed(&"a".repeat(255)));
        for bad in [
            "",
            "a\0b",
            "a\nb",
            "\u{7f}",
            &"a".repeat(256),
            // A dot-segment, or more than one segment, however encoded.
            ".",
            "..",
            "%2e%2e",
            "%252E%252E",
            "../srv-1",
            "..%2fsrv-1",
            "a\\b",
        ] {
            assert!(!well_formed(bad), "{bad:?}");
            assert_eq!(bindable(bad), "", "{bad:?}");
        }
        assert_eq!(bindable("srv-1"), "srv-1");
    }
}
