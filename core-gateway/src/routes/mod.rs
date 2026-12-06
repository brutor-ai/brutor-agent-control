// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

pub mod a2a;
pub mod a2a_v1;
pub mod anthropic;
pub mod approvals;
pub mod audio_speech;
pub mod audio_transcribe;
// The token exchange (`POST /v1/auth/token`).
pub mod auth_token;
pub mod files;
pub mod gateway;
pub mod gemini;
pub mod icons;
// The internal token verification the control plane calls.
pub mod forwarded_canary;
pub mod identity_internal;
// The administrator's guardrail Test, which the control plane calls.
pub mod guardrails_internal;
pub mod images;
pub mod integrations;
pub mod llm;
pub mod llm_helpers;
pub mod mcp;
pub mod mcp_catalog;
pub mod media;
pub mod metrics;
pub mod oauth;
pub mod offset_page;
// The window a list route serves, refused when out of range.
pub mod page_window;
// Portal self-service for kb_connector_identity_mappings.
// Restricted to the authenticated user's own rows; the POST stub
// returns 501 because real self-link requires per-connector OAuth.
pub mod request;
pub mod route_helpers;
// Explicit run finalization.
pub mod assurance_auth;
pub mod assurance_checks;
pub mod audit;
pub mod evidence;
// Optional AAC profile (flag-gated).
pub mod evidence_aac;
pub mod otel_ingest;
pub mod run_feedback;
pub mod run_policy_assurance;
pub mod runs;
pub mod skills;
pub mod video;
pub mod vmcp;

/// The workload identity routes: the token exchange (`POST /v1/auth/token`),
/// the internal token verification the control plane calls
/// (`/v1/internal/identity/`) and the tenants' token signing keys
/// (`/.well-known/brutor-token-keys/{tenant_id}`). Each router names its
/// full paths.
pub fn identity_routes() -> axum::Router<crate::services::SharedState> {
    auth_token::router()
        .merge(identity_internal::router())
        .merge(forwarded_canary::router())
        .merge(crate::services::token_service::jwks::router())
}
