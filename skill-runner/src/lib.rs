// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Brutor Skill Runner — library entry point.
//!
//! Re-exports the public types and routes for testing. The binary
//! crate (`main.rs`) is a thin orchestrator that loads config, builds
//! the axum app via [`api::build_router`], and runs it.
//!
//! # Architecture (one page)
//!
//! The runner is a stateless HTTP service. The proxy sends a
//! self-contained execution payload — scripts + assets + resources
//! inline, with the version's content manifest — and the runner verifies
//! it (`verify`), runs each script in a sandbox (`sandbox`, `confine`, and
//! under gVisor `rootfs`) whose
//! only network is the egress proxy (`egress`), and returns the captured
//! output. The runner NEVER reads from Postgres, NEVER holds proxy secrets,
//! NEVER calls upstream LLM/MCP providers; its only outbound connections
//! are the ones the egress proxy makes for a skill's allow-list.
//!
//! Threat model and hardening rationale are in
//! `THREAT-MODEL.md` at the repository root.

pub mod admission;
pub mod api;
pub mod auth;
pub mod config;
#[cfg(target_os = "linux")]
pub mod confine;
pub mod diskwatch;
pub mod egress;
pub mod env_registry;
pub mod env_vars;
pub mod executor;
pub mod logging;
pub mod manifest;
pub mod memcap;
pub mod memwatch;
pub mod metrics;
pub mod paths;
pub mod quota;
#[cfg(target_os = "linux")]
pub mod rootfs;
pub mod sandbox;
pub mod scan;
pub mod scan_skillspector;
pub mod scanner_check;
pub mod types;
pub mod verify;
pub mod workspace;
