// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # The tenant gate hook
//!
//! The tenant layer (`middleware::tenant`) blocks a suspended tenant on the
//! paths whose rule says so. That is the whole of what the Community Edition
//! knows about a tenant's standing: it reads `tenants.suspended` and
//! `tenants.suspension_reason` and nothing else.
//!
//! An installation may have further reasons to refuse a tenant's runtime
//! requests that are not suspension. The Enterprise Edition has a trial that
//! is over, and, in the installation Brutor operates for its customers, a
//! customer's state. Such a reason is a [`TenantGate`], installed by the
//! piece that owns it (`AppState::tenant_gate`).
//!
//! The default is [`NoTenantGate`] (the Community Edition): it gates nothing,
//! the layer does not even ask it, and nothing but suspension blocks a
//! tenant.
//!
//! ## Where a request meets the gate
//!
//! 1. **The tenant layer**, wherever it resolves a tenant, with the method
//!    and the path ([`Asked`]).
//! 2. A gate that speaks for **every** request ([`TenantGate::everywhere`])
//!    is also asked on the paths that resolve no tenant, for the tenant whose
//!    address the request came to (`services::address`), and by **authentication**
//!    ([`judge_caller`], from `auth::authenticate_request` and
//!    `authenticate_mcp_request`), for the tenant and the AI System of the
//!    credential that proved right. Every credential of every kind passes
//!    there, so a route cannot forget it.
//!
//! A refusal by such a gate is answered in one place, [`TenantBlock::answer`],
//! in the shape of the surface the path is on: whatever the route made of
//! authentication's refusal, the layer answers this one.
//!
//! **At a tenant's own address a stranger learns nothing of its standing.**
//! What the layer would refuse there by the path alone goes on to the route
//! that asks for a credential, and only who presents one of the tenant's is
//! told (step 2). A path that serves strangers
//! (`TenantPaths::serves_strangers`) is answered as an address that is
//! nobody's. A block that says so itself ([`TenantBlock::to_strangers`]) is
//! told to everybody.
//!
//! ## Work without a request
//!
//! The tenant layer refuses requests. A job that was queued before the tenant
//! was suspended is taken up by a worker, which no request reaches: the worker
//! asks [`held_sql`] in the statement that claims work, and [`is_held`] again
//! right before it sends something out when time has passed since. The worker
//! of a part of the edition that a tenant may not have asks for that part too
//! ([`held_of_sql`], [`is_held_of`]). A held
//! tenant's work waits as it is, and goes on when the tenant does. Work a
//! provider already has is still read back: it is made and billed, but where
//! the gate says otherwise ([`held_by_gate_sql`]).
//!
//! What is already open when a tenant is stopped is `services::open_work`'s.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::Response;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::models::auth::AuthContext;
use crate::services::a2a_v1::errors::{A2aError, A2aErrorKind};
use crate::services::auth::AuthError;

/// What a request asks for: its method and its path.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    pub method: &'a str,
    pub path: &'a str,
}

/// Why a gate refuses a tenant's runtime requests: the wire error code and
/// the message the caller is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantBlock {
    pub code: &'static str,
    pub message: String,
    /// At the tenant's own address, whether strangers are told too. Never the
    /// tenant's standing: only what everybody who opens the address may see.
    pub to_strangers: bool,
    /// When to ask again, of what is used up for a time: the answer is then
    /// 429 and says so. `None`: 403, whenever it is asked again.
    pub retry_after_secs: Option<u64>,
}

/// Who asks, as authentication knows once the credential has proved right.
#[derive(Debug, Clone, Copy)]
pub struct Caller<'a> {
    /// The platform's own: its service key, or a system administrator. Of no
    /// tenant.
    pub platform: bool,
    /// The group the caller acts in: a key's own, the one an agent was
    /// admitted in. Never one a person or a key merely named. `None` for a
    /// person.
    pub group: Option<&'a str>,
    /// The type of the session token the caller presented
    /// (`AuthContext::session_token_type`); `None` for any other credential.
    pub session: Option<&'static str>,
    /// The group a caller that is bound to none named (`X-Resource-Group`):
    /// a claim, and no membership.
    pub names: Option<&'a str>,
    /// The end user a caller that is bound to no group is.
    pub person: Option<&'a str>,
}

impl<'a> Caller<'a> {
    /// A person, in no AI System: for a route that knows whose request it is
    /// from something that is not a credential (a link of one use).
    pub const PERSON: Caller<'static> = Caller {
        platform: false,
        group: None,
        session: None,
        names: None,
        person: None,
    };

    /// A caller that acts in `group` and in no other.
    pub fn bound_to(group: &'a str) -> Self {
        Self {
            group: Some(group),
            ..Caller::PERSON
        }
    }

    pub fn of(caller: &'a AuthContext) -> Self {
        let bound = caller.api_key_group_id.is_some() || caller.actor_agent_id.is_some();
        let person = caller.gateway_user_id.as_deref();
        Self {
            platform: caller.api_key_is_platform
                || (caller.session_token_type.is_some() && caller.gateway_tenant_id.is_none()),
            group: match (&caller.api_key_group_id, &caller.actor_agent_id) {
                (Some(group), _) => Some(group),
                (None, Some(_)) => caller.resolved_group_id.as_deref(),
                (None, None) => None,
            },
            session: caller.session_token_type,
            names: caller.resolved_group_id.as_deref().filter(|_| !bound),
            person: person.filter(|id| !bound && id.parse::<i32>().is_ok()),
        }
    }
}

/// The gate could not decide (its lookup failed). The request is refused as
/// one whose tenant status could not be read (503): never served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantGateUnavailable;

/// What a worker does for a tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    /// It begins something, or calls out for the tenant.
    Start,
    /// It ends what was begun, or reads back what a provider already has.
    Finish,
}

/// A reason, other than suspension, to refuse a tenant's runtime requests.
#[async_trait]
pub trait TenantGate: Send + Sync {
    /// Whether this gate ever refuses anything. `false` lets the tenant
    /// layer skip the question on every request.
    fn gates(&self) -> bool {
        true
    }

    /// Whether the gate speaks for every request, credential and open stream
    /// (the module's text), and not only where the tenant layer would block a
    /// suspended tenant.
    fn everywhere(&self) -> bool {
        false
    }

    /// `Ok(None)`: nothing against the tenant's request. `Ok(Some(block))`:
    /// refused, with the block's code and message. `caller` is `None` before
    /// the credential was judged: what depends on it passes then, and is
    /// asked again by authentication.
    async fn check(
        &self,
        db: &PgPool,
        tenant_id: &str,
        asked: Asked<'_>,
        caller: Option<Caller<'_>>,
    ) -> Result<Option<TenantBlock>, TenantGateUnavailable>;

    /// What the gate keeps of the tenant (of every tenant, for `None`) is out
    /// of date: the control plane said so. A gate that keeps something reads
    /// it again by itself soon after, told or not.
    fn forget(&self, _tenant_id: Option<&str>) {}

    /// Why the tenant's open streams and connections have to end now; `None`
    /// while they may go on. Asked for the tenants that have some
    /// (`services::open_work`), of a gate that is [`Self::everywhere`].
    async fn ends_open_work(
        &self,
        _db: &PgPool,
        _tenant_id: &str,
    ) -> Result<Option<TenantBlock>, TenantGateUnavailable> {
        Ok(None)
    }

    /// Why nothing may act in `group` of the tenant, nor call the service it
    /// runs; `None` while it may. Asked where a group is known that is not the
    /// caller's own; [`Self::check`] asks for the caller's.
    async fn holds_group(
        &self,
        _db: &PgPool,
        _tenant_id: &str,
        _group: &str,
    ) -> Result<Option<TenantBlock>, TenantGateUnavailable> {
        Ok(None)
    }

    /// The condition on the row `t` of `tenants` under which `work` waits,
    /// constant text, for [`held_sql`]; `None` when the gate holds none.
    fn holds_sql(&self, _work: Work) -> Option<&'static str> {
        None
    }

    /// The condition on the row `t` of `tenants` under which nothing of
    /// `feature`, a part of the edition, begins for the tenant: constant text,
    /// for [`held_of_sql`]; `None` where every tenant has every part.
    fn withholds_sql(&self, _feature: &'static str) -> Option<String> {
        None
    }
}

/// The condition that the work of the tenant in `column` (`<alias>.tenant_id`)
/// waits: the tenant is suspended, inactive or paused, or the gate holds what
/// begins something ([`Work::Start`]). The other maintenance modes refuse new
/// writes and let what was accepted finish. Constant text: `column` is the
/// caller's own.
pub fn held_sql(gate: &dyn TenantGate, column: &'static str) -> String {
    let gated = gate.holds_sql(Work::Start).unwrap_or("false");
    format!(
        "EXISTS (SELECT 1 FROM tenants t WHERE t.id = {column} \
         AND (t.suspended OR NOT t.is_active OR t.maintenance_mode = 'paused' OR ({gated})))"
    )
}

/// Does the work of `tenant_id` wait now ([`held_sql`])? Read from the
/// database each time.
pub async fn is_held(
    gate: &dyn TenantGate,
    db: &PgPool,
    tenant_id: &str,
) -> Result<bool, sqlx::Error> {
    let sql = format!("SELECT {}", held_sql(gate, "$1"));
    // The text is built from constants only; the tenant is bound.
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(tenant_id)
        .fetch_one(db)
        .await
}

/// The condition that nothing of `feature` begins for the tenant in `column`:
/// beside [`held_sql`] or [`held_by_gate_sql`], in the statement that claims
/// work of that part of the edition. What was begun is finished. Constant
/// text, as there.
pub fn held_of_sql(gate: &dyn TenantGate, feature: &'static str, column: &'static str) -> String {
    match gate.withholds_sql(feature) {
        None => "false".to_string(),
        Some(withheld) => {
            format!("EXISTS (SELECT 1 FROM tenants t WHERE t.id = {column} AND ({withheld}))")
        }
    }
}

/// [`is_held`], for work of `feature`.
pub async fn is_held_of(
    gate: &dyn TenantGate,
    db: &PgPool,
    tenant_id: &str,
    feature: &'static str,
) -> Result<bool, sqlx::Error> {
    let sql = format!(
        "SELECT {} OR {}",
        held_sql(gate, "$1"),
        held_of_sql(gate, feature, "$1")
    );
    // The text is built from constants only; the tenant is bound.
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(tenant_id)
        .fetch_one(db)
        .await
}

/// The condition that the gate alone holds `work` of the tenant in `column`:
/// for the workers that go on for a suspended tenant where no gate says
/// otherwise (they keep the installation's own records of it, or finish what
/// was begun). Constant text, as in [`held_sql`].
pub fn held_by_gate_sql(gate: &dyn TenantGate, work: Work, column: &'static str) -> String {
    match gate.holds_sql(work) {
        None => "false".to_string(),
        Some(holds) => {
            format!("EXISTS (SELECT 1 FROM tenants t WHERE t.id = {column} AND ({holds}))")
        }
    }
}

/// No tenant gate: the Community default. Nothing but suspension blocks a
/// tenant.
pub struct NoTenantGate;

#[async_trait]
impl TenantGate for NoTenantGate {
    fn gates(&self) -> bool {
        false
    }

    async fn check(
        &self,
        _db: &PgPool,
        _tenant_id: &str,
        _asked: Asked<'_>,
        _caller: Option<Caller<'_>>,
    ) -> Result<Option<TenantBlock>, TenantGateUnavailable> {
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// The caller
// ---------------------------------------------------------------------------

/// The question a request carries to authentication, and the refusal it met
/// there, for the layer to answer.
pub struct Question {
    gate: Arc<dyn TenantGate>,
    method: String,
    path: String,
    refused: Mutex<Option<TenantBlock>>,
    noted: std::sync::OnceLock<&'static str>,
    judged: AtomicBool,
}

impl Question {
    pub fn new(gate: Arc<dyn TenantGate>, method: &str, path: &str) -> Arc<Self> {
        Arc::new(Self {
            gate,
            method: method.to_string(),
            path: path.to_string(),
            refused: Mutex::new(None),
            noted: std::sync::OnceLock::new(),
            judged: AtomicBool::new(false),
        })
    }

    /// Whether a caller was judged at all.
    pub fn was_judged(&self) -> bool {
        self.judged.load(Ordering::Acquire)
    }

    /// The refusal authentication met, once.
    pub fn take_refusal(&self) -> Option<TenantBlock> {
        self.refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn refuse(&self, block: TenantBlock) {
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = Some(block);
    }

    /// The reason a route gave itself for refusing the request
    /// ([`note_refusal`]).
    pub fn noted(&self) -> Option<&'static str> {
        self.noted.get().copied()
    }
}

tokio::task_local! {
    static QUESTION: Arc<Question>;
}

/// Run a request with its question in reach of [`judge_caller`].
pub async fn scope<F: Future>(question: Arc<Question>, request: F) -> F::Output {
    QUESTION.scope(question, request).await
}

/// Refuse the request being served with `block`, later than authentication:
/// whatever its route makes of it, the layer answers this. Nothing outside a
/// [`scope`].
pub fn refuse(block: TenantBlock) {
    let _ = QUESTION.try_with(|question| question.refuse(block));
}

/// The route refuses the request being served for `code`, a reason of the
/// tenant's plan, in an answer of its own: for whoever counts refusals.
pub fn note_refusal(code: &'static str) {
    let _ = QUESTION.try_with(|question| question.noted.set(code));
}

/// Authentication's last check: does the standing of the caller's tenant
/// allow this request, from this caller? Asked only where the tenant layer
/// opened a [`scope`], which it does for a gate that is
/// [`TenantGate::everywhere`].
pub async fn judge_caller(
    db: &PgPool,
    tenant_id: &str,
    caller: Caller<'_>,
) -> Result<(), AuthError> {
    let Ok(question) = QUESTION.try_with(Arc::clone) else {
        return Ok(());
    };
    question.judged.store(true, Ordering::Release);
    let asked = Asked {
        method: &question.method,
        path: &question.path,
    };
    let Some(block) = question
        .gate
        .check(db, tenant_id, asked, Some(caller))
        .await
        .map_err(|_| AuthError::Unavailable("the tenant's status could not be read".into()))?
    else {
        return share_of(&question, tenant_id).await;
    };
    tracing::info!(%tenant_id, code = block.code, "Refusing the caller — its tenant's standing");
    question.refuse(block.clone());
    Err(AuthError::TenantStanding(Box::new(block)))
}

/// The caller may send the request: it takes the tenant's share of open calls
/// (`audit_admission::take_share`) now, and not before. Whoever is refused for
/// another reason has taken nothing, and is told that reason.
async fn share_of(question: &Question, tenant_id: &str) -> Result<(), AuthError> {
    use crate::services::tenant_limits::NotNow;
    match crate::services::audit_admission::take_share().await {
        Ok(()) => Ok(()),
        Err(NotNow::Unavailable) => Err(AuthError::Unavailable(
            "the tenant's share could not be read".into(),
        )),
        Err(NotNow::Over(over)) => {
            tracing::info!(%tenant_id, code = over.code, "Refusing the caller — its tenant's share is in use");
            let block = over.block();
            question.refuse(block.clone());
            Err(AuthError::TenantStanding(Box::new(block)))
        }
    }
}

/// Whether the nearest AI System at or above `group` is in production:
/// switched on, and `active` or `deprecated`.
pub async fn acts_in_production(
    db: &PgPool,
    tenant_id: &str,
    group: &str,
) -> Result<bool, sqlx::Error> {
    let Some((system, _)) =
        crate::services::ai_system::nearest_ai_system(db, tenant_id, group).await?
    else {
        return Ok(false);
    };
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM resource_groups \
          WHERE id = $1 AND tenant_id = $2 AND is_active \
            AND lifecycle_stage::text IN ('active', 'deprecated'))",
    )
    .bind(&system)
    .bind(tenant_id)
    .fetch_one(db)
    .await
}

// ---------------------------------------------------------------------------
// The answer
// ---------------------------------------------------------------------------

impl TenantBlock {
    fn status(&self) -> StatusCode {
        match self.retry_after_secs {
            Some(_) => StatusCode::TOO_MANY_REQUESTS,
            None => StatusCode::FORBIDDEN,
        }
    }

    /// The members of every shape.
    fn error(&self) -> Value {
        json!({"code": self.code, "message": self.message, "type": "plan"})
    }

    /// As the families of the model surfaces carry a refusal.
    pub fn refusal(&self) -> crate::services::refusal_envelope::Refusal<'static> {
        crate::services::refusal_envelope::Refusal {
            status: self.status(),
            code: self.code,
            sentence: self.message.clone(),
            member: None,
            detail_type: None,
            fields: Vec::new(),
            header: None,
        }
    }

    /// The refusal of an [`TenantGate::everywhere`] gate, in the shape of the
    /// surface `path` is on. `rpc_id` is the id of the JSON-RPC request it
    /// answers, where the path speaks JSON-RPC.
    pub fn answer(&self, path: &str, rpc_id: Value) -> Response {
        let mut response = self.answer_of(path, rpc_id);
        *response.status_mut() = self.status();
        if let Some(secs) = self.retry_after_secs {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from(secs));
        }
        response
    }

    /// [`answer`](Self::answer) to the JSON-RPC request `id` of an MCP route.
    pub fn rpc_answer(&self, id: Value) -> Response {
        self.answer("/v1/proxy/mcp/", id)
    }

    fn answer_of(&self, path: &str, rpc_id: Value) -> Response {
        if path.starts_with("/a2a/") {
            return A2aError::new(A2aErrorKind::PermissionDenied, self.message.clone())
                .with_refusal(self.refusal())
                .with_metadata("reason", self.code)
                .into_response();
        }
        let body = if speaks_mcp(path) {
            self.rpc_error(rpc_id)
        } else if path == "/v1/auth/token" || path.starts_with("/v1/proxy/oauth/") {
            json!({
                "error": "unauthorized_client",
                "error_description": format!("{}: {}", self.code, self.message),
            })
        } else {
            json!({"error": self.error()})
        };
        let mut response = Response::new(Body::from(body.to_string()));
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
        response
    }

    /// The JSON-RPC error of an MCP surface.
    pub fn rpc_error(&self, id: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "error": {
            "code": -32001, "message": self.message, "data": {"code": self.code, "type": "plan"},
        }})
    }

    /// The last event of a stream this block ends and that did not end by
    /// itself, on the surface `path` is on.
    pub fn last_event(&self, path: &str) -> String {
        if speaks_mcp(path) {
            format!(
                "\n\nevent: message\ndata: {}\n\n",
                self.rpc_error(Value::Null)
            )
        } else {
            format!(
                "\n\nevent: error\ndata: {}\n\n",
                json!({"error": self.error()})
            )
        }
    }
}

/// The `id` of the JSON-RPC message a body holds; null for anything else.
pub async fn rpc_id_of(body: Body) -> Value {
    const MOST: usize = 1024 * 1024;
    let Ok(bytes) = axum::body::to_bytes(body, MOST).await else {
        return Value::Null;
    };
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(message) => match &message["id"] {
            id @ (Value::String(_) | Value::Number(_)) => id.clone(),
            _ => Value::Null,
        },
        Err(_) => Value::Null,
    }
}

/// Whether a path speaks MCP: JSON-RPC over Streamable HTTP.
pub fn speaks_mcp(path: &str) -> bool {
    path.starts_with("/v1/proxy/mcp/") || path.starts_with("/v1/proxy/vmcp/")
}

/// The answer while the tenant's standing cannot be read.
pub fn unavailable() -> Response {
    let mut response = Response::new(Body::from(
        r#"{"error":"Tenant status temporarily unavailable. Retry shortly."}"#,
    ));
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    headers.insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block() -> TenantBlock {
        TenantBlock {
            code: "tenant_closing",
            message: "This account is being closed.".into(),
            to_strangers: false,
            retry_after_secs: None,
        }
    }

    async fn body(response: Response) -> Value {
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("a body");
        serde_json::from_slice(&bytes).expect("JSON")
    }

    #[tokio::test]
    async fn the_default_gates_nothing() {
        let gate = NoTenantGate;
        assert!(!gate.gates() && !gate.everywhere());
        let db = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgresql://nobody@127.0.0.1:1/nothing")
            .expect("a lazy pool");
        let asked = Asked {
            method: "POST",
            path: "/v1/messages",
        };
        // It answers without touching the database.
        assert_eq!(gate.check(&db, "any-tenant", asked, None).await, Ok(None));
        for work in [Work::Start, Work::Finish] {
            assert_eq!(held_by_gate_sql(&gate, work, "j.tenant_id"), "false");
        }
        assert_eq!(held_of_sql(&gate, "a_feature", "j.tenant_id"), "false");
    }

    #[test]
    fn a_caller_is_its_group_or_the_person_it_acts_for() {
        use crate::models::auth::{AuthType, make_auth_context};
        // A group in a header is the claim of who is bound to none.
        let named = |auth_type: AuthType| {
            let mut caller = make_auth_context(auth_type, "t");
            caller.resolved_group_id = Some("named".into());
            caller
        };
        for auth_type in [AuthType::GatewayJwt, AuthType::McpOAuth] {
            let mut person = named(auth_type);
            person.gateway_user_id = Some("7".into());
            let caller = Caller::of(&person);
            assert_eq!(
                (caller.group, caller.names, caller.person),
                (None, Some("named"), Some("7"))
            );
            // An administrator's id is no end user's.
            person.gateway_user_id = Some("adm-7".into());
            assert_eq!(Caller::of(&person).person, None);
        }
        let mut key = named(AuthType::ApiKey);
        key.api_key_group_id = Some("own".into());
        key.gateway_user_id = Some("7".into());
        let caller = Caller::of(&key);
        assert_eq!(
            (caller.group, caller.names, caller.person),
            (Some("own"), None, None)
        );
        let mut agent = named(AuthType::IdpOauth);
        agent.actor_agent_id = Some("agent".into());
        let caller = Caller::of(&agent);
        assert_eq!((caller.group, caller.names), (Some("named"), None));
    }

    #[tokio::test]
    async fn every_surface_is_answered_in_its_own_shape() {
        let coded = json!({"error": {
            "code": "tenant_closing", "message": "This account is being closed.", "type": "plan"}});
        for path in [
            "/v1/proxy/llm/chat/completions",
            "/v1/messages",
            "/v1/portal/x",
            "/new",
        ] {
            let answer = block().answer(path, Value::Null);
            assert_eq!(answer.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(answer).await, coded, "{path}");
        }
        let mcp = body(block().answer("/v1/proxy/mcp/srv", json!(7))).await;
        assert_eq!(mcp["id"], 7);
        assert_eq!(mcp["error"]["data"]["code"], "tenant_closing");
        for path in ["/v1/auth/token", "/v1/proxy/oauth/srv/idp/token"] {
            let token = body(block().answer(path, Value::Null)).await;
            assert_eq!(token["error"], "unauthorized_client");
            assert_eq!(
                token["error_description"],
                "tenant_closing: This account is being closed."
            );
        }
        let answer = block().answer("/a2a/ten-1/card/message:send", Value::Null);
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
        let a2a = body(answer).await;
        assert_eq!(a2a["error"]["status"], "PERMISSION_DENIED");
        assert!(
            a2a["error"]["details"]
                .to_string()
                .contains("\"tenant_closing\""),
            "{a2a}"
        );
    }
}
