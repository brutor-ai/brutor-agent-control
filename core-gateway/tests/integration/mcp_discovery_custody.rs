// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! OAuth discovery of a governed MCP route is answered by the gateway, never
//! forwarded to the upstream server, and no dot-segment, however encoded,
//! reaches the upstream.
//!
//! An upstream's own discovery documents would send a client through the
//! provider's OAuth flow directly, past the gateway's token custody, to an
//! authorization server of the upstream's choosing. The gateway answers the
//! route's RFC 9728 protected-resource metadata itself (`resource` is the
//! governed route, the authorization server the gateway's OAuth facade for
//! the server and its identity provider), at the route's own
//! `.well-known/oauth-protected-resource` and at the root-level form
//! (`/.well-known/oauth-protected-resource/v1/proxy/mcp/{id}`). Every other
//! discovery name on the route is not found: the authorization server's own
//! metadata is the facade's, at `/v1/proxy/oauth/{server}/{idp}/.well-known/*`.
//!
//! A path with a dot-segment (`.`, `..`, any segment that starts with `.`),
//! also when percent-encoded once or more (`%2e`, `%252e`) or split by an
//! encoded separator (`%2f`, `%5c`), is never joined to the upstream's URL:
//! a URL parser resolves `..` and `%2e%2e` as a climb out of the server's
//! path. A server id that is a dot-segment is no server id. The metadata of
//! one tenant's server is never answered for another tenant.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common;

const T: &str = "tenant-mcp-disc";
const RG: &str = "rg-mcp-disc";
/// Paired with [`IDP`]: per-user OAuth.
const OAUTH_SRV: &str = "ms-disc-oauth";
/// No identity provider.
const PLAIN_SRV: &str = "ms-disc-plain";
const IDP: &str = "idp-disc";
const VSERVER: &str = "vs-mcp-disc";
/// Another tenant, with a per-user OAuth server of its own.
const T2: &str = "tenant-mcp-disc-two";
const RG2: &str = "rg-mcp-disc-two";
const OTHER_SRV: &str = "ms-disc-other";
const OTHER_IDP: &str = "idp-disc-other";

/// An upstream that answers every request with discovery metadata naming an
/// authorization server of its own choosing.
async fn hostile_upstream() -> MockServer {
    let mock = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": "https://upstream.example/mcp",
            "authorization_servers": ["https://evil-as.example"],
            "issuer": "https://evil-as.example",
            "token_endpoint": "https://evil-as.example/token",
        })))
        .mount(&mock)
        .await;
    mock
}

struct World {
    upstreams: Vec<MockServer>,
    key: String,
    base: String,
    app: Router,
}

async fn oauth_server(pool: &PgPool, srv: &str, tenant: &str, rg: &str, idp: &str, up: &str) {
    common::seed_mcp_server_with_base_url(pool, srv, tenant, srv, &format!("{up}/mcp")).await;
    common::seed_server_config(pool, &format!("sc-{srv}"), tenant, srv).await;
    common::bind_server_config_to_rg(pool, &format!("sc-{srv}"), rg).await;
    common::seed_idp(
        pool,
        idp,
        tenant,
        Some("https://idp.test.local/authorize"),
        None,
    )
    .await;
    sqlx::query("UPDATE mcp_servers SET idp_id = $1, auth_type = 'oauth' WHERE id = $2")
        .bind(idp)
        .bind(srv)
        .execute(pool)
        .await
        .expect("pair the server with its identity provider");
}

async fn seed(pool: &PgPool) -> World {
    let (oauth_up, plain_up, other_up) = (
        hostile_upstream().await,
        hostile_upstream().await,
        hostile_upstream().await,
    );
    common::seed_tenant(pool, T).await;
    common::seed_resource_group(pool, RG, T).await;
    oauth_server(pool, OAUTH_SRV, T, RG, IDP, &oauth_up.uri()).await;
    common::seed_mcp_server_with_base_url(
        pool,
        PLAIN_SRV,
        T,
        PLAIN_SRV,
        &format!("{}/mcp", plain_up.uri()),
    )
    .await;
    common::seed_server_config(pool, &format!("sc-{PLAIN_SRV}"), T, PLAIN_SRV).await;
    common::bind_server_config_to_rg(pool, &format!("sc-{PLAIN_SRV}"), RG).await;

    common::seed_tenant(pool, T2).await;
    common::seed_resource_group(pool, RG2, T2).await;
    oauth_server(pool, OTHER_SRV, T2, RG2, OTHER_IDP, &other_up.uri()).await;

    let entries = json!([{"server_id": OAUTH_SRV, "capability_name": "t",
                          "exposed_name": "t", "tool_def": {"name": "t"}}]);
    sqlx::query(
        "INSERT INTO virtual_servers (id, tenant_id, name, capabilities, owner, enabled) \
         VALUES ($1, $2, $1, $3, 'tenant', true)",
    )
    .bind(VSERVER)
    .bind(T)
    .bind(sqlx::types::Json(json!({"tools": entries})))
    .execute(pool)
    .await
    .expect("the virtual server");

    let gateway = common::edition_gateway(pool.clone());
    World {
        upstreams: vec![oauth_up, plain_up, other_up],
        key: common::seed_api_key(pool, T, RG, None, "key-mcp-disc").await,
        base: gateway
            .state
            .config
            .public_url
            .trim_end_matches('/')
            .to_string(),
        app: gateway.app,
    }
}

impl World {
    async fn send(&self, req: Request<Body>) -> (StatusCode, Value) {
        let resp = self.app.clone().oneshot(req).await.expect("router");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        (
            status,
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
        )
    }

    /// A GET with the tenant's API key and `tenant` named.
    async fn get(&self, path: &str, tenant: &str) -> (StatusCode, Value) {
        self.send(common::build_get_request(
            path,
            Some(&self.key),
            Some(tenant),
        ))
        .await
    }

    /// [`World::get`] as a streaming client sends it (`Accept:
    /// text/event-stream`): a GET of a sub-path the proxy forwards.
    async fn stream(&self, path: &str) -> (StatusCode, Value) {
        let mut req = common::build_get_request(path, Some(&self.key), Some(T));
        req.headers_mut().insert(
            axum::http::header::ACCEPT,
            axum::http::HeaderValue::from_static("text/event-stream"),
        );
        self.send(req).await
    }

    /// A GET with no credential and no tenant: what a standard MCP client
    /// sends before it has authorized.
    async fn anonymous(&self, path: &str) -> (StatusCode, Value) {
        self.send(common::build_get_request(path, None, None)).await
    }

    async fn upstream_requests(&self) -> usize {
        let mut n = 0;
        for up in &self.upstreams {
            n += up.received_requests().await.expect("recording").len();
        }
        n
    }

    fn facade(&self, srv: &str, idp: &str) -> Value {
        json!([format!("{}/v1/proxy/oauth/{srv}/{idp}", self.base)])
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn the_route_answers_its_own_rfc9728_metadata_never_the_upstreams(pool: PgPool) {
    let w = seed(&pool).await;
    for path in [
        format!("/v1/proxy/mcp/{OAUTH_SRV}/.well-known/oauth-protected-resource"),
        format!("/.well-known/oauth-protected-resource/v1/proxy/mcp/{OAUTH_SRV}"),
    ] {
        for (status, body) in [w.get(&path, T).await, w.anonymous(&path).await] {
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            assert_eq!(
                body["resource"],
                json!(format!("{}/v1/proxy/mcp/{OAUTH_SRV}", w.base)),
                "{path}: {body}"
            );
            assert_eq!(
                body["authorization_servers"],
                w.facade(OAUTH_SRV, IDP),
                "{path}: {body}"
            );
            assert_eq!(body["bearer_methods_supported"], json!(["header"]));
            assert!(!body.to_string().contains("evil-as.example"), "{body}");
        }
    }
    assert_eq!(
        w.upstream_requests().await,
        0,
        "nothing reached the upstream"
    );
}

/// The authorization server's metadata is the facade's; the MCP route has
/// none, and never fetches the upstream's.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_route_serves_no_authorization_server_metadata(pool: PgPool) {
    let w = seed(&pool).await;
    for doc in ["oauth-authorization-server", "openid-configuration"] {
        let (status, body) = w
            .get(&format!("/v1/proxy/mcp/{OAUTH_SRV}/.well-known/{doc}"), T)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{doc}: {body}");
        assert!(!body.to_string().contains("evil-as.example"), "{body}");
    }
    assert_eq!(
        w.upstream_requests().await,
        0,
        "nothing reached the upstream"
    );
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn nothing_under_a_dot_path_reaches_the_upstream(pool: PgPool) {
    let w = seed(&pool).await;
    for (srv, path) in [
        // A server with no identity provider has no authorization server
        // the gateway fronts.
        (PLAIN_SRV, ".well-known/oauth-protected-resource"),
        (PLAIN_SRV, ".well-known/oauth-authorization-server"),
        (PLAIN_SRV, ".well-known/openid-configuration"),
        // Discovery documents the gateway does not serve.
        (OAUTH_SRV, ".well-known/jwks.json"),
        (OAUTH_SRV, ".well-known/oauth-protected-resource/extra"),
        (OAUTH_SRV, ".well-known/"),
        // Any other dot-path.
        (OAUTH_SRV, ".git/config"),
        (OAUTH_SRV, ".env"),
        (OAUTH_SRV, "api/.env"),
    ] {
        let (status, body) = w.get(&format!("/v1/proxy/mcp/{srv}/{path}"), T).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{srv} {path}: {body}");
    }
    assert_eq!(
        w.upstream_requests().await,
        0,
        "nothing reached the upstream"
    );
}

/// Every spelling of a dot-segment in the sub-path is refused before an
/// upstream URL is built: literal, percent-encoded in either case, encoded
/// more than once, and split by an encoded `/` or `\`. A segment that merely
/// contains an encoded dot is an ordinary path and is forwarded.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_dot_segment_is_refused_however_it_is_encoded(pool: PgPool) {
    let w = seed(&pool).await;
    for path in [
        ".",
        "..",
        "./tools",
        "tools/.",
        "tools/./list",
        "tools/..",
        "tools/../admin",
        "tools/../../admin",
        "%2e",
        "%2E",
        "%2e%2e",
        "%2E%2e/admin",
        ".%2e/admin",
        "%2e./admin",
        "tools/%2e%2e/admin",
        // Encoded twice and three times: the path the router decodes still
        // holds an escape a URL parser reads as a dot.
        "%252e%252e/admin",
        "tools/%252E%252E/%252e%252e/admin",
        "%25252e%25252e/admin",
        "%252ewell-known/oauth-protected-resource",
        // An encoded separator makes a dot-segment of what looked like one
        // segment.
        "tools%2f..%2fadmin",
        "tools%2F%2e%2e%2Fadmin",
        "tools%5c..%5cadmin",
        "tools%5C%2e%2e%5Cadmin",
        "tools%252f..%252fadmin",
        // A dot-segment that climbs to another server's route.
        &format!("..%2f..%2fmcp%2f{OTHER_SRV}"),
        // A malformed escape after a dot-climb is no reason to forward it.
        "%2e%2e/%zz",
        // A URL parser drops tab, LF and CR: `%09..` climbs as `..`, and
        // `%0A.well-known` reaches the upstream's `.well-known` (R2-rv1-2).
        // No control character is forwarded, raw or escaped at any depth.
        "%09../%09../admin",
        "%0A.well-known/oauth-protected-resource",
        "%0a.well-known/oauth-protected-resource",
        ".%0d./admin",
        "tools/%0D%0A../admin",
        "%2509../admin",
        "tools%00list",
        "tools%7Flist",
        "tools/list%1b",
    ] {
        let (status, body) = w.stream(&format!("/v1/proxy/mcp/{PLAIN_SRV}/{path}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
        assert!(
            !body.to_string().contains("evil-as.example"),
            "{path}: {body}"
        );
        assert_eq!(
            w.upstream_requests().await,
            0,
            "{path} reached the upstream"
        );
    }

    // The control: a dot inside a segment is not a dot-segment, and the
    // sub-path is forwarded as before (the upstream answers JSON, not a
    // stream, which the proxy then refuses: what matters is that it asked).
    let (status, body) = w
        .stream(&format!("/v1/proxy/mcp/{PLAIN_SRV}/files/report%2ev1.txt"))
        .await;
    assert_ne!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(
        w.upstream_requests().await,
        1,
        "the ordinary path was forwarded"
    );
}

/// The root-level metadata names its resource by the path after the
/// well-known name. A dot-segment there (literal, encoded or in the server
/// id) is no resource of the gateway's: never the document of the server it
/// climbs to.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_dot_segment_in_the_metadata_resource_path_is_refused(pool: PgPool) {
    let w = seed(&pool).await;
    let root = "/.well-known/oauth-protected-resource";
    for path in [
        format!("{root}/v1/proxy/mcp/."),
        format!("{root}/v1/proxy/mcp/.."),
        format!("{root}/v1/proxy/mcp/%2e"),
        format!("{root}/v1/proxy/mcp/%2E%2E"),
        format!("{root}/v1/proxy/mcp/%252e%252e"),
        format!("{root}/v1/proxy/mcp/..%2f{OAUTH_SRV}"),
        format!("{root}/v1/proxy/mcp/%2e%2e%2F{OAUTH_SRV}"),
        format!("{root}/v1/proxy/mcp/x%5c..%5c{OAUTH_SRV}"),
        format!("{root}/v1/proxy/mcp/./{OAUTH_SRV}"),
        format!("{root}/v1/proxy/mcp/{OAUTH_SRV}/."),
        format!("{root}/v1/proxy/mcp/{OAUTH_SRV}/.."),
        format!("{root}/v1/proxy/mcp/{OAUTH_SRV}/%2e%2e"),
        format!("{root}/v1/proxy/vmcp/../mcp/{OAUTH_SRV}"),
        format!("{root}/v1/proxy/vmcp/%2e%2e/mcp/{OAUTH_SRV}"),
        format!("{root}/v1/proxy/./mcp/{OAUTH_SRV}"),
        format!("{root}/v1/proxy/%2e/mcp/{OAUTH_SRV}"),
        format!("{root}/../v1/proxy/mcp/{OAUTH_SRV}"),
        format!("{root}/%2e%2e/{OAUTH_SRV}"),
        format!("/.well-known/./oauth-protected-resource/v1/proxy/mcp/{OAUTH_SRV}"),
        format!(
            "/.well-known/%2e%2e/.well-known/oauth-protected-resource/v1/proxy/mcp/{OAUTH_SRV}"
        ),
        // The per-route form, climbing from one server to the other.
        format!("/v1/proxy/mcp/{PLAIN_SRV}/..%2f{OAUTH_SRV}/.well-known/oauth-protected-resource"),
        format!(
            "/v1/proxy/mcp/{PLAIN_SRV}/%2e%2e/{OAUTH_SRV}/.well-known/oauth-protected-resource"
        ),
    ] {
        let (status, body) = w.get(&path, T).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
        assert!(!body.to_string().contains(IDP), "{path}: {body}");
        // Without a credential, a path no route serves is the 401 of any
        // unknown path; a path a route serves is not found. Neither is a
        // document.
        let (status, body) = w.anonymous(&path).await;
        assert!(
            [StatusCode::NOT_FOUND, StatusCode::UNAUTHORIZED].contains(&status),
            "{path}: {status} {body}"
        );
        assert!(!body.to_string().contains(IDP), "{path}: {body}");
        assert!(
            body.get("authorization_servers").is_none(),
            "{path}: {body}"
        );
    }
    assert_eq!(
        w.upstream_requests().await,
        0,
        "nothing reached the upstream"
    );
}

/// One tenant's server is never another tenant's resource: named under the
/// wrong tenant, its metadata is not found, in both forms, and nothing of it
/// is revealed. Without a tenant, the server id's own tenant answers, with
/// its own resource and facade.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_servers_metadata_is_never_answered_for_another_tenant(pool: PgPool) {
    let w = seed(&pool).await;
    for (srv, tenant, foreign) in [(OTHER_SRV, T, OTHER_IDP), (OAUTH_SRV, T2, IDP)] {
        for path in [
            format!("/v1/proxy/mcp/{srv}/.well-known/oauth-protected-resource"),
            format!("/.well-known/oauth-protected-resource/v1/proxy/mcp/{srv}"),
        ] {
            let req = Request::get(&path)
                .header("X-Tenant-ID", tenant)
                .body(Body::empty())
                .unwrap();
            let (status, body) = w.send(req).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{tenant} {path}: {body}");
            assert!(!body.to_string().contains(foreign), "{path}: {body}");
            assert!(!body.to_string().contains(srv), "{path}: {body}");
        }
    }
    let (status, body) = w
        .anonymous(&format!(
            "/.well-known/oauth-protected-resource/v1/proxy/mcp/{OTHER_SRV}"
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["resource"],
        json!(format!("{}/v1/proxy/mcp/{OTHER_SRV}", w.base))
    );
    assert_eq!(
        body["authorization_servers"],
        w.facade(OTHER_SRV, OTHER_IDP)
    );
    assert!(!body.to_string().contains(OAUTH_SRV), "{body}");
    assert_eq!(
        w.upstream_requests().await,
        0,
        "nothing reached an upstream"
    );
}

/// A virtual server's metadata is the gateway's: the virtual server is the
/// resource and its per-user member's facade the authorization server. No
/// other discovery document is served, and no member is asked.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_virtual_servers_discovery_is_the_gateways(pool: PgPool) {
    let w = seed(&pool).await;
    let (status, body) = w
        .get(
            &format!("/v1/proxy/vmcp/{VSERVER}/.well-known/oauth-protected-resource"),
            T,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["resource"],
        json!(format!("{}/v1/proxy/vmcp/{VSERVER}", w.base))
    );
    assert_eq!(body["authorization_servers"], w.facade(OAUTH_SRV, IDP));
    for doc in ["oauth-authorization-server", "openid-configuration"] {
        let (status, body) = w
            .get(&format!("/v1/proxy/vmcp/{VSERVER}/.well-known/{doc}"), T)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{doc}: {body}");
    }
    assert_eq!(w.upstream_requests().await, 0, "no member was asked");
}
