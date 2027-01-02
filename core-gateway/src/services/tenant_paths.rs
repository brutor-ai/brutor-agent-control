// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # What the tenant layer requires of a path
//!
//! The tenant layer (`middleware::tenant`) decides two things from a
//! request's path: whether a tenant is resolved at all, and whether the
//! request is refused when none is. Wherever a tenant is resolved, a tenant
//! that is suspended (or, where the installation gates trials, whose trial
//! is over) is refused: no rule serves a suspended tenant. Those used to be three prefix lists
//! written into the middleware, with the paths of other distributions'
//! features among them, and with one default: a path on no list needed no
//! tenant. A route mounted under a prefix of its own silently got no tenant
//! requirement and no suspension block.
//!
//! They are now this registry, held in `AppState.tenant_paths`:
//!
//! * [`TenantPaths::community`] is what the Community Edition serves;
//! * an Enterprise piece adds its paths when it is installed, and an
//!   extension adds its own in `Extension::install_state`
//!   ([`TenantPaths::register`]);
//! * **a path nobody registered gets [`TenantRule::MOST_RESTRICTIVE`]**: a
//!   tenant is required, and a suspended tenant is blocked. Never "no
//!   tenant required".
//!
//! ## Paths that resolve no tenant
//!
//! [`TenantRule::Open`] is for a path that is truly tenant-less (a probe, a
//! public document, a static asset) or that carries its own tenant and
//! checks it (a protocol with the tenant in the path, a signed link). Each
//! is listed in the table with its reason, and the unit test
//! `the_open_paths_are_exactly_these` names every one: adding one is a
//! decision a reviewer sees.
//!
//! Whatever the rule, a request whose credential belongs to another tenant
//! than the one its `X-Tenant-ID` names is refused by the layer before the
//! rule is asked (`middleware::tenant`).
//!
//! ## Which rule wins
//!
//! The most specific pattern that matches: an exact path before any prefix,
//! then the longer pattern. The order of registration plays no part, and a
//! pattern can be registered once ([`PatternTaken`]), so two pieces cannot
//! disagree about the same pattern depending on which was installed first.

use std::fmt;

/// How a registered rule recognises a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathPattern {
    /// The path, whole.
    Exact(&'static str),
    /// The path starts with this. A prefix is text, not a segment: write the
    /// trailing `/` when a whole segment is meant.
    Prefix(&'static str),
    /// The path starts with the first and ends with the second.
    PrefixSuffix(&'static str, &'static str),
}

impl PathPattern {
    pub fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(exact) => path == *exact,
            Self::Prefix(prefix) => path.starts_with(prefix),
            Self::PrefixSuffix(prefix, suffix) => {
                path.starts_with(prefix) && path.ends_with(suffix)
            }
        }
    }

    /// More specific sorts first: exact, then by the length of what must
    /// match, then by the text (so the order is total and no two patterns
    /// are equal unless they are the same pattern).
    fn rank(&self) -> (u8, std::cmp::Reverse<usize>, &'static str, &'static str) {
        match self {
            Self::Exact(exact) => (0, std::cmp::Reverse(exact.len()), exact, ""),
            Self::Prefix(prefix) => (1, std::cmp::Reverse(prefix.len()), prefix, ""),
            Self::PrefixSuffix(prefix, suffix) => (
                1,
                std::cmp::Reverse(prefix.len() + suffix.len()),
                prefix,
                suffix,
            ),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Exact(text) | Self::Prefix(text) => text.is_empty(),
            Self::PrefixSuffix(prefix, _) => prefix.is_empty(),
        }
    }
}

impl fmt::Display for PathPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(exact) => write!(f, "{exact}"),
            Self::Prefix(prefix) => write!(f, "{prefix}*"),
            Self::PrefixSuffix(prefix, suffix) => write!(f, "{prefix}*{suffix}"),
        }
    }
}

/// What the tenant layer does with a request on a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantRule {
    /// No tenant is resolved and none is checked: the path carries its own
    /// tenant (or needs none) and the route decides. For health probes,
    /// public discovery documents and protocols that put the tenant in the
    /// path.
    Open,
    /// A tenant is resolved from the request when it names one. An unknown
    /// tenant is refused, an unreadable status is "unavailable", and a
    /// tenant that is suspended or whose trial is over is refused (403),
    /// always.
    Resolve {
        /// Refuse (401) a request that names no tenant.
        tenant_required: bool,
    },
}

impl TenantRule {
    /// What a path nobody registered gets: a tenant is required, an unknown
    /// tenant is refused, a suspended tenant is blocked.
    pub const MOST_RESTRICTIVE: Self = Self::Resolve {
        tenant_required: true,
    };

    /// A tenant is resolved when the request names one; nothing is refused
    /// for want of one (the route authenticates its caller itself). A
    /// suspended tenant is refused, as on every path that resolves one.
    pub const TENANT_OPTIONAL: Self = Self::Resolve {
        tenant_required: false,
    };

    pub fn skips_resolution(self) -> bool {
        self == Self::Open
    }

    pub fn requires_tenant(self) -> bool {
        matches!(
            self,
            Self::Resolve {
                tenant_required: true,
                ..
            }
        )
    }

    /// Every rule that resolves a tenant refuses a suspended one: there is
    /// no rule that serves it.
    pub fn blocks_suspended(self) -> bool {
        matches!(self, Self::Resolve { .. })
    }
}

/// A pattern somebody already registered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatternTaken(pub PathPattern);

impl fmt::Display for PatternTaken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the tenant layer already has a rule for the path pattern {}",
            self.0
        )
    }
}

impl std::error::Error for PatternTaken {}

/// The registry. Rules are kept most specific first, so the first match is
/// the one that wins.
#[derive(Clone, Debug)]
pub struct TenantPaths {
    rules: Vec<(PathPattern, TenantRule)>,
    /// The prefixes whose next segment is a tenant's id.
    of_tenant: Vec<&'static str>,
    /// Whether a path serves somebody it knows nothing of, most specific
    /// first; a path without an entry asks for a credential.
    strangers: Vec<(PathPattern, bool)>,
}

/// The paths of the Community Edition that name a tenant in their next
/// segment.
const COMMUNITY_OF_TENANT: &[&str] = &[
    "/a2a/",
    "/.well-known/agent-card/",
    "/.well-known/a2a-jwks/",
    "/.well-known/brutor-token-keys/",
    // The first segment of the file's key; the signature covers it.
    "/v1/media/",
    "/v1/evidence/logs/",
    "/v1/evidence/keys/",
];

/// The paths of the Community Edition that serve strangers: documents, and
/// the OAuth facade, whose client has no credential yet.
const COMMUNITY_STRANGERS: &[(PathPattern, bool)] = &[
    (PathPattern::Prefix("/.well-known/"), true),
    (
        PathPattern::PrefixSuffix("/v1/proxy/mcp/", "/.well-known/oauth-protected-resource"),
        true,
    ),
    (
        PathPattern::PrefixSuffix("/v1/proxy/vmcp/", "/.well-known/oauth-protected-resource"),
        true,
    ),
    (PathPattern::Exact("/v1/auth/info"), true),
    (PathPattern::Prefix("/v1/assets/"), true),
    (PathPattern::Prefix("/v1/media/"), true),
    (PathPattern::Prefix("/v1/proxy/oauth/"), true),
    // A code or a refresh token proves whose it is.
    (
        PathPattern::PrefixSuffix("/v1/proxy/oauth/", "/token"),
        false,
    ),
];

/// The segment of `path` after `prefix`, decoded as the router decodes it (a
/// tenant spelt another way is the same tenant). `None` for another path, an
/// empty segment, and one no id can be.
pub fn first_segment(path: &str, prefix: &str) -> Option<String> {
    path.strip_prefix(prefix)
        .and_then(|rest| rest.split('/').next())
        .and_then(crate::services::trusted_proxies::percent_decode_strict)
        // Postgres has no NUL in a text; no id has a control character.
        .filter(|segment| !segment.is_empty() && !segment.contains(char::is_control))
}

/// The paths of the Community Edition.
const COMMUNITY: &[(PathPattern, TenantRule)] = &[
    // Infrastructure: the probes and the edition carry nothing and answer
    // nothing of a tenant (the detail of `/health` answers the platform
    // service key or a system administrator, which name no tenant).
    (PathPattern::Exact("/health"), TenantRule::Open),
    (PathPattern::Exact("/healthz"), TenantRule::Open),
    (PathPattern::Exact("/ready"), TenantRule::Open),
    (PathPattern::Exact("/v1/auth/info"), TenantRule::Open),
    // The version answers a valid credential: a tenant's is held to its
    // tenant (resolved when it names one), the platform's names none.
    (
        PathPattern::Exact("/v1/version"),
        TenantRule::TENANT_OPTIONAL,
    ),
    // OAuth proxy: discovery and token exchange resolve their context from
    // path parameters, not from tenant headers or a token (RFC 8414).
    (PathPattern::Prefix("/v1/proxy/oauth/"), TenantRule::Open),
    // A2A public Agent Card and JWK Set discovery: the tenant is in the
    // path; a reader has no credentials yet.
    (
        PathPattern::Prefix("/.well-known/agent-card/"),
        TenantRule::Open,
    ),
    (
        PathPattern::Prefix("/.well-known/a2a-jwks/"),
        TenantRule::Open,
    ),
    // The tenants' token signing keys (public keys; the tenant is in the
    // path; a relying party has no credential of the tenant's).
    (
        PathPattern::Prefix("/.well-known/brutor-token-keys/"),
        TenantRule::Open,
    ),
    // A2A v1.0 HTTP/REST: `/a2a/{tenant_id}/{card_name}/...`; the route
    // authenticates and checks the tenant's status itself.
    (PathPattern::Prefix("/a2a/"), TenantRule::Open),
    // The governed MCP and vMCP routes, and the root-level form of their
    // protected-resource metadata (`/.well-known/oauth-protected-resource/
    // v1/proxy/{mcp,vmcp}/{id}`): a tenant is resolved when the request
    // names one (a suspended tenant blocked); a standard MCP client names
    // none before it has authorized. The route requires a tenant itself and
    // takes it from the server id in the path for its two public answers
    // only, its metadata and the 401 to a call with no credential
    // (`services::public_route_tenant`).
    (
        PathPattern::Prefix("/.well-known/oauth-protected-resource/v1/proxy/"),
        TenantRule::TENANT_OPTIONAL,
    ),
    (
        PathPattern::Prefix("/v1/proxy/mcp/"),
        TenantRule::TENANT_OPTIONAL,
    ),
    (
        PathPattern::Prefix("/v1/proxy/vmcp/"),
        TenantRule::TENANT_OPTIONAL,
    ),
    // The proxy surfaces and the Anthropic-style messages API: a tenant is
    // required and a suspended tenant is blocked.
    (
        PathPattern::Prefix("/v1/proxy/"),
        TenantRule::MOST_RESTRICTIVE,
    ),
    (
        PathPattern::Prefix("/v1/messages"),
        TenantRule::MOST_RESTRICTIVE,
    ),
    // Google's native Gemini surface, merged at the root under its own
    // version prefix: billable runtime traffic like every provider call.
    (PathPattern::Prefix("/v1beta/"), TenantRule::TENANT_OPTIONAL),
    // Tool approvals: an agent polling its parked call, a decision on it,
    // and the list.
    (
        PathPattern::Prefix("/v1/approvals/"),
        TenantRule::TENANT_OPTIONAL,
    ),
    (
        PathPattern::Exact("/v1/approvals"),
        TenantRule::TENANT_OPTIONAL,
    ),
    // Runs: opening a run, and closing, reading and rating one.
    (PathPattern::Exact("/v1/runs"), TenantRule::TENANT_OPTIONAL),
    (
        PathPattern::Prefix("/v1/runs/"),
        TenantRule::TENANT_OPTIONAL,
    ),
    // Called by the control plane or a relying party with a credential of
    // their own; each route authenticates its caller.
    (
        PathPattern::Prefix("/v1/audit/"),
        TenantRule::TENANT_OPTIONAL,
    ),
    (
        PathPattern::Prefix("/v1/evidence/"),
        TenantRule::TENANT_OPTIONAL,
    ),
    // The public evidence key set: every tenant's public keys, read by
    // relying parties that hold no credential. Tenant-less.
    (
        PathPattern::Exact("/.well-known/brutor-evidence-keys.json"),
        TenantRule::Open,
    ),
    // The session issuers' public keys: read by verifiers outside the
    // gateway, which hold no credential. Tenant-less.
    (
        PathPattern::Exact("/.well-known/brutor-session-keys.json"),
        TenantRule::Open,
    ),
    // The forwarded-certificate canary: the gateway's own self-test,
    // through the proxy, with no credential and no tenant; it answers only
    // what the hop forwarded.
    (
        PathPattern::Prefix("/.well-known/brutor-forwarded-certificate-canary/"),
        TenantRule::Open,
    ),
    (
        PathPattern::Prefix("/v1/ingest/otel/"),
        TenantRule::TENANT_OPTIONAL,
    ),
    (
        PathPattern::Prefix("/v1/assurance/"),
        TenantRule::TENANT_OPTIONAL,
    ),
    // The control plane decides an approval on an administrator's behalf,
    // for whichever tenant: not keyed on the caller's tenant.
    (
        PathPattern::Prefix("/v1/internal/approvals/"),
        TenantRule::TENANT_OPTIONAL,
    ),
    // The token exchange: the subject token is the credential; a tenant is
    // required and a suspended tenant is refused.
    (
        PathPattern::Exact("/v1/auth/token"),
        TenantRule::MOST_RESTRICTIVE,
    ),
    // The control plane's token verification, for the tenant it names.
    (
        PathPattern::Prefix("/v1/internal/identity/"),
        TenantRule::MOST_RESTRICTIVE,
    ),
    // The control plane's guardrail test, for the tenant it names
    // (`X-Tenant-ID`, the platform service key).
    (
        PathPattern::Exact(crate::routes::guardrails_internal::TEST_PATH),
        TenantRule::MOST_RESTRICTIVE,
    ),
    // A partner's finding on the mTLS listener: the route verifies the
    // client certificate for the tenant X-Tenant-ID names and finds that
    // tenant's credential for it; an unknown tenant answers as an unknown
    // credential (one 401, no oracle), as on the Control Plane's route.
    (
        PathPattern::Exact("/v1/integrations/findings"),
        TenantRule::Open,
    ),
    // Icons: public assets served without authentication, by id (an end
    // user's photo by a capability token). Tenant-less.
    (PathPattern::Prefix("/v1/assets/"), TenantRule::Open),
    // The filesystem media store's signed download links: the tenant is the
    // key's first segment and the signature covers it; the route checks it.
    (PathPattern::Prefix("/v1/media/"), TenantRule::Open),
    // The API document and its viewer: the same for everyone, no tenant
    // data. Tenant-less.
    (PathPattern::Exact("/docs"), TenantRule::Open),
    (PathPattern::Prefix("/docs/"), TenantRule::Open),
    (
        PathPattern::Exact("/api-docs/openapi.json"),
        TenantRule::Open,
    ),
];

impl TenantPaths {
    /// The Community Edition's paths: what `AppState::new` holds.
    pub fn community() -> Self {
        let mut paths = Self {
            rules: Vec::new(),
            of_tenant: COMMUNITY_OF_TENANT.to_vec(),
            strangers: Vec::new(),
        };
        paths.register_strangers(COMMUNITY_STRANGERS);
        for (pattern, rule) in COMMUNITY {
            // The table above names no pattern twice (a unit test holds it
            // to that); a duplicate would be dropped here, never override.
            let _ = paths.register(*pattern, *rule);
        }
        paths
    }

    /// Add a rule. Refused when the pattern is already registered (by the
    /// Community Edition, an Enterprise piece or an extension), whatever its
    /// rule: nothing overrides a rule that is in place.
    pub fn register(&mut self, pattern: PathPattern, rule: TenantRule) -> Result<(), PatternTaken> {
        if pattern.is_empty() || self.rules.iter().any(|(p, _)| *p == pattern) {
            return Err(PatternTaken(pattern));
        }
        let at = self
            .rules
            .partition_point(|(p, _)| p.rank() < pattern.rank());
        self.rules.insert(at, (pattern, rule));
        Ok(())
    }

    /// An extension's paths that serve strangers (`true`), or that do not
    /// below one that does.
    pub fn register_strangers(&mut self, paths: &[(PathPattern, bool)]) {
        self.strangers.extend_from_slice(paths);
        self.strangers.sort_by_key(|(pattern, _)| pattern.rank());
    }

    /// Whether `path` serves somebody it knows nothing of. A route that does
    /// not asks for a credential, and `auth::authenticate_request` or the
    /// route itself (`tenant_gate::judge_caller`) asks the tenant gate once
    /// that has proved right.
    pub fn serves_strangers(&self, path: &str) -> bool {
        self.strangers
            .iter()
            .find(|(pattern, _)| pattern.matches(path))
            .is_some_and(|(_, serves)| *serves)
    }

    /// An extension's paths that start with `prefix` name a tenant in
    /// their next segment.
    pub fn register_segment_of_tenant(&mut self, prefix: &'static str) {
        self.of_tenant.push(prefix);
    }

    /// The tenant a path names in the segment registered for it, and where
    /// in the path that is.
    pub fn tenant_segment(&self, path: &str) -> Option<(std::ops::Range<usize>, String)> {
        self.of_tenant.iter().find_map(|prefix| {
            let named = first_segment(path, prefix)?;
            let rest = path.strip_prefix(prefix)?;
            let end = prefix.len() + rest.find('/').unwrap_or(rest.len());
            Some((prefix.len()..end, named))
        })
    }

    /// The rule somebody registered for this path, with its pattern; `None`
    /// when nobody did.
    pub fn registered(&self, path: &str) -> Option<(PathPattern, TenantRule)> {
        self.rules
            .iter()
            .find(|(pattern, _)| pattern.matches(path))
            .copied()
    }

    /// The rule for this path: the most specific registered one, or
    /// [`TenantRule::MOST_RESTRICTIVE`] when nobody registered the path.
    pub fn rule_for(&self, path: &str) -> TenantRule {
        match self.registered(path) {
            Some((_, rule)) => rule,
            None => TenantRule::MOST_RESTRICTIVE,
        }
    }

    /// Every rule, most specific first.
    pub fn rules(&self) -> &[(PathPattern, TenantRule)] {
        &self.rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(path: &str) -> TenantRule {
        TenantPaths::community().rule_for(path)
    }

    // The three questions the middleware used to answer with three lists.
    fn skips(path: &str) -> bool {
        rule(path).skips_resolution()
    }
    fn requires(path: &str) -> bool {
        rule(path).requires_tenant()
    }
    fn runtime(path: &str) -> bool {
        rule(path).blocks_suspended()
    }

    // -- a path nobody registered ---------------------------------------------

    #[test]
    fn an_unknown_path_gets_the_most_restrictive_rule() {
        for path in [
            "/",
            "/v1/unknown",
            "/v1/ext/reports",
            "/v2/anything",
            "/v1/proxy",
            "/v1/approvals-report",
            "/health/deep",
            "",
        ] {
            let paths = TenantPaths::community();
            assert_eq!(paths.registered(path), None, "{path}");
            let rule = paths.rule_for(path);
            assert_eq!(rule, TenantRule::MOST_RESTRICTIVE, "{path}");
            assert!(rule.requires_tenant(), "{path}: never `no tenant required`");
            assert!(rule.blocks_suspended(), "{path}");
            assert!(!rule.skips_resolution(), "{path}");
        }
    }

    #[test]
    fn the_most_restrictive_rule_is_the_strictest_of_all() {
        let every = [
            TenantRule::Open,
            TenantRule::TENANT_OPTIONAL,
            TenantRule::MOST_RESTRICTIVE,
        ];
        let strict = TenantRule::MOST_RESTRICTIVE;
        for rule in every {
            assert!(strict.requires_tenant() || !rule.requires_tenant());
            assert!(strict.blocks_suspended() || !rule.blocks_suspended());
            assert!(!strict.skips_resolution());
        }
    }

    // -- the tenant in a path, and strangers ----------------------------------

    #[test]
    fn the_tenant_in_a_path_is_found_where_it_stands() {
        let paths = TenantPaths::community();
        for (path, named) in [
            ("/a2a/ten-1/card/message:send", "ten-1"),
            ("/.well-known/agent-card/ten-1/card", "ten-1"),
            ("/.well-known/a2a-jwks/ten-1", "ten-1"),
            ("/.well-known/brutor-token-keys/%74en-1", "%74en-1"),
            ("/v1/media/self/images/2026/x.png", "self"),
            ("/v1/evidence/keys/ten-1/rotate", "ten-1"),
        ] {
            let (at, tenant) = paths.tenant_segment(path).expect(path);
            assert_eq!(&path[at], named, "{path}");
            assert!(["ten-1", "self"].contains(&tenant.as_str()), "{path}");
        }
        for path in [
            "/health",
            "/v1/assets/icons/x",
            "/a2a/",
            "/a2a",
            "/v1/media/",
        ] {
            assert_eq!(paths.tenant_segment(path), None, "{path}");
        }
    }

    #[test]
    fn a_path_nobody_listed_asks_for_a_credential() {
        let paths = TenantPaths::community();
        for (path, strangers) in [
            ("/.well-known/a2a-jwks/ten-1", true),
            ("/v1/proxy/oauth/s/i/authorize", true),
            // The more specific entry wins.
            ("/v1/proxy/oauth/s/i/token", false),
            ("/v1/proxy/mcp/s/.well-known/oauth-protected-resource", true),
            ("/v1/proxy/mcp/s", false),
            ("/v1/new", false),
            ("", false),
        ] {
            assert_eq!(paths.serves_strangers(path), strangers, "{path}");
        }
    }

    // -- which rule wins ------------------------------------------------------

    #[test]
    fn the_most_specific_pattern_wins_whatever_the_order_of_registration() {
        let entries = [
            (PathPattern::Prefix("/x/"), TenantRule::MOST_RESTRICTIVE),
            (PathPattern::Prefix("/x/open/"), TenantRule::Open),
            (PathPattern::PrefixSuffix("/x/", "/rate"), TenantRule::Open),
            (
                PathPattern::Exact("/x/open/but-not-this"),
                TenantRule::TENANT_OPTIONAL,
            ),
            (PathPattern::Prefix("/x"), TenantRule::TENANT_OPTIONAL),
        ];
        let probes = [
            ("/x/a", TenantRule::MOST_RESTRICTIVE),
            ("/x/open/a", TenantRule::Open),
            ("/x/open/but-not-this", TenantRule::TENANT_OPTIONAL),
            ("/x/1/rate", TenantRule::Open),
            ("/xy", TenantRule::TENANT_OPTIONAL),
            ("/y", TenantRule::MOST_RESTRICTIVE),
        ];
        // Every order of registration answers the same.
        let mut order: Vec<usize> = (0..entries.len()).collect();
        let mut orders = 0;
        permute(&mut order, 0, &mut |order| {
            let mut paths = TenantPaths {
                rules: Vec::new(),
                of_tenant: Vec::new(),
                strangers: Vec::new(),
            };
            for i in order {
                paths.register(entries[*i].0, entries[*i].1).expect("once");
            }
            for (path, expected) in probes {
                assert_eq!(paths.rule_for(path), expected, "{path} in order {order:?}");
            }
            orders += 1;
        });
        assert_eq!(orders, 120);
    }

    fn permute(items: &mut Vec<usize>, from: usize, visit: &mut dyn FnMut(&[usize])) {
        if from == items.len() {
            visit(items);
            return;
        }
        for i in from..items.len() {
            items.swap(from, i);
            permute(items, from + 1, visit);
            items.swap(from, i);
        }
    }

    #[test]
    fn a_pattern_is_registered_once() {
        let mut paths = TenantPaths::community();
        let before = paths.rules().len();
        // Not to loosen a rule that is in place …
        assert_eq!(
            paths.register(PathPattern::Prefix("/v1/proxy/"), TenantRule::Open),
            Err(PatternTaken(PathPattern::Prefix("/v1/proxy/")))
        );
        // … nor to restate it.
        assert!(
            paths
                .register(PathPattern::Exact("/health"), TenantRule::Open)
                .is_err()
        );
        // An empty pattern would be a rule for every path.
        assert!(
            paths
                .register(PathPattern::Prefix(""), TenantRule::Open)
                .is_err()
        );
        assert_eq!(paths.rules().len(), before);
        assert!(requires("/v1/proxy/llm/chat/completions"));
        // A new one is added, and is then taken.
        paths
            .register(PathPattern::Prefix("/v1/ext/"), TenantRule::TENANT_OPTIONAL)
            .expect("a new pattern");
        assert_eq!(
            paths.rule_for("/v1/ext/reports"),
            TenantRule::TENANT_OPTIONAL
        );
        assert!(
            paths
                .register(PathPattern::Prefix("/v1/ext/"), TenantRule::TENANT_OPTIONAL)
                .is_err()
        );
    }

    #[test]
    fn the_community_table_names_no_pattern_twice() {
        let paths = TenantPaths::community();
        assert_eq!(paths.rules().len(), COMMUNITY.len());
        // Kept most specific first.
        for pair in paths.rules().windows(2) {
            assert!(pair[0].0.rank() < pair[1].0.rank(), "{pair:?}");
        }
    }

    // -- blocked for a suspended tenant ---------------------------------------
    // Every path that resolves a tenant. Paths whose rule was "tenant
    // optional" (assurance, ingest, evidence, runs, the approvals list)
    // served a suspended tenant's administrator and keys.

    #[test]
    fn every_rule_that_resolves_a_tenant_blocks_a_suspended_one() {
        for rule in [TenantRule::MOST_RESTRICTIVE, TenantRule::TENANT_OPTIONAL] {
            assert!(rule.blocks_suspended(), "{rule:?}");
        }
        assert!(!TenantRule::Open.blocks_suspended());
        for (pattern, rule) in COMMUNITY {
            assert_eq!(
                rule.blocks_suspended(),
                !rule.skips_resolution(),
                "{pattern}"
            );
        }
        for path in [
            "/v1/assurance/checks/compile",
            "/v1/assurance/checks/backtest",
            "/v1/ingest/otel/v1/traces",
            "/v1/evidence/seal",
            "/v1/audit/chains",
            "/v1/runs",
            "/v1/runs/root-1/end",
            "/v1/runs/root-1",
            "/v1/approvals",
            "/v1/internal/approvals/decide",
            "/v1/version",
        ] {
            assert!(runtime(path), "{path}");
        }
    }

    /// The paths that resolve no tenant, each with its reason. A new one is
    /// added here too, deliberately.
    #[test]
    fn the_open_paths_are_exactly_these() {
        const OPEN: &[(&str, &str)] = &[
            (
                "/health",
                "a probe: carries and answers nothing of a tenant",
            ),
            ("/healthz", "a probe"),
            (
                "/ready",
                "a probe: whether this replica's Redis keeps the limits",
            ),
            (
                "/v1/auth/info",
                "the edition, before a credential: the same for everyone",
            ),
            (
                "/v1/proxy/oauth/*",
                "OAuth: the context is in the path; the route checks it",
            ),
            (
                "/.well-known/agent-card/*",
                "A2A discovery: the tenant is in the path",
            ),
            (
                "/.well-known/a2a-jwks/*",
                "A2A discovery: the tenant is in the path",
            ),
            (
                "/.well-known/brutor-token-keys/*",
                "public token signing keys: the tenant is in the path",
            ),
            (
                "/a2a/*",
                "A2A: the tenant is in the path; the route authenticates and checks it",
            ),
            (
                "/.well-known/brutor-evidence-keys.json",
                "public key set, read without a credential",
            ),
            (
                "/.well-known/brutor-session-keys.json",
                "public key set, read without a credential",
            ),
            (
                "/.well-known/brutor-forwarded-certificate-canary/*",
                "the gateway's own forwarded-certificate self-test: no credential, no tenant",
            ),
            (
                "/v1/integrations/findings",
                "a partner's finding on the mTLS listener: the route verifies the certificate \
                 for the tenant it names, and answers an unknown tenant as an unknown credential",
            ),
            ("/v1/assets/*", "public icons"),
            (
                "/v1/media/*",
                "a signed link: the signature covers the tenant",
            ),
            ("/docs", "the API document"),
            ("/docs/*", "the API document"),
            ("/api-docs/openapi.json", "the API document"),
        ];
        let open: Vec<String> = COMMUNITY
            .iter()
            .filter(|(_, rule)| rule.skips_resolution())
            .map(|(pattern, _)| pattern.to_string())
            .collect();
        let mut listed: Vec<String> = OPEN.iter().map(|(p, _)| (*p).to_string()).collect();
        let mut open_sorted = open.clone();
        open_sorted.sort();
        listed.sort();
        assert_eq!(open_sorted, listed);
    }

    #[test]
    fn runtime_path_proxy() {
        assert!(runtime("/v1/proxy/llm/chat/completions"));
    }

    #[test]
    fn runtime_path_messages() {
        assert!(runtime("/v1/messages"));
    }

    #[test]
    fn runtime_path_approvals() {
        // Tool approvals have a prefix of their own. An agent
        // polling its parked call, and a decision on it, are runtime traffic
        // for a suspended tenant exactly as they were under the old prefix.
        assert!(runtime("/v1/approvals/01J.../poll"));
        assert!(runtime("/v1/approvals/01J.../approve"));
        assert!(runtime("/v1/approvals/pending-count"));
        // the prefix, not a word: this one is a path nobody registered, and
        // so not "runtime" by the approvals rule but by the default
        assert_eq!(
            TenantPaths::community().registered("/v1/approvals-report"),
            None
        );
        assert_eq!(rule("/v1/approvals"), TenantRule::TENANT_OPTIONAL);
    }

    #[test]
    fn runtime_path_runs() {
        assert!(runtime("/v1/runs"));
        assert!(runtime("/v1/runs/root-1/feedback"));
        assert!(runtime("/v1/runs/root-1/end"));
        assert!(runtime("/v1/runs/root-1"));
    }

    #[test]
    fn runtime_path_gemini_native() {
        // Suspended/expired tenants must be blocked on Google's native
        // `/v1beta` surface too: it is not under `/v1/proxy/`.
        assert!(runtime("/v1beta/models/gemini-2.5-pro:generateContent"));
        assert!(runtime(
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent"
        ));
    }

    #[test]
    fn not_runtime_path_health() {
        assert!(!runtime("/health"));
    }

    // -- no tenant resolution -------------------------------------------------
    // (were `middleware::tenant::tests::skip_*` / `no_skip_*`)

    #[test]
    fn skip_health_and_version_endpoints() {
        assert!(skips("/health"));
        assert!(skips("/healthz"));
        assert!(!skips("/v1/version"), "the version answers a credential");
        assert!(skips("/v1/auth/info"));
    }

    #[test]
    fn skip_oauth_proxy_paths() {
        assert!(skips("/v1/proxy/oauth/callback"));
        assert!(skips("/v1/proxy/oauth/.well-known/openid-configuration"));
        assert!(skips("/v1/proxy/oauth/token/server-123/idp-456"));
    }

    #[test]
    fn skip_a2a_v1_paths() {
        // Spec v1.0 method routes carry the tenant in the path.
        assert!(skips("/a2a/tenant-abc/my-agent/message:send"));
        assert!(skips("/a2a/tenant-abc/my-agent/tasks/task-xyz:cancel"));
        assert!(skips(
            "/a2a/tenant-abc/my-agent/tasks/task-xyz/pushNotificationConfigs"
        ));
    }

    #[test]
    fn skip_a2a_discovery_paths() {
        // Public by definition: the tenant is in the path.
        assert!(skips("/.well-known/a2a-jwks/tenant-abc"));
        assert!(skips("/.well-known/brutor-token-keys/tenant-abc"));
        assert!(skips("/.well-known/agent-card/tenant-abc/my-agent"));
    }

    #[test]
    fn no_skip_proxy_paths() {
        assert!(!skips("/v1/proxy/llm/chat/completions"));
        assert!(!skips("/v1/proxy/mcp/server-123"));
        assert!(!skips("/v1/messages"));
    }

    #[test]
    fn no_skip_root_or_arbitrary_path() {
        assert!(!skips("/"));
        assert!(!skips("/v1/admin/tenants"));
    }

    // -- a tenant is required -------------------------------------------------
    // (were `middleware::tenant::tests::requires_tenant_*`)

    #[test]
    fn requires_tenant_for_proxy_routes() {
        assert!(requires("/v1/proxy/llm/chat/completions"));
        assert!(requires("/v1/proxy/a2a/agent-1"));
    }

    /// The governed MCP and vMCP routes resolve a tenant when the request
    /// names one (and block a suspended one) but leave the requirement to
    /// the route, which takes the tenant from the server id for its public
    /// answers only (`tests/integration/mcp_credential_wiring.rs`).
    #[test]
    fn the_governed_mcp_routes_require_their_tenant_themselves() {
        let paths = TenantPaths::community();
        for path in [
            "/v1/proxy/mcp/server-123",
            "/v1/proxy/mcp/server-123/.well-known/oauth-protected-resource",
            "/v1/proxy/vmcp/vs-1",
        ] {
            let rule = paths.rule_for(path);
            assert_eq!(rule, TenantRule::TENANT_OPTIONAL, "{path}");
            assert!(rule.blocks_suspended(), "{path}");
        }
        assert!(requires("/v1/proxy/mcpx/server-123"));
        assert!(requires("/v1/proxy/llm/chat/completions"));
    }

    /// The root-level form of a governed route's protected-resource
    /// metadata is registered on its own (never left to the default), and
    /// is treated exactly as the per-route form: a tenant is resolved when
    /// one is named, and a suspended tenant is blocked.
    #[test]
    fn the_root_level_protected_resource_metadata_is_treated_as_its_route() {
        let paths = TenantPaths::community();
        for (root, per_route) in [
            (
                "/.well-known/oauth-protected-resource/v1/proxy/mcp/srv-1",
                "/v1/proxy/mcp/srv-1/.well-known/oauth-protected-resource",
            ),
            (
                "/.well-known/oauth-protected-resource/v1/proxy/vmcp/vs-1",
                "/v1/proxy/vmcp/vs-1/.well-known/oauth-protected-resource",
            ),
        ] {
            let (pattern, rule) = paths.registered(root).expect("registered");
            assert_eq!(
                pattern,
                PathPattern::Prefix("/.well-known/oauth-protected-resource/v1/proxy/"),
                "{root}"
            );
            assert_eq!(rule, paths.rule_for(per_route), "{root}");
            assert_eq!(rule, TenantRule::TENANT_OPTIONAL, "{root}");
        }
    }

    #[test]
    fn requires_tenant_for_messages_routes() {
        assert!(requires("/v1/messages"));
        assert!(requires("/v1/messages/stream"));
    }

    #[test]
    fn no_tenant_required_where_the_route_resolves_its_caller() {
        assert!(!requires("/health"));
        assert!(!requires("/v1/audit/chains"));
        assert!(!requires("/v1/runs/root-1/end"));
        assert!(!requires("/v1/approvals/01J.../poll"));
    }

    #[test]
    fn a_path_nobody_serves_requires_a_tenant() {
        // Before the registry these were "no tenant required" (they were on
        // no list). They are on no list now either, and that means the
        // opposite.
        assert!(requires("/v1/admin/tenants"));
        assert!(requires("/"));
        assert!(runtime("/v1/admin/tenants"));
    }
}
