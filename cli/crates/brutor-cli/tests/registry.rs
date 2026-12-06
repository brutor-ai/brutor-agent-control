// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The command registry: registration rules, extensions, and the edition
//! gate (hidden from help, refused with exit 12 when invoked).

use std::path::PathBuf;

use brutor_cli::env::MapEnv;
use brutor_cli::exit::Exit;
use brutor_cli::registry::{
    Availability, CommandError, CommandGroup, CommandRegistry, Context, Extension, FeatureGate,
    NoCapabilities, Origin, RegistryError,
};
use brutor_cli::run_with;
use clap::ArgMatches;

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn noop(_: &ArgMatches, _: &mut Context<'_>) -> Result<(), CommandError> {
    Ok(())
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn hello(_: &ArgMatches, ctx: &mut Context<'_>) -> Result<(), CommandError> {
    writeln!(ctx.out, "tenants ran")?;
    Ok(())
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn tenants_cmd() -> clap::Command {
    clap::Command::new("tenants").subcommand(clap::Command::new("list").about("List the tenants"))
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn bare() -> clap::Command {
    clap::Command::new("x")
}

/// A stand-in for the Enterprise extension.
struct Ent(Vec<CommandGroup>);

impl Extension for Ent {
    fn name(&self) -> &'static str {
        "enterprise"
    }
    fn register(&self, r: &mut CommandRegistry) -> Result<(), RegistryError> {
        self.0.iter().cloned().try_for_each(|g| r.register(g))
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn tenants() -> Ent {
    Ent(vec![CommandGroup::gated(
        "tenants",
        "Tenants and system administration",
        "multi_tenant",
        tenants_cmd,
        hello,
    )])
}

struct Gate(Availability);

impl FeatureGate for Gate {
    fn availability(&self, _: &str) -> Availability {
        self.0
    }
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn run(args: &[&str], ext: &[&dyn Extension], gate: &dyn FeatureGate) -> (u8, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut argv = vec!["brutor"];
    argv.extend_from_slice(args);
    let code = run_with(argv, ext, gate, &MapEnv::new(), &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

// ---------------------------------------------------------------- registration

#[test]
fn the_community_registry_has_only_ungated_community_groups() {
    let r = CommandRegistry::community().unwrap();
    assert!(r.get("commands").is_some());
    for g in r.groups() {
        assert_eq!(g.origin, Origin::Community, "{}", g.group.name());
        assert_eq!(g.group.feature(), None, "{}", g.group.name());
    }
}

#[test]
fn registration_refuses_bad_names_duplicates_and_reserved_names() {
    let mut r = CommandRegistry::community().unwrap();
    for (name, want) in [
        ("Bad", RegistryError::InvalidName("Bad")),
        ("", RegistryError::InvalidName("")),
        ("1st", RegistryError::InvalidName("1st")),
        ("a_b", RegistryError::InvalidName("a_b")),
        ("help", RegistryError::Reserved("help")),
        ("commands", RegistryError::Duplicate("commands")),
    ] {
        assert_eq!(
            r.register(CommandGroup::community(name, "x", bare, noop)),
            Err(want),
            "{name:?}"
        );
    }
    let long = Box::leak("a".repeat(33).into_boxed_str());
    assert!(matches!(
        r.register(CommandGroup::community(long, "x", bare, noop)),
        Err(RegistryError::InvalidName(_))
    ));
}

#[test]
fn a_community_group_may_not_name_a_feature() {
    let mut r = CommandRegistry::empty();
    assert_eq!(
        r.register(CommandGroup::gated("portal", "x", "portal", bare, noop)),
        Err(RegistryError::CommunityGated("portal"))
    );
}

#[test]
fn an_extension_group_must_name_a_valid_feature() {
    let mut r = CommandRegistry::community().unwrap();
    let ungated = Ent(vec![CommandGroup::community("kb", "x", bare, noop)]);
    assert_eq!(
        r.extend(&ungated),
        Err(RegistryError::UngatedExtension {
            group: "kb",
            extension: "enterprise"
        })
    );
    let bad = Ent(vec![CommandGroup::gated(
        "kb",
        "x",
        "Knowledge-Base",
        bare,
        noop,
    )]);
    assert_eq!(
        r.extend(&bad),
        Err(RegistryError::InvalidFeature {
            group: "kb",
            feature: "Knowledge-Base"
        })
    );
}

#[test]
fn a_failed_extension_leaves_nothing_registered() {
    let mut r = CommandRegistry::community().unwrap();
    let before = r.groups().len();
    let half = Ent(vec![
        CommandGroup::gated("tenants", "x", "multi_tenant", bare, noop),
        CommandGroup::gated("commands", "x", "portal", bare, noop),
    ]);
    assert_eq!(r.extend(&half), Err(RegistryError::Duplicate("commands")));
    assert_eq!(r.groups().len(), before);
    assert!(r.get("tenants").is_none());
    // and the registry is back to registering as the Community CLI
    assert_eq!(
        r.register(CommandGroup::gated("x", "x", "portal", bare, noop)),
        Err(RegistryError::CommunityGated("x"))
    );
}

#[test]
fn extension_groups_are_recorded_with_their_origin() {
    let mut r = CommandRegistry::community().unwrap();
    r.extend(&tenants()).unwrap();
    let t = r.get("tenants").unwrap();
    assert_eq!(t.origin, Origin::Extension("enterprise"));
    assert_eq!(t.group.feature(), Some("multi_tenant"));
}

// ------------------------------------------------- features are editions.yaml's

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn editions_yaml() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../editions.yaml")
}

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn enterprise_features() -> Vec<String> {
    let text = std::fs::read_to_string(editions_yaml()).unwrap();
    let doc: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text).unwrap();
    let features = doc["enterprise_features"].as_mapping().unwrap();
    features
        .keys()
        .map(|k| k.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn every_gated_group_names_an_editions_yaml_feature() {
    let known = enterprise_features();
    assert!(known.iter().any(|f| f == "multi_tenant"), "{known:?}");
    let mut r = CommandRegistry::community().unwrap();
    r.extend(&tenants()).unwrap();
    assert_eq!(r.unknown_features(known.iter().map(String::as_str)), []);
    // the plant: a feature editions.yaml does not have is reported
    let planted = Ent(vec![CommandGroup::gated(
        "ghost",
        "x",
        "no_such_feature",
        bare,
        noop,
    )]);
    r.extend(&planted).unwrap();
    assert_eq!(
        r.unknown_features(known.iter().map(String::as_str)),
        [("ghost", "no_such_feature")]
    );
}

// ------------------------------------------------------------------- the gate

#[test]
fn a_gated_group_is_hidden_and_refused_until_the_server_offers_it() {
    let ext: [&dyn Extension; 1] = [&tenants()];
    for (gate, why) in [
        (
            &NoCapabilities as &dyn FeatureGate,
            "the server's capabilities are not known yet",
        ),
        (
            &Gate(Availability::NotInEdition),
            "which this server's edition does not have",
        ),
        (
            &Gate(Availability::NotLicensed),
            "which is not licensed on this server",
        ),
    ] {
        let (code, out, _) = run(&["--help"], &ext, gate);
        assert_eq!(code, Exit::Ok.code());
        assert!(!out.contains("tenants"), "hidden from help: {out}");
        assert!(out.contains("commands"), "{out}");

        let (code, out, err) = run(&["tenants", "list"], &ext, gate);
        assert_eq!(code, Exit::NotAvailable.code(), "{err}");
        assert_eq!(out, "");
        assert!(
            err.contains("`brutor tenants` needs the feature `multi_tenant`"),
            "{err}"
        );
        assert!(err.contains(why), "{err}");
    }
}

#[test]
fn an_available_group_is_shown_and_runs() {
    let ext: [&dyn Extension; 1] = [&tenants()];
    let gate = Gate(Availability::Available);
    let (code, out, _) = run(&["--help"], &ext, &gate);
    assert_eq!(code, Exit::Ok.code());
    assert!(out.contains("tenants"), "{out}");
    let (code, out, err) = run(&["tenants", "list"], &ext, &gate);
    assert_eq!(
        (code, out.as_str(), err.as_str()),
        (Exit::Ok.code(), "tenants ran\n", "")
    );
}

#[test]
fn commands_lists_every_group_with_the_feature_it_needs_even_when_hidden() {
    let ext: [&dyn Extension; 1] = [&tenants()];
    let (code, out, _) = run(&["commands"], &ext, &NoCapabilities);
    assert_eq!(code, Exit::Ok.code());
    assert!(out.starts_with("commands  Print the command tree"), "{out}");
    assert!(
        out.contains("tenants  Tenants and system administration  [needs multi_tenant]\n  list  List the tenants\n"),
        "{out}"
    );
}

#[test]
fn a_bad_extension_is_an_internal_error_not_a_partial_cli() {
    let bad = Ent(vec![CommandGroup::community("kb", "x", bare, noop)]);
    let ext: [&dyn Extension; 1] = [&bad];
    let (code, out, err) = run(&["commands"], &ext, &NoCapabilities);
    assert_eq!(code, Exit::Unexpected.code());
    assert_eq!(out, "");
    assert!(err.contains("internal error"), "{err}");
}

#[test]
fn an_unknown_command_is_usage() {
    let (code, _, err) = run(&["no-such-command"], &[], &NoCapabilities);
    assert_eq!(code, Exit::Usage.code());
    assert!(err.contains("no-such-command"), "{err}");
}
