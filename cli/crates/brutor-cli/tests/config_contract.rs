// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The provider contract's published schemas (`cli/schemas/provider/v1/`)
//! and the configuration schemas this CLI is built with
//! (`cli/schemas/config/`, recorded by the control plane's
//! `tests/test_cli_config_answers.py`).
//!
//! `BRUTOR_UPDATE_CLI_SCHEMAS=1` re-records the provider contract.

use std::path::{Path, PathBuf};

use brutor_cli::config::provider::contract_schemas;
use brutor_cli::output::schema::UPDATE_VAR;
use serde_json::Value;

#[cfg(test)] // helpers of the tests: a panic is how a test fails
fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/provider/v1")
}

#[test]
fn the_provider_contract_matches_its_golden() {
    let update = std::env::var_os(UPDATE_VAR).is_some_and(|v| v == "1");
    let schemas = contract_schemas();
    let mut names: Vec<String> = Vec::new();
    for (name, schema) in &schemas {
        let path = dir().join(format!("{name}.json"));
        let text = format!("{}\n", serde_json::to_string_pretty(schema).unwrap());
        if update {
            std::fs::create_dir_all(dir()).unwrap();
            std::fs::write(&path, &text).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&path).unwrap_or_default(),
            text,
            "{name}: differs from its golden ({UPDATE_VAR}=1 re-records it)"
        );
        jsonschema::validator_for(schema).unwrap_or_else(|e| panic!("{name}: {e}"));
        names.push(format!("{name}.json"));
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    names.sort();
    assert_eq!(
        on_disk, names,
        "cli/schemas/provider/v1 holds exactly the contract"
    );
}

#[test]
fn the_contract_has_the_expansion_members() {
    let schemas: std::collections::BTreeMap<String, Value> =
        contract_schemas().into_iter().collect();
    let d = &schemas["ProviderDescription"];
    let text = d.to_string();
    assert!(
        text.contains("\"expand\"") && text.contains("\"expands\""),
        "{text}"
    );
    for k in [
        "inputDigest",
        "outputDigest",
        "stacks",
        "documents",
        "warnings",
    ] {
        assert!(
            schemas["ExpandResult"]["properties"].get(k).is_some(),
            "{k}"
        );
    }
    assert!(schemas["Plan"]["properties"].get("plan_digest").is_some());
    assert!(
        schemas["ApplyResult"]["properties"]
            .get("committed")
            .is_some()
    );
}

/// Every example the server publishes in a kind's schema (`examples`, shown
/// by the configuration reference) passes the CLI's own offline checks of
/// that kind, as `brutor validate` runs them: the JSON Schema and the
/// secret fields (a `secretRef`, never a value). The server holds each to
/// its own parser (the control plane's `tests/test_config_kind_examples.py`).
#[test]
fn every_published_example_passes_the_clis_offline_checks() {
    use brutor_cli::config::schemas::{AgentControl, SecretSlot, Validators, secret_fields};

    let ac = AgentControl::builtin();
    let mut validators = Validators::default();
    let mut seen = 0;
    for (kind, schema) in &ac.schemas {
        for example in schema["examples"].as_array().into_iter().flatten() {
            seen += 1;
            assert_eq!(example["kind"], Value::from(kind.as_str()), "{kind}");
            let problems = validators.check(kind, schema, example);
            assert!(problems.is_empty(), "{kind}: {problems:?}");
            for (path, slot) in secret_fields(schema, example) {
                assert_eq!(slot, SecretSlot::Reference, "{kind}: {path}");
            }
            // A plant: the same example with a member its schema lacks fails.
            let mut planted = example.clone();
            planted["spec"]["noSuchMember"] = Value::Bool(true);
            assert!(
                !validators.check(kind, schema, &planted).is_empty(),
                "{kind}"
            );
        }
    }
    // The recording carries the examples once the control plane's answers
    // are re-recorded (`BRUTOR_UPDATE_CLI_ANSWERS=1`); every kind has one then.
    if seen > 0 {
        assert!(
            ac.schemas
                .values()
                .all(|s| s["examples"].as_array().is_some_and(|e| !e.is_empty())),
            "every kind's recorded schema carries an example"
        );
    }
}
