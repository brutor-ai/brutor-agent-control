// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Expansion: a provider kind that `expands` turns its documents into
//! Agent Control documents, which the CLI then plans through Agent
//! Control's own plan, under the caller's permissions, beside the
//! hand-written ones.
//!
//! What a provider answers is checked before anything is planned; each
//! rule has its refusal:
//!
//! | Rule | Refusal | Exit |
//! |---|---|---|
//! | the answer is for other documents, or its `outputDigest` is not its documents' | `expand_digest_mismatch` | 1 |
//! | a generated document is a provider kind or an unknown kind | `expand_kind_not_allowed` | 7 |
//! | a generated document lacks `ai.brutor/generated-by: <Kind>/<name>` of an input, names a stack not declared (or not its owner's), or sets another reserved label | `expand_label_missing` | 7 |
//! | a generated document has a hand-written one's identity (kind, scope and name), or another provider's | `generated_conflict` | 6 |
//! | a generated document writes a secret as a value | `secret_literal` | 2 |
//! | the answer is not an `ExpandResult` | `provider_contract` | 12 |

use std::collections::BTreeMap;

use serde_json::Value;

use super::identity::Identity;
use super::load::{Doc, Source};
use super::provider::{
    ExpandRequest, ExpandResult, ExpandStack, ExpandWarning, PROVIDER_API_VERSION, Provider,
};
use super::schemas::{AgentControl, SecretSlot, secret_fields};
use super::{API_VERSION, Problem, STACK_KIND, jcs, labels, problems_error, valid_stack_name};
use crate::error::{CliCode, CliError};

/// A document a provider generated.
#[derive(Debug, Clone, PartialEq)]
pub struct Generated {
    /// The document.
    pub value: Value,
    /// The provider document it came from: `Kind/name`.
    pub from: String,
    /// Where that provider document was read (relative references of the
    /// generated document resolve against it).
    pub source: Source,
}

/// One provider's checked expansion.
#[derive(Debug, Clone, PartialEq)]
pub struct Expansion {
    /// The provider.
    pub provider: String,
    /// The request's digest.
    pub input_digest: String,
    /// The answer's digest.
    pub output_digest: String,
    /// The stacks, in the provider's order.
    pub stacks: Vec<ExpandStack>,
    /// The `Stack` document of each stack, by name.
    pub stack_docs: BTreeMap<String, Value>,
    /// The generated documents (no `Stack` ones).
    pub docs: Vec<Generated>,
    /// The provider's warnings.
    pub warnings: Vec<ExpandWarning>,
}

fn refusal(code: CliCode, provider: &str, message: String) -> CliError {
    CliError::new(code, format!("the expansion of {provider}: {message}"))
        .with_detail("provider", provider)
}

/// Check `answer`, the provider's answer to `request` for the input
/// documents `inputs`, against the rules above.
pub fn check(
    provider: &Provider,
    providers: &[Provider],
    ac: &AgentControl,
    request: &ExpandRequest,
    inputs: &[&Doc],
    answer: Value,
) -> Result<Expansion, CliError> {
    let name = provider.name.as_str();
    let result: ExpandResult = serde_json::from_value(answer).map_err(|e| {
        CliError::new(
            CliCode::ProviderContract,
            format!(
                "the configuration provider {name} answered `expand` with no ExpandResult: {e}"
            ),
        )
        .with_detail("provider", name)
    })?;
    if result.api_version != PROVIDER_API_VERSION || result.kind != "ExpandResult" {
        return Err(CliError::new(
            CliCode::ProviderContract,
            format!("the configuration provider {name} answered `expand` with no ExpandResult"),
        )
        .with_detail("provider", name));
    }
    if result.input_digest != request.input_digest {
        return Err(refusal(
            CliCode::ExpandDigestMismatch,
            name,
            format!(
                "it answered for the documents {} and was sent {}",
                result.input_digest, request.input_digest
            ),
        )
        .with_detail("sent", request.input_digest.clone())
        .with_detail("answered", result.input_digest.clone()));
    }
    let computed = jcs::digest(&Value::Array(result.documents.clone()));
    if computed != result.output_digest {
        return Err(refusal(
            CliCode::ExpandDigestMismatch,
            name,
            format!(
                "its outputDigest {} is not its documents' ({computed})",
                result.output_digest
            ),
        )
        .with_detail("answered", result.output_digest.clone())
        .with_detail("computed", computed));
    }
    let owners: BTreeMap<String, &Doc> = inputs.iter().map(|d| (d.id(), *d)).collect();
    let mut stacks: BTreeMap<&str, &str> = BTreeMap::new();
    for s in &result.stacks {
        if !valid_stack_name(&s.name) {
            return Err(refusal(
                CliCode::ExpandLabelMissing,
                name,
                format!("{:?} is not a stack's name", s.name),
            ));
        }
        if !owners.contains_key(&s.owner) {
            return Err(refusal(
                CliCode::ExpandLabelMissing,
                name,
                format!(
                    "the stack {} is owned by {}, which is not a document it was sent",
                    s.name, s.owner
                ),
            ));
        }
        if stacks.insert(&s.name, &s.owner).is_some() {
            return Err(refusal(
                CliCode::ExpandLabelMissing,
                name,
                format!("the stack {} is declared twice", s.name),
            ));
        }
    }
    let provider_kinds = |k: &str| providers.iter().any(|p| p.owns(k));
    let mut stack_docs = BTreeMap::new();
    let mut docs = Vec::new();
    let mut problems: Vec<Problem> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (i, value) in result.documents.into_iter().enumerate() {
        let kind = value["kind"].as_str().unwrap_or_default().to_owned();
        let doc_name = value["metadata"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let id = format!("{kind}/{doc_name}");
        let at = format!("{name}:expand#{i}");
        if value["apiVersion"] != API_VERSION {
            return Err(refusal(
                CliCode::ExpandKindNotAllowed,
                name,
                format!("{id} (document {i}) is not an {API_VERSION} document"),
            ));
        }
        if kind == STACK_KIND {
            let Some(owner) = stacks.get(doc_name.as_str()).copied() else {
                return Err(refusal(
                    CliCode::ExpandLabelMissing,
                    name,
                    format!("the Stack document {doc_name} names a stack it did not declare"),
                ));
            };
            // The stack is generated: its Stack document names what it was
            // generated from (the stack's owner), so Agent Control takes
            // only that generator's documents into it.
            let mut value = value;
            let label = labels::generated_by(&value).map(str::to_owned);
            match label {
                None => {
                    let Some(meta) = value["metadata"].as_object_mut() else {
                        return Err(refusal(
                            CliCode::ExpandLabelMissing,
                            name,
                            format!("the Stack document {doc_name} has no metadata mapping"),
                        ));
                    };
                    let set = meta
                        .entry("labels")
                        .or_insert_with(|| Value::Object(serde_json::Map::new()));
                    let Some(set) = set.as_object_mut() else {
                        return Err(refusal(
                            CliCode::ExpandLabelMissing,
                            name,
                            format!(
                                "the Stack document {doc_name}'s metadata.labels is not a mapping"
                            ),
                        ));
                    };
                    set.insert(labels::GENERATED_BY.into(), Value::String(owner.to_owned()));
                }
                Some(label) if !labels::names_generator(&label, owner) => {
                    return Err(refusal(
                        CliCode::ExpandLabelMissing,
                        name,
                        format!(
                            "the Stack document {doc_name} is labelled {} {label:?}, which is not its owner {owner}",
                            labels::GENERATED_BY
                        ),
                    )
                    .with_detail("document", id));
                }
                Some(_) => {}
            }
            if stack_docs.insert(doc_name.clone(), value).is_some() {
                return Err(refusal(
                    CliCode::ExpandLabelMissing,
                    name,
                    format!("two Stack documents of {doc_name}"),
                ));
            }
            continue;
        }
        if provider_kinds(&kind) || !ac.owns(&kind) {
            return Err(refusal(
                CliCode::ExpandKindNotAllowed,
                name,
                format!(
                    "it generated {id}: an expansion generates Agent Control kinds only ({})",
                    ac.kinds
                        .iter()
                        .map(|k| k.kind.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .with_detail("document", id));
        }
        let Some(label) = labels::generated_by(&value) else {
            return Err(refusal(
                CliCode::ExpandLabelMissing,
                name,
                format!("{id} has no {} label", labels::GENERATED_BY),
            )
            .with_detail("document", id));
        };
        let from = owners
            .keys()
            .find(|o| labels::names_generator(label, o))
            .cloned();
        let Some(from) = from else {
            return Err(refusal(
                CliCode::ExpandLabelMissing,
                name,
                format!(
                    "{id} is labelled {} {label:?}, which names no document it was sent",
                    labels::GENERATED_BY
                ),
            )
            .with_detail("document", id));
        };
        let Some(stack) = value["metadata"]["stack"].as_str() else {
            return Err(refusal(
                CliCode::ExpandLabelMissing,
                name,
                format!("{id} names no stack (metadata.stack)"),
            )
            .with_detail("document", id));
        };
        match stacks.get(stack) {
            None => {
                return Err(refusal(
                    CliCode::ExpandLabelMissing,
                    name,
                    format!("{id} is in the stack {stack}, which the expansion did not declare"),
                )
                .with_detail("document", id));
            }
            Some(owner) if *owner != from => {
                return Err(refusal(
                    CliCode::ExpandLabelMissing,
                    name,
                    format!(
                        "{id} is generated by {from} and placed in {stack}, the stack of {owner}"
                    ),
                )
                .with_detail("document", id));
            }
            Some(_) => {}
        }
        let source = owners
            .get(&from)
            .map(|d| d.source.clone())
            .unwrap_or_else(|| Source {
                file: at.clone(),
                index: i,
                dir: ".".into(),
                root: ".".into(),
            });
        let before = problems.len();
        super::load::envelope(
            &value,
            &Source {
                file: at.clone(),
                index: i,
                dir: source.dir.clone(),
                root: source.root.clone(),
            },
            &mut problems,
        );
        if problems.len() > before {
            let p = problems.split_off(before);
            if p.iter().any(|p| p.code == "reserved_label") {
                return Err(refusal(
                    CliCode::ExpandLabelMissing,
                    name,
                    format!("{id}: {}", p[0].message),
                )
                .with_detail("document", id));
            }
            return Err(problems_error(
                CliCode::ProviderContract,
                &format!("the expansion of {name}"),
                p,
            )
            .with_detail("provider", name));
        }
        if let Some(schema) = ac.schemas.get(&kind) {
            for (path, slot) in secret_fields(schema, &value) {
                if slot == SecretSlot::Literal {
                    problems.push(Problem::new(id.clone(), at.clone(), path, "secret_literal", "a secret is written as a value: an expansion names secrets by secretRef only"));
                }
            }
        }
        super::secrets::references(&value, &id, &at, &mut problems);
        let identity = Identity::of(&value);
        if !seen.insert(identity.clone()) {
            return Err(refusal(
                CliCode::GeneratedConflict,
                name,
                format!("it generated {} twice", identity.words()),
            )
            .with_detail("document", identity.key()));
        }
        docs.push(Generated {
            value,
            from,
            source,
        });
    }
    if !problems.is_empty() {
        return Err(problems_error(
            CliCode::InvalidFile,
            &format!("the expansion of {name}"),
            problems,
        )
        .with_detail("provider", name));
    }
    for s in stacks.keys() {
        if !stack_docs.contains_key(*s) {
            return Err(CliError::new(
                CliCode::ProviderContract,
                format!("the expansion of {name} has no Stack document of the stack {s}"),
            )
            .with_detail("provider", name));
        }
    }
    Ok(Expansion {
        provider: name.to_owned(),
        input_digest: request.input_digest.clone(),
        output_digest: result.output_digest,
        stacks: result.stacks,
        stack_docs,
        docs,
        warnings: result.warnings,
    })
}

/// A generated document never has the identity (kind, scope and name: the
/// key the configuration API knows the resource by) of a hand-written one
/// nor of another provider's.
pub fn check_conflicts(hand: &[Doc], expansions: &[Expansion]) -> Result<(), CliError> {
    let mut seen: BTreeMap<Identity, String> =
        hand.iter().map(|d| (d.identity(), d.source.at())).collect();
    for e in expansions {
        for g in &e.docs {
            let identity = Identity::of(&g.value);
            let here = format!(
                "{} (generated by {} from {})",
                g.source.at(),
                e.provider,
                g.from
            );
            if let Some(other) = seen.get(&identity) {
                let words = identity.words();
                return Err(CliError::new(CliCode::GeneratedConflict, format!("{words} is written twice: in {other} and in {here}"))
                    .with_detail("document", identity.key())
                    .with_detail("sources", vec![other.clone(), here])
                    .with_hint("a generated resource is the provider's: remove the hand-written document, or rename one"));
            }
            seen.insert(identity, here);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::provider::expand_request;
    use serde_json::json;
    use std::path::PathBuf;

    fn provider(name: &str, kind: &str) -> Provider {
        Provider {
            name: name.into(),
            description: serde_json::from_value(json!({
                "apiVersion": PROVIDER_API_VERSION, "kind": "ProviderDescription",
                "provider": {"name": name, "version": "1"},
                "kinds": [{"kind": kind, "schema": {"type": "object"}, "expands": true}],
                "endpoints": {"plan": "/p", "apply": "/a", "expand": "/e"}, "service": "x"
            }))
            .unwrap(),
            cached: false,
        }
    }

    fn input(name: &str) -> Doc {
        Doc {
            value: json!({"apiVersion": API_VERSION, "kind": "ServiceTemplate", "metadata": {"name": name}, "spec": {}}),
            source: Source {
                file: "templates.yaml".into(),
                index: 0,
                dir: PathBuf::from("."),
                root: PathBuf::from("."),
            },
        }
    }

    fn system(name: &str, label: Option<&str>, stack: Option<&str>) -> Value {
        let mut labels = serde_json::Map::new();
        if let Some(l) = label {
            labels.insert("ai.brutor/generated-by".into(), json!(l));
        }
        json!({"apiVersion": API_VERSION, "kind": "AISystem",
               "metadata": {"name": name, "labels": labels, "stack": stack}, "spec": {"systemKind": "agent"}})
    }

    fn answer(req: &ExpandRequest, docs: Vec<Value>) -> Value {
        let mut all = vec![
            json!({"apiVersion": API_VERSION, "kind": "Stack", "metadata": {"name": "svc-payments"}, "spec": {"prune": true}}),
        ];
        all.extend(docs);
        json!({"apiVersion": PROVIDER_API_VERSION, "kind": "ExpandResult", "inputDigest": req.input_digest,
               "stacks": [{"name": "svc-payments", "owner": "ServiceTemplate/payments"}],
               "documents": all, "outputDigest": jcs::digest(&Value::Array(all.clone())), "warnings": []})
    }

    fn run(docs: Vec<Value>, tweak: impl FnOnce(&mut Value)) -> Result<Expansion, CliError> {
        let p = provider("example", "ServiceTemplate");
        let i = input("payments");
        let req = expand_request(None, vec![i.value.clone()]);
        let mut a = answer(&req, docs);
        tweak(&mut a);
        check(
            &p,
            &[p.clone(), provider("agents", "Agent")],
            &AgentControl::builtin(),
            &req,
            &[&i],
            a,
        )
    }

    fn code(r: Result<Expansion, CliError>) -> (String, u8) {
        let e = r.unwrap_err();
        (e.code.clone(), e.exit.code())
    }

    #[test]
    fn a_good_expansion_is_kept_with_its_origin() {
        let e = run(
            vec![system(
                "payments",
                Some("ServiceTemplate/payments"),
                Some("svc-payments"),
            )],
            |_| {},
        )
        .unwrap();
        assert_eq!(e.docs.len(), 1);
        assert_eq!(e.docs[0].from, "ServiceTemplate/payments");
        assert_eq!(e.docs[0].source.file, "templates.yaml");
        assert!(e.stack_docs.contains_key("svc-payments"));
        // A version suffix is allowed.
        assert!(
            run(
                vec![system(
                    "p",
                    Some("ServiceTemplate/payments/1.2"),
                    Some("svc-payments")
                )],
                |_| {}
            )
            .is_ok()
        );
    }

    /// An expansion whose Stack document is `stack`.
    fn with_stack(stack: Value) -> Result<Expansion, CliError> {
        let p = provider("example", "ServiceTemplate");
        let i = input("payments");
        let req = expand_request(None, vec![i.value.clone()]);
        let all = vec![
            stack,
            system(
                "payments",
                Some("ServiceTemplate/payments"),
                Some("svc-payments"),
            ),
        ];
        let a = json!({"apiVersion": PROVIDER_API_VERSION, "kind": "ExpandResult", "inputDigest": req.input_digest,
               "stacks": [{"name": "svc-payments", "owner": "ServiceTemplate/payments"}],
               "documents": all, "outputDigest": jcs::digest(&Value::Array(all.clone())), "warnings": []});
        check(
            &p,
            std::slice::from_ref(&p),
            &AgentControl::builtin(),
            &req,
            &[&i],
            a,
        )
    }

    #[test]
    fn a_stack_document_is_labelled_with_what_the_stack_was_generated_from() {
        // Unlabelled: the CLI names the stack's owner, so the stored stack is generated.
        let e = run(
            vec![system(
                "payments",
                Some("ServiceTemplate/payments"),
                Some("svc-payments"),
            )],
            |_| {},
        )
        .unwrap();
        assert_eq!(
            e.stack_docs["svc-payments"]["metadata"]["labels"],
            json!({"ai.brutor/generated-by": "ServiceTemplate/payments"})
        );
        // Its own labels are kept beside it.
        let e = with_stack(json!({"apiVersion": API_VERSION, "kind": "Stack",
            "metadata": {"name": "svc-payments", "labels": {"team": "pay"}}, "spec": {"prune": true}}))
        .unwrap();
        assert_eq!(
            e.stack_docs["svc-payments"]["metadata"]["labels"],
            json!({"team": "pay", "ai.brutor/generated-by": "ServiceTemplate/payments"})
        );
        // Labelled by the provider with its owner (or a part of it): kept as it is.
        let e = with_stack(json!({"apiVersion": API_VERSION, "kind": "Stack",
            "metadata": {"name": "svc-payments", "labels": {"ai.brutor/generated-by": "ServiceTemplate/payments/v2"}},
            "spec": {}}))
        .unwrap();
        assert_eq!(
            e.stack_docs["svc-payments"]["metadata"]["labels"]["ai.brutor/generated-by"],
            "ServiceTemplate/payments/v2"
        );
    }

    #[test]
    fn a_stack_document_labelled_with_another_generator_is_refused() {
        for label in [
            "ServiceTemplate/other",
            "some-tool/1.0",
            "ServiceTemplate/paymentsX",
        ] {
            let r = with_stack(json!({"apiVersion": API_VERSION, "kind": "Stack",
                "metadata": {"name": "svc-payments", "labels": {"ai.brutor/generated-by": label}}, "spec": {}}));
            assert_eq!(code(r), ("expand_label_missing".into(), 7), "{label}");
        }
        let r = with_stack(json!({"apiVersion": API_VERSION, "kind": "Stack",
            "metadata": {"name": "svc-payments", "labels": ["x"]}, "spec": {}}));
        assert_eq!(code(r), ("expand_label_missing".into(), 7));
    }

    #[test]
    fn a_provider_kind_or_an_unknown_kind_is_not_allowed() {
        let mut agent = system("a", Some("ServiceTemplate/payments"), Some("svc-payments"));
        agent["kind"] = json!("Agent");
        assert_eq!(
            code(run(vec![agent], |_| {})),
            ("expand_kind_not_allowed".into(), 7)
        );
        let mut unknown = system("a", Some("ServiceTemplate/payments"), Some("svc-payments"));
        unknown["kind"] = json!("Wormhole");
        assert_eq!(
            code(run(vec![unknown], |_| {})),
            ("expand_kind_not_allowed".into(), 7)
        );
    }

    #[test]
    fn the_label_and_the_stack_are_required() {
        for doc in [
            system("a", None, Some("svc-payments")),
            system("a", Some("ServiceTemplate/other"), Some("svc-payments")),
            system("a", Some("ServiceTemplate/payment"), Some("svc-payments")),
            system("a", Some("ServiceTemplate/payments"), None),
            system("a", Some("ServiceTemplate/payments"), Some("undeclared")),
        ] {
            assert_eq!(
                code(run(vec![doc], |_| {})),
                ("expand_label_missing".into(), 7)
            );
        }
        let mut extra = system("a", Some("ServiceTemplate/payments"), Some("svc-payments"));
        extra["metadata"]["labels"]["ai.brutor/owner"] = json!("me");
        assert_eq!(
            code(run(vec![extra], |_| {})),
            ("expand_label_missing".into(), 7)
        );
    }

    #[test]
    fn a_literal_secret_is_refused() {
        let mut m = system("x", Some("ServiceTemplate/payments"), Some("svc-payments"));
        m["kind"] = json!("MCPServer");
        m["spec"] = json!({"url": "https://mcp.example", "transport": "streamable_http", "authToken": "sk-literal"});
        assert_eq!(code(run(vec![m], |_| {})), ("secret_literal".into(), 2));
    }

    #[test]
    fn digests_must_be_the_requests_and_the_documents() {
        assert_eq!(
            code(run(vec![], |a| a["inputDigest"] =
                json!(jcs::digest(&json!(["other"]))))),
            ("expand_digest_mismatch".into(), 1)
        );
        assert_eq!(
            code(run(vec![], |a| a["outputDigest"] =
                json!(jcs::digest(&json!([]))))),
            ("expand_digest_mismatch".into(), 1)
        );
        assert_eq!(
            code(run(vec![], |a| a["kind"] = json!("Plan"))),
            ("provider_contract".into(), 12)
        );
        assert_eq!(
            code(run(vec![], |a| a["extra"] = json!(1))),
            ("provider_contract".into(), 12)
        );
    }

    #[test]
    fn a_stack_owned_by_a_document_not_sent_is_refused() {
        assert_eq!(
            code(run(vec![], |a| a["stacks"][0]["owner"] =
                json!("ServiceTemplate/other"))),
            ("expand_label_missing".into(), 7)
        );
    }

    #[test]
    fn conflicts_with_hand_written_and_between_providers() {
        let e = run(
            vec![system(
                "payments",
                Some("ServiceTemplate/payments"),
                Some("svc-payments"),
            )],
            |_| {},
        )
        .unwrap();
        let hand = Doc {
            value: system("payments", None, None),
            source: Source {
                file: "systems.yaml".into(),
                index: 2,
                dir: ".".into(),
                root: ".".into(),
            },
        };
        let err = check_conflicts(&[hand], std::slice::from_ref(&e)).unwrap_err();
        assert_eq!(
            (err.code.as_str(), err.exit.code()),
            ("generated_conflict", 6)
        );
        assert!(
            err.message.contains("systems.yaml#2") && err.message.contains("templates.yaml#0"),
            "{}",
            err.message
        );
        let mut other = e.clone();
        other.provider = "agents".into();
        assert_eq!(
            check_conflicts(&[], &[e.clone(), other]).unwrap_err().code,
            "generated_conflict"
        );
        assert!(check_conflicts(&[], &[e]).is_ok());
    }

    fn run_policy(system: &str) -> Value {
        json!({"apiVersion": API_VERSION, "kind": "RunPolicy",
               "metadata": {"name": "limits", "stack": "svc-payments",
                            "labels": {"ai.brutor/generated-by": "ServiceTemplate/payments"}},
               "spec": {"systemRef": {"name": system}, "rule": {}}})
    }

    #[test]
    fn one_name_in_two_scopes_is_accepted_and_twice_in_one_is_a_conflict() {
        let e = run(
            vec![run_policy("payments-staging"), run_policy("payments-prod")],
            |_| {},
        )
        .unwrap();
        assert_eq!(e.docs.len(), 2);
        assert!(check_conflicts(&[], std::slice::from_ref(&e)).is_ok());
        // The same system twice in one expansion.
        let err = run(
            vec![run_policy("payments-prod"), run_policy("payments-prod")],
            |_| {},
        )
        .unwrap_err();
        assert_eq!(
            (err.code.as_str(), err.exit.code()),
            ("generated_conflict", 6)
        );
        assert!(
            err.message.contains("in the AI System payments-prod"),
            "{}",
            err.message
        );
        // Against a hand-written one of the same system: a conflict naming it.
        let mut hand = run_policy("payments-prod");
        hand["metadata"] = json!({"name": "limits"});
        let hand = Doc {
            value: hand,
            source: Source {
                file: "policies.yaml".into(),
                index: 0,
                dir: ".".into(),
                root: ".".into(),
            },
        };
        let err =
            check_conflicts(std::slice::from_ref(&hand), std::slice::from_ref(&e)).unwrap_err();
        assert_eq!(
            (err.code.as_str(), err.exit.code()),
            ("generated_conflict", 6)
        );
        assert!(
            err.message
                .contains("RunPolicy/limits in the AI System payments-prod")
                && err.message.contains("policies.yaml#0"),
            "{}",
            err.message
        );
        assert_eq!(err.details["document"], "RunPolicy/payments-prod/limits");
        // A hand-written one of another system is not.
        let mut other = hand.clone();
        other.value["spec"]["systemRef"]["name"] = json!("payments-dev");
        assert!(check_conflicts(&[other], std::slice::from_ref(&e)).is_ok());
        // Two providers generating the same system's: a conflict.
        let mut second = e.clone();
        second.provider = "agents".into();
        second.docs.truncate(1);
        let err = check_conflicts(&[], &[e, second]).unwrap_err();
        assert_eq!(err.code, "generated_conflict");
        assert!(err.message.contains("payments-staging"), "{}", err.message);
    }
}
