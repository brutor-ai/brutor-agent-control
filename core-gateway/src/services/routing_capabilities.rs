// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A routing group's `required_capabilities`: the capabilities every member
//! must declare.
//!
//! The list is stored on the group (`llm_routing_group.required_capabilities`,
//! a JSON list written by the control plane, which refuses a value outside the
//! closed vocabulary). Each name maps to one flag of the member
//! (`llm_model.supports_*`). The check fails closed: a name this gateway does
//! not know, or a flag the model does not set to true, counts as missing, and
//! a stored value that is not a list of strings makes every member ineligible
//! (and is logged).

use crate::models::db::{LlmModel, LlmRoutingGroup};

/// What `missing_capabilities` answers for a stored value that is not a list
/// of strings: no member can satisfy it.
pub const INVALID_REQUIREMENT: &str = "required_capabilities (not a list of strings)";

/// Whether `model` declares the capability named `name`. `None` for a name
/// outside the vocabulary.
fn declares(model: &LlmModel, name: &str) -> Option<bool> {
    let flag = match name {
        "streaming" => model.supports_streaming,
        "function_calling" => model.supports_function_calling,
        "vision" => model.supports_vision,
        _ => return None,
    };
    Some(flag == Some(true))
}

/// The capabilities the group requires that `model` does not declare, in the
/// order the group lists them. Empty: the model is eligible.
pub fn missing_capabilities<'a>(group: &'a LlmRoutingGroup, model: &LlmModel) -> Vec<&'a str> {
    let required = match group.required_capabilities.as_ref() {
        None | Some(serde_json::Value::Null) => return Vec::new(),
        Some(serde_json::Value::Array(items)) => items,
        Some(_) => {
            tracing::error!(
                group_id = %group.id,
                "routing group required_capabilities is not a list: no member is eligible"
            );
            return vec![INVALID_REQUIREMENT];
        }
    };
    let mut missing = Vec::new();
    for item in required {
        match item.as_str() {
            Some(name) => {
                if declares(model, name) != Some(true) {
                    missing.push(name);
                }
            }
            None => {
                tracing::error!(
                    group_id = %group.id,
                    "routing group required_capabilities holds a non-string entry: no member is eligible"
                );
                missing.push(INVALID_REQUIREMENT);
            }
        }
    }
    missing
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn group(required: Option<serde_json::Value>) -> LlmRoutingGroup {
        LlmRoutingGroup {
            id: "rg-1".into(),
            tenant_id: "t-1".into(),
            name: "g".into(),
            required_capabilities: required,
            ..Default::default()
        }
    }

    fn model(streaming: Option<bool>, functions: Option<bool>, vision: Option<bool>) -> LlmModel {
        LlmModel {
            supports_streaming: streaming,
            supports_function_calling: functions,
            supports_vision: vision,
            ..Default::default()
        }
    }

    #[test]
    fn no_requirement_means_every_model_is_eligible() {
        let m = model(None, None, None);
        assert!(missing_capabilities(&group(None), &m).is_empty());
        assert!(missing_capabilities(&group(Some(json!(null))), &m).is_empty());
        assert!(missing_capabilities(&group(Some(json!([]))), &m).is_empty());
    }

    #[test]
    fn a_model_that_declares_every_listed_capability_is_eligible() {
        let g = group(Some(json!(["streaming", "function_calling", "vision"])));
        assert!(missing_capabilities(&g, &model(Some(true), Some(true), Some(true))).is_empty());
    }

    #[test]
    fn the_missing_ones_are_named_in_the_groups_order() {
        let g = group(Some(json!(["vision", "streaming", "function_calling"])));
        let m = model(Some(true), Some(false), Some(false));
        assert_eq!(
            missing_capabilities(&g, &m),
            vec!["vision", "function_calling"]
        );
    }

    #[test]
    fn an_unset_flag_is_not_a_declared_capability() {
        let g = group(Some(json!(["streaming"])));
        assert_eq!(
            missing_capabilities(&g, &model(None, Some(true), Some(true))),
            vec!["streaming"]
        );
    }

    #[test]
    fn an_unlisted_capability_is_not_asked_for() {
        let g = group(Some(json!(["vision"])));
        assert!(missing_capabilities(&g, &model(Some(false), Some(false), Some(true))).is_empty());
    }

    #[test]
    fn an_unknown_entry_fails_closed() {
        let g = group(Some(json!(["telepathy"])));
        let m = model(Some(true), Some(true), Some(true));
        assert_eq!(missing_capabilities(&g, &m), vec!["telepathy"]);
    }

    #[test]
    fn a_value_that_is_not_a_list_makes_every_member_ineligible() {
        let m = model(Some(true), Some(true), Some(true));
        for bad in [
            json!("vision"),
            json!({"vision": true}),
            json!(7),
            json!(true),
        ] {
            assert_eq!(
                missing_capabilities(&group(Some(bad)), &m),
                vec![INVALID_REQUIREMENT]
            );
        }
    }

    #[test]
    fn a_non_string_entry_makes_every_member_ineligible() {
        let g = group(Some(json!(["streaming", 3])));
        let m = model(Some(true), Some(true), Some(true));
        assert_eq!(missing_capabilities(&g, &m), vec![INVALID_REQUIREMENT]);
    }
}
