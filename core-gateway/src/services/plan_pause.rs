// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Groups that a tenant's plan holds back
//!
//! `resource_groups.paused_by_plan` marks an AI System that is held back
//! because the tenant's plan has fewer than the tenant. Nothing may act in a
//! marked group **or in any group below it**, whatever its own switch says.
//! The mark is the Enterprise Edition's, written with the plan: no tenant has
//! one elsewhere, and everything here then finds an empty index.
//!
//! Who asks, and where:
//!
//! * a caller bound to one group (a key, an agent): the tenant gate, last in
//!   authentication (`tenant_gate::judge_caller`), which knows the tenant's
//!   held groups without a read of its own;
//! * a person, who may act in one of several groups: the statement that
//!   weighs the memberships (`usage::user_groups_ordered`) leaves held ones
//!   out, as it leaves out groups that are switched off;
//! * a call to a service another AI System runs: `accepted_callers`;
//! * work that waits: the statement that claims it ([`held_sql`]).

/// The query of the ids of the held groups: the marked ones and all below
/// them. `of_tenant` is a constant text for one tenant (`$2`); `None` for the
/// whole installation. `UNION`, not `UNION ALL`: a cycle in the tree ends.
pub fn held_groups_sql(of_tenant: Option<&'static str>) -> String {
    let (marked, below) = match of_tenant {
        Some(tenant) => (
            format!(" AND m.tenant_id = {tenant}"),
            format!(" WHERE b.tenant_id = {tenant}"),
        ),
        None => (String::new(), String::new()),
    };
    format!(
        "WITH RECURSIVE held_groups(id) AS ( \
             SELECT m.id FROM resource_groups m WHERE m.paused_by_plan{marked} \
             UNION \
             SELECT b.id FROM resource_groups b JOIN held_groups h ON b.parent_group_id = h.id{below} \
         ) SELECT id FROM held_groups"
    )
}

/// The condition that the group in `column` is held. False for no group.
/// Constant text: both are the caller's own.
pub fn held_sql(column: &'static str, of_tenant: Option<&'static str>) -> String {
    format!(
        "COALESCE({column} IN ({}), false)",
        held_groups_sql(of_tenant)
    )
}

/// Whether the group is held now. Read from the database each time: for a
/// worker, right before it sends.
pub async fn is_held(
    db: &sqlx::PgPool,
    tenant_id: &str,
    group_id: Option<&str>,
) -> Result<bool, sqlx::Error> {
    // The text is built from constants only; the ids are bound.
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {}",
        held_sql("$1::text", Some("$2"))
    )))
    .bind(group_id)
    .bind(tenant_id)
    .fetch_one(db)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tenants_groups_are_looked_for_below_its_own_only() {
        let one = held_groups_sql(Some("$2"));
        assert_eq!(one.matches("tenant_id = $2").count(), 2, "{one}");
        assert!(!held_groups_sql(None).contains("tenant_id"));
    }
}
