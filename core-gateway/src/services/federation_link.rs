// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Federation links
//!
//! Which person of the gateway a subject of an identity provider is: the rows
//! of `end_user_idp_links`. An MCP access token of the gateway's OAuth facade
//! names an identity provider and a subject; it is a person's credential only
//! through one of these links (`services::auth`,
//! `services::mcp_access_token::federated_user`).
//!
//! - **Made** by a person signed in to the Portal who connects a per-user
//!   OAuth MCP server: the authorization response's issuer was checked and
//!   the subject read from the provider with the code's own token, so the
//!   link is a proved fact, never a claim of the client
//!   ([`crate::routes::oauth::connect_for_person`]). An administrator makes
//!   one in the Admin Console (the control plane writes it; on a Community
//!   gateway, which has no Portal, that is the way in).
//! - **Several per person**, one per identity provider: a second, different
//!   subject of a provider the person is linked to is refused (they remove
//!   that link first), so a link is never moved or replaced silently.
//! - **One person per subject**: the unique key
//!   `uq_end_user_idp_links_tenant_idp_subject`.
//! - **Within one tenant**: both foreign keys carry the tenant.
//! - **Removed** one by one by the person (Portal) or an administrator
//!   (console and control API). The next call with a token for that subject
//!   is refused.
//! - **Audited**: every link, refused link and removal is an audit row.

use serde::Serialize;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::models::auth::AuthContext;
use crate::services::{SharedState, proxy_logger};

/// The longest subject a link stores (`end_user_idp_links.idp_subject`).
pub const MAX_SUBJECT_CHARS: usize = 500;

/// The unique key that holds one person per subject.
const ONE_PERSON_PER_SUBJECT: &str = "uq_end_user_idp_links_tenant_idp_subject";
/// The unique key that holds one subject per person and provider.
const ONE_SUBJECT_PER_PROVIDER: &str = "uq_end_user_idp_links_person_idp";
/// The foreign key to the identity provider (tenant-scoped).
const PROVIDER_KEY: &str = "fk_end_user_idp_links_idp";

/// Who made a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkedBy {
    /// The person, connecting an MCP server in the Portal.
    Person,
    /// An administrator, in the Admin Console.
    Administrator,
}

impl LinkedBy {
    /// The column's value; anything else (the schema's check admits these
    /// two only) is a decode error, never a guess.
    fn parse(s: &str) -> Option<Self> {
        match s {
            "person" => Some(LinkedBy::Person),
            "administrator" => Some(LinkedBy::Administrator),
            _ => None,
        }
    }
}

/// One federation link of a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Link {
    pub id: String,
    pub idp_server_id: String,
    pub idp_subject: String,
    pub linked_at: brutor_time::UtcDateTime,
    pub linked_by: LinkedBy,
    /// The administrator who made it, when one did.
    pub linked_by_admin: Option<String>,
}

type LinkRow = (
    String,
    String,
    String,
    brutor_time::UtcDateTime,
    String,
    Option<String>,
);

const LINK_COLUMNS: &str = "id, idp_server_id, idp_subject, linked_at, linked_by, linked_by_admin";

fn from_row(
    (id, idp_server_id, idp_subject, linked_at, linked_by, linked_by_admin): LinkRow,
) -> Result<Link, sqlx::Error> {
    let linked_by = LinkedBy::parse(&linked_by).ok_or_else(|| {
        sqlx::Error::Decode(format!("end_user_idp_links.linked_by {linked_by:?}").into())
    })?;
    Ok(Link {
        id,
        idp_server_id,
        idp_subject,
        linked_at,
        linked_by,
        linked_by_admin,
    })
}

/// What linking did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Linked {
    /// The link was made now.
    New,
    /// The person already had exactly this link.
    Already,
}

/// Why a link was refused. Nothing was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The subject is linked to another person of the tenant.
    SubjectTaken,
    /// The person is linked to another subject of this identity provider:
    /// they remove that link first.
    PersonLinkedElsewhere { idp_server_id: String },
    /// No such person in the tenant.
    NoPerson,
    /// No such identity provider in the tenant (it was deleted meanwhile).
    NoProvider,
    /// The subject is blank or longer than [`MAX_SUBJECT_CHARS`].
    SubjectUnstorable,
}

impl Refused {
    /// The refusal's code, as the answer and the audit row carry it.
    pub fn code(&self) -> &'static str {
        match self {
            Refused::SubjectTaken => "federation_link_subject_taken",
            Refused::PersonLinkedElsewhere { .. } => "federation_link_exists",
            Refused::NoPerson => "federation_link_no_person",
            Refused::NoProvider => "federation_link_no_provider",
            Refused::SubjectUnstorable => "federation_link_subject_unstorable",
        }
    }

    /// The sentence the person is answered.
    pub fn message(&self) -> String {
        match self {
            Refused::SubjectTaken => "This sign-in of the identity provider is already linked to \
                another account of this gateway. Sign in to the provider as yourself, or ask an \
                administrator to remove the other account's link."
                .into(),
            Refused::PersonLinkedElsewhere { idp_server_id } => format!(
                "Your account is already linked to another sign-in of this identity provider \
                 ('{idp_server_id}'). Remove that link in the Portal first, then connect again."
            ),
            Refused::NoPerson => "No account of this gateway to link the sign-in to.".into(),
            Refused::NoProvider => "The identity provider no longer exists.".into(),
            Refused::SubjectUnstorable => {
                "The identity provider's subject for this sign-in cannot be linked.".into()
            }
        }
    }
}

/// Link `subject` of identity provider `idp_server_id` to end user
/// `end_user_id` of `tenant_id`, as the person's own link. The person's row
/// is locked for the decision; the unique keys decide a race.
pub async fn link(
    db: &PgPool,
    tenant_id: &str,
    end_user_id: i32,
    idp_server_id: &str,
    subject: &str,
) -> Result<Result<Linked, Refused>, sqlx::Error> {
    if subject.trim().is_empty() || subject.chars().count() > MAX_SUBJECT_CHARS {
        return Ok(Err(Refused::SubjectUnstorable));
    }
    let mut tx = db.begin().await?;
    let person: Option<i32> =
        sqlx::query_scalar("SELECT id FROM end_users WHERE id = $1 AND tenant_id = $2 FOR UPDATE")
            .bind(end_user_id)
            .bind(tenant_id)
            .fetch_optional(&mut *tx)
            .await?;
    if person.is_none() {
        return Ok(Err(Refused::NoPerson));
    }
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT idp_subject FROM end_user_idp_links \
          WHERE end_user_id = $1 AND tenant_id = $2 AND idp_server_id = $3",
    )
    .bind(end_user_id)
    .bind(tenant_id)
    .bind(idp_server_id)
    .fetch_optional(&mut *tx)
    .await?;
    match existing {
        Some(sub) if sub == subject => return Ok(Ok(Linked::Already)),
        Some(_) => {
            return Ok(Err(Refused::PersonLinkedElsewhere {
                idp_server_id: idp_server_id.to_string(),
            }));
        }
        None => {}
    }
    let written = sqlx::query(
        "INSERT INTO end_user_idp_links \
         (id, tenant_id, end_user_id, idp_server_id, idp_subject, linked_by) \
         VALUES ($1, $2, $3, $4, $5, 'person')",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(tenant_id)
    .bind(end_user_id)
    .bind(idp_server_id)
    .bind(subject)
    .execute(&mut *tx)
    .await;
    match written {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) => {
            let refusal = match e.constraint() {
                Some(ONE_PERSON_PER_SUBJECT) => Refused::SubjectTaken,
                Some(ONE_SUBJECT_PER_PROVIDER) => Refused::PersonLinkedElsewhere {
                    idp_server_id: idp_server_id.to_string(),
                },
                Some(PROVIDER_KEY) => Refused::NoProvider,
                _ => return Err(sqlx::Error::Database(e)),
            };
            return Ok(Err(refusal));
        }
        Err(e) => return Err(e),
    }
    tx.commit().await?;
    Ok(Ok(Linked::New))
}

/// The federation links of end user `end_user_id` of `tenant_id`, oldest
/// first.
pub async fn links(
    db: &PgPool,
    tenant_id: &str,
    end_user_id: i32,
) -> Result<Vec<Link>, sqlx::Error> {
    // The text is built from constants only; every value is bound.
    let rows: Vec<LinkRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {LINK_COLUMNS} FROM end_user_idp_links \
          WHERE end_user_id = $1 AND tenant_id = $2 ORDER BY linked_at, id"
    )))
    .bind(end_user_id)
    .bind(tenant_id)
    .fetch_all(db)
    .await?;
    rows.into_iter().map(from_row).collect()
}

/// Remove link `link_id` of end user `end_user_id` of `tenant_id`. Answers
/// the link removed, `None` when the person has no such link.
pub async fn unlink(
    db: &PgPool,
    tenant_id: &str,
    end_user_id: i32,
    link_id: &str,
) -> Result<Option<Link>, sqlx::Error> {
    // The text is built from constants only; every value is bound.
    let row: Option<LinkRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "DELETE FROM end_user_idp_links \
          WHERE id = $1 AND end_user_id = $2 AND tenant_id = $3 \
         RETURNING {LINK_COLUMNS}"
    )))
    .bind(link_id)
    .bind(end_user_id)
    .bind(tenant_id)
    .fetch_optional(db)
    .await?;
    row.map(from_row).transpose()
}

/// What an audit row of the link records.
pub enum AuditEvent<'a> {
    Linked {
        idp_server_id: &'a str,
        subject: &'a str,
    },
    Refused {
        idp_server_id: &'a str,
        subject: &'a str,
        refusal: &'a Refused,
    },
    Unlinked {
        link: &'a Link,
    },
}

impl AuditEvent<'_> {
    fn metadata(&self, actor: &str) -> Value {
        let body = match self {
            AuditEvent::Linked {
                idp_server_id,
                subject,
            } => json!({"action": "linked", "idp_server_id": idp_server_id,
                        "idp_subject": subject}),
            AuditEvent::Refused {
                idp_server_id,
                subject,
                refusal,
            } => json!({"action": "refused", "idp_server_id": idp_server_id,
                        "idp_subject": subject, "reason": refusal.code()}),
            AuditEvent::Unlinked { link } => json!({"action": "unlinked", "link_id": link.id,
                "idp_server_id": link.idp_server_id, "idp_subject": link.idp_subject,
                "linked_by": link.linked_by}),
        };
        json!({"federation_link": body, "actor": actor})
    }

    fn succeeded(&self) -> bool {
        !matches!(self, AuditEvent::Refused { .. })
    }
}

/// Write the audit row of `event`, made by the person `auth_ctx` names
/// (`actor`: `person`) on `endpoint`, with `status` as answered.
pub fn audit(
    state: &SharedState,
    auth_ctx: &AuthContext,
    endpoint: &str,
    method: &str,
    status: u16,
    correlation_id: &str,
    event: &AuditEvent<'_>,
) {
    let success = event.succeeded();
    let error = match event {
        AuditEvent::Refused { refusal, .. } => Some(refusal.code()),
        _ => None,
    };
    let mut log = proxy_logger::build_proxy_log(
        crate::constants::proxy::PORTAL,
        auth_ctx,
        method,
        endpoint,
        None,
        None,
        status,
        0.0,
        success,
        error,
        correlation_id,
    );
    log.custom_metadata = Some(event.metadata("person"));
    state
        .background_writer
        .write_proxy_log(state.db.clone(), log);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_has_its_own_code_and_a_sentence_that_says_what_to_do() {
        let all = [
            Refused::SubjectTaken,
            Refused::PersonLinkedElsewhere {
                idp_server_id: "idp-1".into(),
            },
            Refused::NoPerson,
            Refused::NoProvider,
            Refused::SubjectUnstorable,
        ];
        let codes: std::collections::HashSet<_> = all.iter().map(Refused::code).collect();
        assert_eq!(codes.len(), all.len());
        assert!(all[1].message().contains("Remove that link in the Portal"));
        assert!(all[1].message().contains("idp-1"));
    }

    #[test]
    fn the_audit_row_names_the_action_and_never_a_token() {
        let link = Link {
            id: "l-1".into(),
            idp_server_id: "idp-1".into(),
            idp_subject: "sub-1".into(),
            linked_at: brutor_time::UtcDateTime::now(),
            linked_by: LinkedBy::Person,
            linked_by_admin: None,
        };
        let m = AuditEvent::Unlinked { link: &link }.metadata("person");
        assert_eq!(m["federation_link"]["action"], "unlinked");
        assert_eq!(m["federation_link"]["idp_subject"], "sub-1");
        assert_eq!(m["federation_link"]["link_id"], "l-1");
        assert_eq!(m["federation_link"]["linked_by"], "person");
        let refused = Refused::SubjectTaken;
        let ev = AuditEvent::Refused {
            idp_server_id: "idp-1",
            subject: "sub-1",
            refusal: &refused,
        };
        assert!(!ev.succeeded());
        assert_eq!(
            ev.metadata("person")["federation_link"]["reason"],
            "federation_link_subject_taken"
        );
    }
}
