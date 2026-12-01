// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The federation links (`services::federation_link`, `end_user_idp_links`):
//! a person links several identity providers, one subject each; one person
//! per subject; never moved or replaced silently; removable one by one.

use sqlx::PgPool;

use brutor_gateway_core::services::federation_link::{self as fl, Linked, LinkedBy, Refused};
use brutor_gateway_core::services::mcp_access_token::{self as mat, Federation};

use crate::common;

const T: &str = "t-link";
const OTHER_T: &str = "t-link-other";
const IDP: &str = "idp-link";
const IDP_2: &str = "idp-link-2";
const ALICE: i32 = 7101;
const BOB: i32 = 7102;

async fn world(pool: &PgPool) {
    common::seed_tenant(pool, T).await;
    common::seed_tenant(pool, OTHER_T).await;
    common::seed_idp_with_issuer(pool, IDP, T, "https://idp-link.test", None, None).await;
    common::seed_idp_with_issuer(pool, IDP_2, T, "https://idp-link-2.test", None, None).await;
    common::seed_end_user(pool, ALICE, T).await;
    common::seed_end_user(pool, BOB, T).await;
}

async fn federated_by(pool: &PgPool, idp: &str, subject: &str) -> Federation {
    mat::federated_user(pool, T, idp, subject).await.unwrap()
}

async fn federated(pool: &PgPool, subject: &str) -> Federation {
    federated_by(pool, IDP, subject).await
}

async fn person_of(pool: &PgPool, idp: &str, subject: &str) -> Option<i32> {
    match federated_by(pool, idp, subject).await {
        Federation::User(u) => Some(u.id),
        _ => None,
    }
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn a_new_link_names_the_person_and_linking_again_changes_nothing(pool: PgPool) {
    world(&pool).await;
    assert_eq!(federated(&pool, "sub-a").await, Federation::Unmapped);
    assert_eq!(
        fl::link(&pool, T, ALICE, IDP, "sub-a").await.unwrap(),
        Ok(Linked::New)
    );
    assert_eq!(person_of(&pool, IDP, "sub-a").await, Some(ALICE));
    let [link] = fl::links(&pool, T, ALICE)
        .await
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        (link.idp_server_id.as_str(), link.idp_subject.as_str()),
        (IDP, "sub-a")
    );
    assert_eq!(link.linked_by, LinkedBy::Person);
    assert_eq!(link.linked_by_admin, None);
    assert!(!link.id.is_empty());
    assert_eq!(
        fl::link(&pool, T, ALICE, IDP, "sub-a").await.unwrap(),
        Ok(Linked::Already)
    );
    let [again] = fl::links(&pool, T, ALICE)
        .await
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(again, link, "an existing link is not rewritten");
}

/// A subject linked to one person is refused for another, even an inactive
/// one's; the other person gets no link.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_subject_linked_to_another_person_is_refused(pool: PgPool) {
    world(&pool).await;
    fl::link(&pool, T, ALICE, IDP, "sub-a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fl::link(&pool, T, BOB, IDP, "sub-a").await.unwrap(),
        Err(Refused::SubjectTaken)
    );
    assert!(fl::links(&pool, T, BOB).await.unwrap().is_empty());
    sqlx::query("UPDATE end_users SET is_active = false WHERE id = $1")
        .bind(ALICE)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        fl::link(&pool, T, BOB, IDP, "sub-a").await.unwrap(),
        Err(Refused::SubjectTaken),
        "an inactive person's link is still theirs"
    );
    // The same subject string of another identity provider is another person.
    assert_eq!(
        fl::link(&pool, T, BOB, IDP_2, "sub-a").await.unwrap(),
        Ok(Linked::New)
    );
}

/// A person links several identity providers, each with its own subject,
/// and each one's token maps to them.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_person_links_several_identity_providers(pool: PgPool) {
    world(&pool).await;
    for (idp, sub) in [(IDP, "sub-a"), (IDP_2, "sub-b")] {
        assert_eq!(
            fl::link(&pool, T, ALICE, idp, sub).await.unwrap(),
            Ok(Linked::New),
            "{idp}"
        );
    }
    assert_eq!(person_of(&pool, IDP, "sub-a").await, Some(ALICE));
    assert_eq!(person_of(&pool, IDP_2, "sub-b").await, Some(ALICE));
    assert_eq!(person_of(&pool, IDP, "sub-b").await, None, "never crossed");
    let mut providers: Vec<String> = fl::links(&pool, T, ALICE)
        .await
        .unwrap()
        .into_iter()
        .map(|l| l.idp_server_id)
        .collect();
    providers.sort();
    assert_eq!(providers, vec![IDP.to_string(), IDP_2.to_string()]);
}

/// A person who has a link to a provider is never relinked to another subject
/// of it: they remove that link first. Their links to other providers stay.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_second_subject_of_one_provider_waits_for_the_first_to_be_removed(pool: PgPool) {
    world(&pool).await;
    fl::link(&pool, T, ALICE, IDP, "sub-a")
        .await
        .unwrap()
        .unwrap();
    fl::link(&pool, T, ALICE, IDP_2, "sub-z")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fl::link(&pool, T, ALICE, IDP, "sub-other").await.unwrap(),
        Err(Refused::PersonLinkedElsewhere {
            idp_server_id: IDP.into()
        })
    );
    let first = fl::links(&pool, T, ALICE)
        .await
        .unwrap()
        .into_iter()
        .find(|l| l.idp_server_id == IDP)
        .unwrap();
    let removed = fl::unlink(&pool, T, ALICE, &first.id)
        .await
        .unwrap()
        .expect("removed");
    assert_eq!(removed, first);
    assert_eq!(federated(&pool, "sub-a").await, Federation::Unmapped);
    assert_eq!(person_of(&pool, IDP_2, "sub-z").await, Some(ALICE), "kept");
    assert_eq!(fl::unlink(&pool, T, ALICE, &first.id).await.unwrap(), None);
    assert_eq!(
        fl::link(&pool, T, ALICE, IDP, "sub-other").await.unwrap(),
        Ok(Linked::New)
    );
}

/// The tenant and the person bound every operation: a person of another
/// tenant is no person here, and a link is read and removed only through
/// its own person.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_link_is_read_and_removed_only_through_its_own_person(pool: PgPool) {
    world(&pool).await;
    common::seed_end_user(&pool, 7201, OTHER_T).await;
    assert_eq!(
        fl::link(&pool, T, 7201, IDP, "sub-x").await.unwrap(),
        Err(Refused::NoPerson)
    );
    fl::link(&pool, T, ALICE, IDP, "sub-a")
        .await
        .unwrap()
        .unwrap();
    let [link] = fl::links(&pool, T, ALICE)
        .await
        .unwrap()
        .try_into()
        .unwrap();
    assert!(fl::links(&pool, OTHER_T, ALICE).await.unwrap().is_empty());
    assert_eq!(
        fl::unlink(&pool, OTHER_T, ALICE, &link.id).await.unwrap(),
        None
    );
    assert_eq!(fl::unlink(&pool, T, BOB, &link.id).await.unwrap(), None);
    assert_eq!(fl::links(&pool, T, ALICE).await.unwrap(), vec![link]);
}

#[sqlx::test(migrations = "./tests/migrations")]
async fn an_empty_or_overlong_subject_is_not_linked(pool: PgPool) {
    world(&pool).await;
    for sub in [
        String::new(),
        "   ".to_string(),
        "s".repeat(fl::MAX_SUBJECT_CHARS + 1),
    ] {
        assert_eq!(
            fl::link(&pool, T, ALICE, IDP, &sub).await.unwrap(),
            Err(Refused::SubjectUnstorable)
        );
    }
    assert_eq!(
        fl::link(&pool, T, ALICE, IDP, &"s".repeat(fl::MAX_SUBJECT_CHARS))
            .await
            .unwrap(),
        Ok(Linked::New)
    );
}

/// A provider deleted between reading it and linking: no link, a refusal.
#[sqlx::test(migrations = "./tests/migrations")]
async fn a_provider_that_is_gone_is_not_linked(pool: PgPool) {
    world(&pool).await;
    assert_eq!(
        fl::link(&pool, T, ALICE, "idp-gone", "sub-a")
            .await
            .unwrap(),
        Err(Refused::NoProvider)
    );
    assert!(fl::links(&pool, T, ALICE).await.unwrap().is_empty());
}

/// Many people linking one subject at once: exactly one wins, the database's
/// unique key deciding, and the others are refused, not failed.
#[sqlx::test(migrations = "./tests/migrations")]
async fn people_racing_for_one_subject_get_one_link(pool: PgPool) {
    world(&pool).await;
    let people: Vec<i32> = (0..8).map(|i| 7300 + i).collect();
    for p in &people {
        common::seed_end_user(&pool, *p, T).await;
    }
    let attempts = people.iter().map(|p| {
        let pool = pool.clone();
        let p = *p;
        async move { fl::link(&pool, T, p, IDP, "sub-race").await }
    });
    let outcomes = futures::future::join_all(attempts).await;
    let won = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(Ok(Linked::New))))
        .count();
    let refused = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(Err(Refused::SubjectTaken))))
        .count();
    assert_eq!((won, refused), (1, people.len() - 1), "{outcomes:?}");
    let holders: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM end_user_idp_links WHERE idp_subject = 'sub-race'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(holders, 1);
}

/// One person racing to link two subjects of one provider: one link.
#[sqlx::test(migrations = "./tests/migrations")]
async fn one_person_racing_two_subjects_of_one_provider_gets_one_link(pool: PgPool) {
    world(&pool).await;
    let attempts = (0..8).map(|i| {
        let pool = pool.clone();
        async move { fl::link(&pool, T, ALICE, IDP, &format!("sub-{i}")).await }
    });
    let outcomes = futures::future::join_all(attempts).await;
    let won = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(Ok(Linked::New))))
        .count();
    assert_eq!(won, 1, "{outcomes:?}");
    assert!(
        outcomes.iter().all(|o| matches!(
            o,
            Ok(Ok(Linked::New)) | Ok(Err(Refused::PersonLinkedElsewhere { .. }))
        )),
        "{outcomes:?}"
    );
    assert_eq!(fl::links(&pool, T, ALICE).await.unwrap().len(), 1);
}

/// The database itself holds one person per subject and never links across
/// tenants: a writer that goes around the service cannot do either.
#[sqlx::test(migrations = "./tests/migrations")]
async fn the_schema_holds_one_person_per_subject_within_one_tenant(pool: PgPool) {
    world(&pool).await;
    common::seed_idp_with_issuer(&pool, "idp-other-t", OTHER_T, "https://o.test", None, None).await;
    common::seed_idp_link(&pool, T, ALICE, IDP, "sub-a").await;
    let insert = |tenant: &'static str, person: i32, idp: &'static str| {
        sqlx::query(
            "INSERT INTO end_user_idp_links \
             (id, tenant_id, end_user_id, idp_server_id, idp_subject, linked_by) \
             VALUES (gen_random_uuid()::text, $1, $2, $3, 'sub-a', 'person')",
        )
        .bind(tenant)
        .bind(person)
        .bind(idp)
    };
    for (tenant, person, idp, constraint) in [
        (T, BOB, IDP, "uq_end_user_idp_links_tenant_idp_subject"),
        (T, BOB, "idp-other-t", "fk_end_user_idp_links_idp"),
    ] {
        let err = insert(tenant, person, idp)
            .execute(&pool)
            .await
            .expect_err(constraint);
        assert_eq!(
            err.as_database_error().and_then(|e| e.constraint()),
            Some(constraint)
        );
    }
}

/// An administrator's link (made in the Admin Console) is a link like the
/// person's: the token maps, and the person sees who made it.
#[sqlx::test(migrations = "./tests/migrations")]
async fn an_administrators_link_maps_the_subject_and_says_who_made_it(pool: PgPool) {
    world(&pool).await;
    sqlx::query(
        "INSERT INTO end_user_idp_links \
         (id, tenant_id, end_user_id, idp_server_id, idp_subject, linked_by, linked_by_admin) \
         VALUES (gen_random_uuid()::text, $1, $2, $3, 'sub-admin', 'administrator', 'admin')",
    )
    .bind(T)
    .bind(ALICE)
    .bind(IDP)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(person_of(&pool, IDP, "sub-admin").await, Some(ALICE));
    let [link] = fl::links(&pool, T, ALICE)
        .await
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(link.linked_by, LinkedBy::Administrator);
    assert_eq!(link.linked_by_admin.as_deref(), Some("admin"));
    // Linking the same subject from the Portal changes nothing.
    assert_eq!(
        fl::link(&pool, T, ALICE, IDP, "sub-admin").await.unwrap(),
        Ok(Linked::Already)
    );
}

/// Deleting the provider ends its links.
#[sqlx::test(migrations = "./tests/migrations")]
async fn deleting_the_provider_ends_its_links(pool: PgPool) {
    world(&pool).await;
    fl::link(&pool, T, ALICE, IDP, "sub-a")
        .await
        .unwrap()
        .unwrap();
    sqlx::query("DELETE FROM idp_servers WHERE id = $1")
        .bind(IDP)
        .execute(&pool)
        .await
        .unwrap();
    assert!(fl::links(&pool, T, ALICE).await.unwrap().is_empty());
}
