// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The gateway's encryption service on the installation keyring: what it
//! writes, what it reads, and what it refuses.

use brutor_gateway_core::services::encryption::{EncryptionService, Row, has_ciphertext_shape};
use brutor_keyring::{LocalBackend, envelope};

const MASTER: &str = "keyring-at-rest-test-master-secret-0123456789";

/// The row these values are stored in.
const ROW: Row<'static> = Row {
    table: "mcp_servers",
    column: "auth_token",
    key: "ms-1",
    tenant: Some("default"),
    path: None,
};

/// A Fernet token as the Control Plane wrote it before it sealed with the
/// keyring. Nothing reads that format now.
const RETIRED_FERNET_TOKEN: &str = "gAAAAABoI4igAAECAwQFBgcICQoLDA0OD-XtbwAwYWUpm_-bWWE0K_LWoFGuUqSsjh325SibmFl_DVFvYFU9as-NPHvGHlKFnOFgT7phm3LecGZ73qxwBs8wMzaJF84NZONw53rsS8OHBR-MHrmxCYSxJat0PXl2qA";

#[test]
fn what_the_gateway_seals_is_a_keyring_envelope_that_names_its_key_id() {
    let svc = EncryptionService::new(MASTER);
    let sealed = svc.encrypt_row(ROW, "sk-made-up").unwrap();
    let header = envelope::header(&sealed).expect("a bk1 envelope");
    let boot = LocalBackend::new(MASTER.as_bytes())
        .unwrap()
        .bootstrap_version()
        .unwrap();
    assert_eq!(header.kid, boot.kid);
    assert_eq!(svc.decrypt_row(ROW, &sealed).unwrap(), "sk-made-up");
    // The envelope authenticates the row's context and stores none of it.
    let ring =
        brutor_keyring::Keyring::bootstrap(&LocalBackend::new(MASTER.as_bytes()).unwrap()).unwrap();
    let context = brutor_keyring::row_context("mcp_servers", "auth_token", "ms-1", Some("default"));
    assert_eq!(context, ROW.context());
    assert_eq!(
        envelope::open(&ring, brutor_keyring::Purpose::AtRest, &context, &sealed)
            .unwrap()
            .as_slice(),
        b"sk-made-up"
    );
    assert!(!sealed.contains("mcp_servers"));
}

#[test]
fn a_keyring_envelope_has_the_shape_of_ciphertext() {
    let ring =
        brutor_keyring::Keyring::bootstrap(&LocalBackend::new(MASTER.as_bytes()).unwrap()).unwrap();
    let sealed = envelope::seal(&ring, brutor_keyring::Purpose::AtRest, b"", b"x", 0).unwrap();
    assert!(has_ciphertext_shape(&sealed));
}

#[test]
fn an_envelope_of_another_installation_never_decrypts() {
    let theirs = EncryptionService::new("another-installations-master-secret-0123456")
        .encrypt_row(ROW, "x")
        .unwrap();
    assert!(
        EncryptionService::new(MASTER)
            .decrypt_row(ROW, &theirs)
            .is_err()
    );
}

#[test]
fn a_value_of_the_retired_fernet_format_is_ciphertext_and_never_decrypts() {
    // The master secret it was made under, as the vector was made.
    let svc = EncryptionService::new("test-fernet-interop-vector-do-not-rotate");
    assert!(has_ciphertext_shape(RETIRED_FERNET_TOKEN));
    let err = svc.decrypt_row(ROW, RETIRED_FERNET_TOKEN).unwrap_err();
    assert!(err.to_string().contains("retired format"), "{err}");
    assert_eq!(EncryptionService::key_id(RETIRED_FERNET_TOKEN), None);
}
