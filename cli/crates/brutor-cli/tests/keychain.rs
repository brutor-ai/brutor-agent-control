// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The OS keychain itself, on the platform the test runs on.
//!
//! `BRUTOR_TEST_KEYCHAIN` says what this host has:
//!   `required`     a keychain (macOS, Windows, a Linux desktop): store,
//!                  read, replace and delete an item, which must work;
//!   `unavailable`  none (a headless Linux runner): every call must be the
//!                  refusal that names `BRUTOR_TOKEN` and the file option;
//!   unset          the test says it did not run (a developer's machine,
//!                  where touching the login keychain is opt-in).
//! CI sets it on every runner (`.github/workflows/cli.yml`).

use brutor_cli::credentials::{
    Account, CredentialError, CredentialKind, Keychain, Secret, SecretStore,
};

#[test]
fn the_os_keychain() {
    let mode = std::env::var("BRUTOR_TEST_KEYCHAIN").unwrap_or_default();
    // A unique account per run: nothing of another run (or of a person's real profiles) is touched.
    let nonce = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let account = Account::new(
        &format!("brutor-test-{nonce}"),
        "https://keychain-test.invalid",
    )
    .unwrap();
    let store = Keychain;
    match mode.as_str() {
        "required" => {
            for kind in CredentialKind::ALL {
                assert_eq!(store.get(kind, &account).unwrap(), None);
                store
                    .set(kind, &account, &Secret::new("first-value").unwrap())
                    .unwrap();
                assert_eq!(
                    store.get(kind, &account).unwrap().unwrap().expose(),
                    "first-value"
                );
                store
                    .set(kind, &account, &Secret::new("second-value").unwrap())
                    .unwrap();
                assert_eq!(
                    store.get(kind, &account).unwrap().unwrap().expose(),
                    "second-value"
                );
                assert!(store.delete(kind, &account).unwrap());
                assert!(!store.delete(kind, &account).unwrap());
                assert_eq!(store.get(kind, &account).unwrap(), None);
            }
        }
        "unavailable" => {
            let err = store
                .set(CredentialKind::Admin, &account, &Secret::new("v").unwrap())
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    CredentialError::KeychainUnavailable {
                        env_var: "BRUTOR_TOKEN",
                        ..
                    }
                ),
                "{err:?}"
            );
            assert!(err.to_string().contains("--insecure-file-storage"), "{err}");
            assert!(matches!(
                store.get(CredentialKind::Runtime, &account),
                Err(CredentialError::KeychainUnavailable {
                    env_var: "BRUTOR_API_KEY",
                    ..
                })
            ));
        }
        "" => eprintln!("BRUTOR_TEST_KEYCHAIN is not set: the OS keychain was not exercised"),
        other => panic!("BRUTOR_TEST_KEYCHAIN={other:?}: expected required or unavailable"),
    }
}
