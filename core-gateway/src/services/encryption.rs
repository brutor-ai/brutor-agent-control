// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The gateway's encryption service, on the installation keyring
//! (`brutor-keyring`).
//!
//! * **What it writes:** keyring envelopes (`bk1.`): a fresh data key per
//!   value, sealed under the purpose's key of the encrypting key version,
//!   whose key id the envelope names, and bound to the row it is stored in
//!   ([`Row`]: table, column, primary key, tenant). Nothing else.
//! * **What it reads:** envelopes under any version of the keyring that
//!   still decrypts (`staged`, `active`, `decrypt_only`), so values under
//!   the old and the new version both read during a rotation. The Control
//!   Plane seals with the same keyring, read from the same key table
//!   ([`maintenance`]), so every stored secret is an envelope.
//! * **What it refuses:** anything else. A value under a key id the keyring
//!   does not know or has retired, sealed for another purpose or another
//!   row, altered, in a retired format (Fernet, `BAEv1:`), or not
//!   ciphertext at all, is an error; the caller refuses the row. No reader
//!   returns a stored value as the secret.
//! * **Keys for other uses:** a caller that needs a MAC or nonce key asks
//!   for its purpose ([`EncryptionService::derive`]) and records the key id
//!   it got with what it made.
//!
//! The keyring is shared: every clone of the service holds the same handle,
//! and a rotation installed in it applies to all of them at once.

pub mod maintenance;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use brutor_keyring::{
    DerivedKey, KeyAuditSink, KeyEvent, Keyring, KeyringError, KeyringHandle, LocalBackend,
    envelope,
};
use dashmap::DashMap;

/// The keyring crate, for a caller (an extension, a test) that works with
/// keyring documents or envelopes itself.
pub use brutor_keyring as keyring;
pub use brutor_keyring::{Purpose, Row};

/// The prefix of a retired envelope format no component writes. A value
/// that carries it is ciphertext nothing here reads: [`has_ciphertext_shape`]
/// says so and [`EncryptionService::decrypt`] refuses it by name.
const RETIRED_ENVELOPE_PREFIX: &str = "BAEv1:";
/// The retired Fernet layout (decided without a key, never read): version
/// byte, an 8-byte timestamp before 2106, a 16-byte IV, whole AES blocks,
/// a 32-byte HMAC. The Control Plane's `encryption_service.py` has the same
/// constants.
const RETIRED_FERNET_VERSION: u8 = 0x80;
const RETIRED_FERNET_OVERHEAD: usize = 57;
const RETIRED_FERNET_MIN_LEN: usize = RETIRED_FERNET_OVERHEAD + 16;

/// Why a value of a retired format is not decrypted.
const RETIRED_FORMAT: &str = "the value is in a retired format (Fernet or BAEv1), which no component \
     reads: stored secrets are keyring envelopes (bk1)";

/// How long a refusal of one key id is reported once.
const REFUSAL_REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// Whether a stored value has the shape of something an encryption service
/// writes, as opposed to a clear-text secret. Decided without a key:
///
/// * a keyring envelope: `bk1.` and a body that parses (purpose, key id,
///   wrapped data key, sealed value); or
/// * a value of a retired format: the `BAEv1:` prefix, or the whole layout
///   of a Fernet token (base64url of at least 73 bytes that are the version
///   byte `0x80`, a timestamp before 2106, a 16-byte IV, whole AES blocks
///   and a 32-byte HMAC).
///
/// A real API key that happens to begin `gAAAAA` or `bk1.` is clear text
/// unless the whole of it also has that layout. No provider's key format
/// does; one that did is treated as ciphertext and refused, never sent as
/// read. Refusing a usable key is the safe side of that mistake.
pub fn has_ciphertext_shape(value: &str) -> bool {
    envelope::is_envelope(value)
        || value.starts_with(RETIRED_ENVELOPE_PREFIX)
        || has_retired_fernet_layout(value)
}

/// Whether `value` is base64url (padded or not) of the retired Fernet
/// layout. Nothing reads such a value; it is recognised so that it is
/// refused by name and never taken for a clear-text secret.
fn has_retired_fernet_layout(value: &str) -> bool {
    use base64::Engine as _;
    let body = value.trim_end_matches('=');
    if value.len() - body.len() > 2 {
        return false;
    }
    let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body.as_bytes()) else {
        return false;
    };
    raw.len() >= RETIRED_FERNET_MIN_LEN
        && (raw.len() - RETIRED_FERNET_OVERHEAD).is_multiple_of(16)
        && raw[0] == RETIRED_FERNET_VERSION
        && raw[1..5] == [0, 0, 0, 0]
}

/// The encryption service.
#[derive(Clone)]
pub struct EncryptionService {
    keyring: Arc<KeyringHandle>,
    /// Whether anything was sealed, opened or derived yet: until then a
    /// configured keyring may replace the bootstrap one unchecked.
    used: Arc<AtomicBool>,
    refusals: Arc<DashMap<String, Instant>>,
}

impl std::fmt::Debug for EncryptionService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptionService")
            .field("keyring", &self.keyring.current())
            .finish_non_exhaustive()
    }
}

/// The sink of the process's key events.
fn process_sink() -> Arc<dyn KeyAuditSink> {
    Arc::new(maintenance::GatewayKeySink)
}

impl EncryptionService {
    /// The service of an installation whose keyring is its bootstrap
    /// version, derived from `master` (`ENCRYPTION_KEY`) alone. The keyring
    /// of the key table replaces it at startup
    /// ([`maintenance::install_configured`]).
    pub fn new(master: &str) -> Self {
        let local = LocalBackend::new(master.as_bytes()).unwrap_or_else(|_| {
            // Unreachable from a started gateway: the configuration refuses
            // an empty ENCRYPTION_KEY. A keyring for an empty secret would
            // be a keyring anyone can rebuild; this one is a random root no
            // one holds, so whatever it seals is lost, never readable.
            let random = brutor_keyring::secret::random_bytes(32)
                .unwrap_or_else(|e| panic!("the system random source failed: {e}"));
            LocalBackend::new(&random)
                .unwrap_or_else(|_| unreachable!("a 32-byte master secret is accepted"))
        });
        let ring =
            Keyring::bootstrap(&local).unwrap_or_else(|e| panic!("the bootstrap keyring: {e}"));
        Self::with_handle(Arc::new(KeyringHandle::new(
            ring,
            process_sink(),
            brutor_keyring::now(),
        )))
    }

    /// The service with a keyring handle of its own.
    pub fn with_handle(keyring: Arc<KeyringHandle>) -> Self {
        Self {
            keyring,
            used: Arc::new(AtomicBool::new(false)),
            refusals: Arc::new(DashMap::new()),
        }
    }

    /// The keyring handle every clone shares.
    pub fn keyring(&self) -> &Arc<KeyringHandle> {
        &self.keyring
    }

    /// Whether the service sealed, opened or derived anything yet.
    pub fn was_used(&self) -> bool {
        self.used.load(Ordering::SeqCst)
    }

    fn ring(&self) -> Arc<Keyring> {
        self.used.store(true, Ordering::SeqCst);
        self.keyring.current()
    }

    /// Seal a stored secret (purpose `at-rest`) for the row it is stored
    /// in: its table, column, primary key and tenant. A value copied into
    /// another row, column or tenant's row does not open.
    pub fn encrypt_row(&self, row: Row<'_>, plaintext: &str) -> Result<String, EncryptionError> {
        self.encrypt_for(Purpose::AtRest, &row.context(), plaintext)
    }

    /// Seal `plaintext` for `purpose`, bound to `context` (the row it is
    /// stored in: a value moved to another row does not open).
    pub fn encrypt_for(
        &self,
        purpose: Purpose,
        context: &[u8],
        plaintext: &str,
    ) -> Result<String, EncryptionError> {
        if plaintext.is_empty() {
            return Err(EncryptionError::EmptyInput);
        }
        envelope::seal(
            &self.ring(),
            purpose,
            context,
            plaintext.as_bytes(),
            brutor_keyring::now(),
        )
        .map_err(|e| EncryptionError::EncryptionFailed(e.to_string()))
    }

    /// Open a stored secret of `row` that may be absent, refusing what does
    /// not open: `None` in, `None` out; a value that does not open is
    /// `None`, with an `error!` naming the row (never the value), and the
    /// caller answers as for a credential that is not there. Never the
    /// stored value: sent as read, it would hand the upstream the
    /// ciphertext as the bearer token.
    pub fn decrypt_row_optional(&self, row: Row<'_>, stored: Option<&str>) -> Option<String> {
        let s = stored?;
        match self.decrypt_row(row, s) {
            Ok(plain) => Some(plain),
            Err(e) => {
                tracing::error!(
                    table = row.table,
                    column = row.column,
                    key = row.key,
                    "a stored secret does not open ({e}); it is not used"
                );
                None
            }
        }
    }

    /// Open a stored secret (purpose `at-rest`) of `row`. Every stored
    /// secret column holds envelopes and nothing else: anything that does not
    /// open for this row is an error, and the caller refuses the row.
    pub fn decrypt_row(&self, row: Row<'_>, encrypted: &str) -> Result<String, EncryptionError> {
        self.decrypt_for(Purpose::AtRest, &row.context(), encrypted)
    }

    /// Decrypt a value sealed for `purpose` and `context`.
    pub fn decrypt_for(
        &self,
        purpose: Purpose,
        context: &[u8],
        encrypted: &str,
    ) -> Result<String, EncryptionError> {
        if encrypted.is_empty() {
            return Err(EncryptionError::EmptyInput);
        }
        if !envelope::is_envelope(encrypted) {
            return Err(EncryptionError::DecryptionFailed(
                if has_ciphertext_shape(encrypted) {
                    RETIRED_FORMAT
                } else {
                    "the value is not a keyring envelope (bk1)"
                }
                .into(),
            ));
        }
        let ring = self.ring();
        let plain = envelope::open(&ring, purpose, context, encrypted).map_err(|e| {
            self.report_refusal(encrypted, &e);
            EncryptionError::DecryptionFailed(e.to_string())
        })?;
        String::from_utf8(plain.to_vec())
            .map_err(|e| EncryptionError::DecryptionFailed(format!("UTF-8 decode: {e}")))
    }

    fn report_refusal(&self, value: &str, e: &KeyringError) {
        let kid = envelope::header(value)
            .map(|h| h.kid)
            .unwrap_or_else(|| "malformed".into());
        let reason = match e {
            KeyringError::UnknownKid(_) => "unknown_kid",
            KeyringError::RetiredKid(_) => "retired_kid",
            KeyringError::WrongPurpose(_) => "wrong_purpose",
            KeyringError::NotOpened(_) => "not_opened",
            KeyringError::Malformed(_) => "malformed",
            _ => "other",
        };
        metrics::counter!("brutor_keyring_open_refused_total", "reason" => reason).increment(1);
        let report = match self.refusals.get(&kid) {
            Some(at) => at.elapsed() >= REFUSAL_REPORT_INTERVAL,
            None => true,
        };
        if report {
            self.refusals.insert(kid.clone(), Instant::now());
            self.keyring.sink().record(&KeyEvent::OpenRefused {
                kid,
                reason: e.to_string(),
            });
        }
    }

    /// The key id an envelope is under. `None`: not an envelope.
    pub fn key_id(value: &str) -> Option<String> {
        envelope::header(value).map(|h| h.kid)
    }

    /// Whether `value` is an envelope under the encrypting version.
    pub fn is_current(&self, value: &str) -> bool {
        envelope::header(value)
            .is_some_and(|h| h.kid == self.keyring.current().encrypting_kid(brutor_keyring::now()))
    }

    /// `value` opened and sealed again under the encrypting version, for
    /// the same purpose and context.
    pub fn rewrap(
        &self,
        purpose: Purpose,
        context: &[u8],
        value: &str,
    ) -> Result<String, EncryptionError> {
        let plain = self.decrypt_for(purpose, context, value)?;
        self.encrypt_for(purpose, context, &plain)
    }

    /// The key for `purpose` and `context` (a tenant id, or empty) from the
    /// encrypting version, with its key id: record the key id with what the
    /// key made.
    pub fn derive(&self, purpose: Purpose, context: &[u8]) -> Result<DerivedKey, EncryptionError> {
        self.ring()
            .derive(purpose, context, brutor_keyring::now())
            .map_err(|e| EncryptionError::KeyUnavailable(e.to_string()))
    }

    /// The key for `purpose` and `context` from version `kid`, to check
    /// what that version made. An unknown or retired key id is an error.
    pub fn derive_with(
        &self,
        kid: &str,
        purpose: Purpose,
        context: &[u8],
    ) -> Result<DerivedKey, EncryptionError> {
        self.ring()
            .derive_with(kid, purpose, context)
            .map_err(|e| EncryptionError::KeyUnavailable(e.to_string()))
    }

    /// The key for `purpose` (one that does not rotate) and `context` from
    /// the keying version ([`brutor_keyring::Keyring::derive_stable`]): the
    /// same key through every rotation, until that version is retired as an
    /// acknowledged split.
    pub fn derive_stable(
        &self,
        purpose: Purpose,
        context: &[u8],
    ) -> Result<DerivedKey, EncryptionError> {
        self.ring()
            .derive_stable(purpose, context)
            .map_err(|e| EncryptionError::KeyUnavailable(e.to_string()))
    }

    /// The key for `purpose` and `context` from every version that still
    /// decrypts, the encrypting one first.
    pub fn derive_all(
        &self,
        purpose: Purpose,
        context: &[u8],
    ) -> Result<Vec<DerivedKey>, EncryptionError> {
        self.ring()
            .derive_all(purpose, context, brutor_keyring::now())
            .map_err(|e| EncryptionError::KeyUnavailable(e.to_string()))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EncryptionError {
    #[error("Empty input")]
    EmptyInput,
    #[error("Invalid key: {0}")]
    InvalidKey(String),
    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),
    #[error("Key unavailable: {0}")]
    KeyUnavailable(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};

    const MASTER: &str = "test-master-key-of-thirty-two-characters!";

    fn svc() -> EncryptionService {
        EncryptionService::new(MASTER)
    }

    /// The row these tests' values are stored in.
    const ROW: Row<'static> = Row {
        table: "llm_model",
        column: "api_key",
        key: "llm-test",
        tenant: Some("default"),
        path: None,
    };

    /// Sealing and opening for [`ROW`], so each test says what it tests.
    trait AtRow {
        fn encrypt(&self, plaintext: &str) -> Result<String, EncryptionError>;
        fn decrypt(&self, stored: &str) -> Result<String, EncryptionError>;
        fn decrypt_optional(&self, stored: Option<&str>, _label: &str) -> Option<String>;
    }

    impl AtRow for EncryptionService {
        fn encrypt(&self, plaintext: &str) -> Result<String, EncryptionError> {
            self.encrypt_row(ROW, plaintext)
        }
        fn decrypt(&self, stored: &str) -> Result<String, EncryptionError> {
            self.decrypt_row(ROW, stored)
        }
        fn decrypt_optional(&self, stored: Option<&str>, _label: &str) -> Option<String> {
            self.decrypt_row_optional(ROW, stored)
        }
    }

    // ---- a stored value is bound to its row

    #[test]
    fn a_value_opens_only_in_the_row_it_was_sealed_for() {
        let svc = svc();
        let sealed = svc.encrypt_row(ROW, "sk-made-up").unwrap();
        assert_eq!(svc.decrypt_row(ROW, &sealed).unwrap(), "sk-made-up");
        for other in [
            Row {
                key: "llm-other",
                ..ROW
            },
            Row {
                column: "provider_config",
                ..ROW
            },
            Row {
                table: "llm_providers",
                ..ROW
            },
            Row {
                tenant: Some("another-tenant"),
                ..ROW
            },
            Row {
                tenant: None,
                ..ROW
            },
        ] {
            assert!(
                svc.decrypt_row(other, &sealed).is_err(),
                "a value of {ROW:?} opened in {other:?}"
            );
            assert!(svc.decrypt_row_optional(other, Some(&sealed)).is_none());
        }
        // Nor without a row at all.
        assert!(svc.decrypt_for(Purpose::AtRest, b"", &sealed).is_err());
    }

    #[test]
    fn a_rewrap_keeps_the_row_binding() {
        let svc = svc();
        let sealed = svc.encrypt_row(ROW, "sk-made-up").unwrap();
        let again = svc
            .rewrap(Purpose::AtRest, &ROW.context(), &sealed)
            .unwrap();
        assert_eq!(svc.decrypt_row(ROW, &again).unwrap(), "sk-made-up");
        assert!(svc.decrypt_row(Row { key: "x", ..ROW }, &again).is_err());
        assert!(svc.rewrap(Purpose::AtRest, b"", &sealed).is_err());
    }

    /// Bytes with the whole layout of a retired Fernet token (no key made
    /// them: nothing writes or reads that format).
    fn retired_fernet_layout(blocks: usize) -> Vec<u8> {
        let mut raw = vec![RETIRED_FERNET_VERSION, 0, 0, 0, 0, 0x66, 0x77, 0x88, 0x99];
        raw.extend(std::iter::repeat_n(0x11u8, 16 + 16 * blocks + 32));
        raw
    }

    #[test]
    fn test_round_trip() {
        let svc = svc();
        let encrypted = svc.encrypt("hello world secret token").unwrap();
        assert_eq!(svc.decrypt(&encrypted).unwrap(), "hello world secret token");
    }

    #[test]
    fn the_gateway_writes_only_unpadded_envelopes() {
        let token = svc().encrypt("anything").unwrap();
        assert!(token.starts_with("bk1."));
        assert!(!has_retired_fernet_layout(&token));
        assert!(!token.ends_with('='));
        assert_eq!(
            EncryptionService::key_id(&token).as_deref(),
            Some(
                svc()
                    .keyring()
                    .current()
                    .encrypting_kid(brutor_keyring::now())
            )
        );
    }

    // ---- decrypt_optional

    #[test]
    fn decrypt_optional_round_trips_real_ciphertext() {
        let svc = svc();
        let ciphertext = svc
            .encrypt("sk_brutor_api_VPBhQgykZX2uuetrFK47gOxCa")
            .unwrap();
        assert_eq!(
            svc.decrypt_optional(Some(&ciphertext), "test:round-trip")
                .as_deref(),
            Some("sk_brutor_api_VPBhQgykZX2uuetrFK47gOxCa")
        );
    }

    #[test]
    fn decrypt_optional_passes_through_none() {
        assert!(svc().decrypt_optional(None, "test:none").is_none());
    }

    #[test]
    fn decrypt_optional_returns_none_on_garbage_ciphertext() {
        assert!(
            svc()
                .decrypt_optional(
                    Some("brave-plaintext-key-pretending-to-be-encrypted"),
                    "test:plain"
                )
                .is_none()
        );
    }

    #[test]
    fn decrypt_optional_returns_none_on_empty_ciphertext() {
        assert!(svc().decrypt_optional(Some(""), "test:empty").is_none());
    }

    #[test]
    fn decrypt_optional_with_wrong_key_returns_none() {
        let writer = EncryptionService::new("key-A-of-the-old-deployment-0123456789");
        let reader = EncryptionService::new("key-B-of-the-new-deployment-0123456789");
        let ciphertext = writer.encrypt("api-key-from-old-deployment").unwrap();
        assert!(
            reader
                .decrypt_optional(Some(&ciphertext), "test:rotated-key")
                .is_none()
        );
    }

    #[test]
    fn test_different_encryptions_differ() {
        let svc = svc();
        let e1 = svc.encrypt("same text").unwrap();
        let e2 = svc.encrypt("same text").unwrap();
        assert_ne!(e1, e2);
        assert_eq!(svc.decrypt(&e1).unwrap(), svc.decrypt(&e2).unwrap());
    }

    #[test]
    fn test_wrong_key_fails() {
        let encrypted = EncryptionService::new("key-one").encrypt("secret").unwrap();
        assert!(
            EncryptionService::new("key-two")
                .decrypt(&encrypted)
                .is_err()
        );
    }

    // ---- the shape of ciphertext

    #[test]
    fn what_an_encryption_service_writes_has_the_shape_of_ciphertext() {
        let svc = svc();
        for plain in ["x", "sk-made-up", &"long ".repeat(200)] {
            assert!(has_ciphertext_shape(&svc.encrypt(plain).unwrap()));
        }
        for blocks in [1, 2, 9] {
            let raw = retired_fernet_layout(blocks);
            assert!(has_ciphertext_shape(&URL_SAFE_NO_PAD.encode(&raw)));
            assert!(has_ciphertext_shape(&URL_SAFE.encode(&raw)));
        }
        for retired in [
            "BAEv1:aws_kms:YWJjZA:gAAAAAtokenz",
            "BAEv1:local:YWJjZA:gAAAAAtokenz",
            "BAEv1:",
        ] {
            assert!(has_ciphertext_shape(retired), "{retired}");
        }
    }

    #[test]
    fn a_clear_secret_does_not_have_the_shape_of_ciphertext() {
        let long_key_beginning_like_a_token = format!("gAAAAA{}", "b".repeat(200));
        for clear in [
            "",
            "sk-made-up-key",
            "gAAAAA-made-up-provider-key",
            "gAAAAABmadeUpKeyThatIsShort",
            long_key_beginning_like_a_token.as_str(),
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLW1hZGUtdXA",
            r#"{"aws_access_key_id":"AKIDEXAMPLE","aws_region":"eu-west-1"}"#,
            "baev1:local:lowercase-is-not-the-prefix",
            // A key that begins like an envelope and is not one.
            "bk1.made-up-provider-key",
            "bk1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(!has_ciphertext_shape(clear), "{clear}");
        }
        let mut other_version = retired_fernet_layout(1);
        other_version[0] = 0x81;
        assert!(!has_ciphertext_shape(
            &URL_SAFE_NO_PAD.encode(&other_version)
        ));
        let mut past_2106 = retired_fernet_layout(1);
        past_2106[1] = 1;
        assert!(!has_ciphertext_shape(&URL_SAFE_NO_PAD.encode(&past_2106)));
        let mut ragged = retired_fernet_layout(1);
        ragged.push(0);
        assert!(!has_ciphertext_shape(&URL_SAFE_NO_PAD.encode(&ragged)));
    }

    #[test]
    fn another_installations_envelope_is_ciphertext_and_refused() {
        let someone_elses = EncryptionService::new("their-key-of-thirty-two-characters-xx")
            .encrypt("x")
            .unwrap();
        assert!(has_ciphertext_shape(&someone_elses));
        assert!(svc().decrypt(&someone_elses).is_err());
    }

    #[test]
    fn decrypt_opens_its_own_ciphertext_and_refuses_everything_else() {
        let svc = svc();
        let token = svc.encrypt("sk-made-up").unwrap();
        assert_eq!(svc.decrypt(&token).unwrap(), "sk-made-up");
        assert!(svc.decrypt("sk-clear").is_err());
        let other = EncryptionService::new("another-key")
            .encrypt("sk-made-up")
            .unwrap();
        assert!(svc.decrypt(&other).is_err());
    }

    #[test]
    fn test_empty_input_fails() {
        let svc = svc();
        assert!(svc.encrypt("").is_err());
        assert!(svc.decrypt("").is_err());
    }

    #[test]
    fn test_unicode_round_trip() {
        let svc = svc();
        for text in [
            "\u{1F600}\u{1F601}\u{1F602}",
            "\u{4F60}\u{597D}\u{4E16}\u{754C}",
            "\u{00E9}\u{00E8}\u{00EA}\u{00EB}",
            "\u{0410}\u{0411}\u{0412}\u{0413}",
        ] {
            assert_eq!(svc.decrypt(&svc.encrypt(text).unwrap()).unwrap(), text);
        }
    }

    #[test]
    fn test_long_text_round_trip() {
        let svc = svc();
        let long_text: String = "abcdefghij".repeat(1100);
        assert_eq!(
            svc.decrypt(&svc.encrypt(&long_text).unwrap()).unwrap(),
            long_text
        );
    }

    #[test]
    fn test_decrypt_garbage() {
        let garbage =
            URL_SAFE.encode(b"this is just random garbage data that is not ciphertext at all");
        assert!(svc().decrypt(&garbage).is_err());
    }

    #[test]
    fn a_truncated_or_tampered_value_fails() {
        let svc = svc();
        let token = svc.encrypt("hello world").unwrap();
        assert!(svc.decrypt(&token[..token.len() - 20]).is_err());
        let mut raw = URL_SAFE_NO_PAD.decode(&token[4..]).unwrap();
        let mid = raw.len() / 2;
        raw[mid] ^= 0xFF;
        assert!(
            svc.decrypt(&format!("bk1.{}", URL_SAFE_NO_PAD.encode(&raw)))
                .is_err()
        );
    }

    /// A value of a retired format is refused by name, whatever follows a
    /// retired prefix, and whatever key would have made it.
    #[test]
    fn a_value_of_a_retired_format_is_refused_by_name() {
        let svc = svc();
        let own_token = svc.encrypt("hello").unwrap();
        for value in [
            format!("{RETIRED_ENVELOPE_PREFIX}aws_kms:YWJjZA:gAAAAAtokenz"),
            format!("{RETIRED_ENVELOPE_PREFIX}{own_token}"),
            RETIRED_ENVELOPE_PREFIX.to_string(),
            URL_SAFE_NO_PAD.encode(retired_fernet_layout(2)),
        ] {
            for reader in [&svc, &EncryptionService::new("another-master-key")] {
                match reader.decrypt(&value) {
                    Err(e @ EncryptionError::DecryptionFailed(_)) => {
                        assert_eq!(
                            e.to_string(),
                            format!("Decryption failed: {RETIRED_FORMAT}"),
                            "{value}"
                        )
                    }
                    other => panic!("{value}: expected DecryptionFailed, got {other:?}"),
                }
            }
            assert_eq!(EncryptionService::key_id(&value), None);
            assert!(!svc.is_current(&value));
        }
    }

    // ---- purposes, contexts and key ids

    #[test]
    fn a_value_opens_only_for_its_purpose_and_context() {
        let svc = svc();
        let sealed = svc
            .encrypt_for(Purpose::TokenSigningKey, b"brutor_token_keys/t1/k1", "pem")
            .unwrap();
        assert_eq!(
            svc.decrypt_for(
                Purpose::TokenSigningKey,
                b"brutor_token_keys/t1/k1",
                &sealed
            )
            .unwrap(),
            "pem"
        );
        assert!(
            svc.decrypt_for(
                Purpose::TokenSigningKey,
                b"brutor_token_keys/t2/k1",
                &sealed
            )
            .is_err()
        );
        assert!(svc.decrypt(&sealed).is_err());
        let at_rest = svc.encrypt("pem").unwrap();
        assert!(
            svc.decrypt_for(
                Purpose::TokenSigningKey,
                b"brutor_token_keys/t1/k1",
                &at_rest
            )
            .is_err()
        );
    }

    #[test]
    fn derived_keys_name_their_version_and_differ_by_purpose_and_context() {
        let svc = svc();
        let a = svc.derive(Purpose::FactHmac, b"t1").unwrap();
        let b = svc.derive(Purpose::FactHmac, b"t2").unwrap();
        let c = svc.derive(Purpose::DpopTokenNonce, b"t1").unwrap();
        assert_eq!(
            a.kid,
            svc.keyring()
                .current()
                .encrypting_kid(brutor_keyring::now())
        );
        assert_ne!(a.key, b.key);
        assert_ne!(a.key, c.key);
        assert_eq!(
            svc.derive_with(&a.kid, Purpose::FactHmac, b"t1")
                .unwrap()
                .key,
            a.key
        );
        assert!(
            svc.derive_with("kr-000000000000", Purpose::FactHmac, b"t1")
                .is_err()
        );
        assert!(svc.derive(Purpose::AtRest, b"").is_err());
        assert_eq!(svc.derive_all(Purpose::FactHmac, b"t1").unwrap().len(), 1);
    }

    #[test]
    fn a_refusal_is_audited_once_a_minute_per_key_id() {
        let sink = Arc::new(brutor_keyring::MemorySink::new());
        let local = LocalBackend::new(MASTER.as_bytes()).unwrap();
        let handle = Arc::new(KeyringHandle::new(
            Keyring::bootstrap(&local).unwrap(),
            sink.clone(),
            0,
        ));
        let svc = EncryptionService::with_handle(handle);
        let foreign = EncryptionService::new("another-master-secret-of-32-bytes!!")
            .encrypt("x")
            .unwrap();
        for _ in 0..5 {
            assert!(svc.decrypt(&foreign).is_err());
        }
        let refusals = sink
            .events()
            .into_iter()
            .filter(|e| e.name() == "open_refused")
            .count();
        assert_eq!(refusals, 1);
    }

    #[test]
    fn a_fresh_service_is_unused_until_it_seals_or_opens() {
        let svc = svc();
        assert!(!svc.was_used());
        let clone = svc.clone();
        let _ = clone.encrypt("x");
        assert!(svc.was_used());
    }
}
