// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! PKCS#11: an AES key on a token (an HSM, or SoftHSM) wraps the roots with
//! `CKM_AES_GCM`, the root AAD as the GCM additional data and a fresh
//! 96-bit IV per wrap. The blob is `0x01 ‖ iv ‖ ciphertext ‖ tag`. The key
//! must be `CKA_SENSITIVE` and not `CKA_EXTRACTABLE`: its material never
//! leaves the token, and a key that could is refused.
//!
//! The module is loaded once per process and the user logs in once; every
//! call runs on the blocking pool, one at a time on the one session (a
//! PKCS#11 session is not shared between threads).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11 as Module};
use cryptoki::mechanism::Mechanism;
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;

use super::uri::Pkcs11Uri;
use super::{PKCS11, Pkcs11Settings};
use crate::backend::{
    BackendError, BackendHealth, KeyBackend, Protection, WrappedKey, probe_round_trip,
};
use crate::secret::{SecretBytes, random_bytes};
use crate::signing::{self, KeyCreator, KeySigner, NewSigningKey, PublicKey, SigningAlgorithm};

/// The blob's format byte.
pub const BLOB_VERSION: u8 = 1;
/// The IV length.
pub const IV_LEN: usize = 12;
/// The GCM tag length.
pub const TAG_LEN: usize = 16;

/// The DER of the P-256 curve's OID, as `CKA_EC_PARAMS` holds it.
const P256_PARAMS: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `CKA_EC_PARAMS` of Ed25519: the OID 1.3.101.112, or the curve's
/// printable name (PKCS#11 3.0 allows both).
const ED25519_OID: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];

struct Token {
    // Kept for its life: the session belongs to the loaded module.
    _module: Module,
    session: Session,
    slot: Slot,
    hardware: bool,
    label: String,
}

/// The PKCS#11 backend.
pub struct Pkcs11 {
    key: Pkcs11Uri,
    key_ref: String,
    trusted: Vec<String>,
    module_path: PathBuf,
    token: Arc<Mutex<Token>>,
}

impl std::fmt::Debug for Pkcs11 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11")
            .field("key_ref", &self.key_ref)
            .finish_non_exhaustive()
    }
}

fn refused(key_ref: &str, reason: impl Into<String>) -> BackendError {
    BackendError::Refused {
        backend: PKCS11.into(),
        key_ref: key_ref.into(),
        reason: reason.into(),
    }
}

fn unavailable(reason: impl Into<String>) -> BackendError {
    BackendError::Unavailable {
        backend: PKCS11.into(),
        reason: reason.into(),
    }
}

fn template(uri: &Pkcs11Uri, class: ObjectClass) -> Vec<Attribute> {
    let mut t = vec![Attribute::Class(class)];
    if let Some(o) = &uri.object {
        t.push(Attribute::Label(o.as_bytes().to_vec()));
    }
    if let Some(id) = &uri.id {
        t.push(Attribute::Id(id.clone()));
    }
    t
}

fn find_one(
    session: &Session,
    uri: &Pkcs11Uri,
    class: ObjectClass,
    key_ref: &str,
) -> Result<ObjectHandle, BackendError> {
    let found = session
        .find_objects(&template(uri, class))
        .map_err(|e| refused(key_ref, format!("C_FindObjects: {e}")))?;
    match found.as_slice() {
        [one] => Ok(*one),
        [] => Err(refused(key_ref, "no such object on the token")),
        _ => Err(refused(
            key_ref,
            "the URI names more than one object: add id= or a unique label",
        )),
    }
}

fn bool_attr(session: &Session, handle: ObjectHandle, which: AttributeType) -> Option<bool> {
    session
        .get_attributes(handle, &[which])
        .ok()?
        .into_iter()
        .find_map(|a| match a {
            Attribute::Sensitive(b)
            | Attribute::Extractable(b)
            | Attribute::Encrypt(b)
            | Attribute::Decrypt(b) => Some(b),
            _ => None,
        })
}

/// Why `handle` may not wrap roots: not AES, extractable, not sensitive, or
/// not allowed to encrypt and decrypt. `None` when it may.
fn unfit(session: &Session, handle: ObjectHandle) -> Option<String> {
    let kind = session
        .get_attributes(handle, &[AttributeType::KeyType])
        .ok()
        .and_then(|a| {
            a.into_iter().find_map(|a| match a {
                Attribute::KeyType(k) => Some(k),
                _ => None,
            })
        });
    if kind != Some(KeyType::AES) {
        return Some("the key is not an AES key".into());
    }
    if bool_attr(session, handle, AttributeType::Extractable) != Some(false) {
        return Some(
            "the key is extractable (CKA_EXTRACTABLE): its material could leave the token".into(),
        );
    }
    if bool_attr(session, handle, AttributeType::Sensitive) != Some(true) {
        return Some("the key is not sensitive (CKA_SENSITIVE)".into());
    }
    if bool_attr(session, handle, AttributeType::Encrypt) != Some(true)
        || bool_attr(session, handle, AttributeType::Decrypt) != Some(true)
    {
        return Some("the key may not encrypt and decrypt (CKA_ENCRYPT, CKA_DECRYPT)".into());
    }
    None
}

/// The modules this process loaded, by path: a module is initialised once
/// per process (`C_Initialize` refuses a second call), and every backend on
/// it shares it.
static MODULES: Mutex<Vec<(PathBuf, Module)>> = Mutex::new(Vec::new());

fn loaded_module(path: &std::path::Path, key_ref: &str) -> Result<Module, BackendError> {
    let mut modules = match MODULES.lock() {
        Ok(m) => m,
        Err(p) => p.into_inner(),
    };
    if let Some((_, m)) = modules.iter().find(|(p, _)| p == path) {
        return Ok(m.clone());
    }
    let module = Module::new(path).map_err(|e| {
        refused(
            key_ref,
            format!("the module {} does not load: {e}", path.display()),
        )
    })?;
    match module.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        // Initialised by another library of this process: usable as it is.
        Ok(())
        | Err(cryptoki::error::Error::Pkcs11(
            cryptoki::error::RvError::CryptokiAlreadyInitialized,
            _,
        )) => {}
        Err(e) => return Err(refused(key_ref, format!("C_Initialize: {e}"))),
    }
    modules.push((path.to_path_buf(), module.clone()));
    Ok(module)
}

impl Pkcs11 {
    /// Load the module, find the token by its label, log the user in.
    pub async fn connect(settings: Pkcs11Settings) -> Result<Self, BackendError> {
        let key_ref = settings.key.canonical();
        let module_path = settings.module.clone();
        let token_label = settings.key.token.clone();
        let pin = settings.pin.clone();
        let kr = key_ref.clone();
        let token = tokio::task::spawn_blocking(move || -> Result<Token, BackendError> {
            let module = loaded_module(&module_path, &kr)?;
            let slots = module
                .get_slots_with_token()
                .map_err(|e| unavailable(format!("C_GetSlotList: {e}")))?;
            let mut chosen = None;
            for slot in slots {
                if let Ok(info) = module.get_token_info(slot)
                    && info.label().trim_end() == token_label
                {
                    if chosen.is_some() {
                        return Err(refused(
                            &kr,
                            format!("two tokens are labelled {token_label}"),
                        ));
                    }
                    chosen = Some(slot);
                }
            }
            let slot = chosen
                .ok_or_else(|| refused(&kr, format!("no token is labelled {token_label}")))?;
            let hardware = module
                .get_slot_info(slot)
                .map(|i| i.hardware_slot())
                .unwrap_or(false);
            let session = module
                .open_ro_session(slot)
                .map_err(|e| unavailable(format!("C_OpenSession: {e}")))?;
            match session.login(UserType::User, Some(&AuthPin::new(pin.into()))) {
                // The log-in state is the application's, per token: another
                // backend of this process logged the user in already.
                Ok(())
                | Err(cryptoki::error::Error::Pkcs11(
                    cryptoki::error::RvError::UserAlreadyLoggedIn,
                    _,
                )) => {}
                Err(e) => return Err(refused(&kr, format!("C_Login: {e}"))),
            }
            Ok(Token {
                _module: module,
                session,
                slot,
                hardware,
                label: token_label,
            })
        })
        .await
        .map_err(|e| unavailable(format!("the PKCS#11 task failed: {e}")))??;
        let mut trusted: Vec<String> = settings.previous.iter().map(Pkcs11Uri::canonical).collect();
        trusted.push(key_ref.clone());
        Ok(Self {
            key: settings.key,
            key_ref,
            trusted,
            module_path: settings.module,
            token: Arc::new(Mutex::new(token)),
        })
    }

    /// Run `f` on the session, on the blocking pool.
    async fn with_session<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Token) -> Result<T, BackendError> + Send + 'static,
    ) -> Result<T, BackendError> {
        let token = self.token.clone();
        tokio::task::spawn_blocking(move || {
            let guard = match token.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            f(&guard)
        })
        .await
        .map_err(|e| unavailable(format!("the PKCS#11 task failed: {e}")))?
    }

    fn trusted_uri(&self, key_ref: &str) -> Result<Pkcs11Uri, BackendError> {
        let uri = Pkcs11Uri::parse(key_ref).map_err(|why| refused(key_ref, why))?;
        if uri.token != self.key.token {
            return Err(refused(key_ref, "the key is on another token"));
        }
        if !self.trusted.iter().any(|t| *t == uri.canonical()) {
            return Err(refused(
                key_ref,
                format!(
                    "the key is neither the configured one ({}) nor listed in BRUTOR_KEYRING_PKCS11_PREVIOUS_KEYS",
                    self.key_ref
                ),
            ));
        }
        Ok(uri)
    }

    /// The module this backend loaded.
    pub fn module_path(&self) -> &std::path::Path {
        &self.module_path
    }
}

#[async_trait::async_trait]
impl KeyBackend for Pkcs11 {
    fn name(&self) -> &str {
        PKCS11
    }

    fn default_key_ref(&self) -> Option<String> {
        Some(self.key_ref.clone())
    }

    async fn wrap(
        &self,
        key_ref: &str,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<WrappedKey, BackendError> {
        let uri = self.trusted_uri(key_ref)?;
        let canonical = uri.canonical();
        let mut iv = random_bytes(IV_LEN).map_err(|e| refused(key_ref, e.to_string()))?;
        let (plaintext, aad) = (plaintext.to_vec(), aad.to_vec());
        let kr = canonical.clone();
        let sealed = self
            .with_session(move |t| {
                let key = find_one(&t.session, &uri, ObjectClass::SECRET_KEY, &kr)?;
                if let Some(why) = unfit(&t.session, key) {
                    return Err(refused(&kr, why));
                }
                let params = GcmParams::new(&mut iv, &aad, ((TAG_LEN * 8) as u64).into())
                    .map_err(|e| refused(&kr, e.to_string()))?;
                let ct = t
                    .session
                    .encrypt(&Mechanism::AesGcm(params), key, &plaintext)
                    .map_err(|e| refused(&kr, format!("C_Encrypt: {e}")))?;
                let mut blob = Vec::with_capacity(1 + IV_LEN + ct.len());
                blob.push(BLOB_VERSION);
                blob.extend_from_slice(&iv);
                blob.extend_from_slice(&ct);
                Ok(blob)
            })
            .await?;
        Ok(WrappedKey {
            backend: PKCS11.into(),
            key_ref: canonical,
            blob: sealed,
        })
    }

    async fn unwrap(&self, wrapped: &WrappedKey, aad: &[u8]) -> Result<SecretBytes, BackendError> {
        let key_ref = wrapped.key_ref.clone();
        if wrapped.backend != PKCS11 {
            return Err(refused(
                &key_ref,
                format!("it names the backend {}", wrapped.backend),
            ));
        }
        let uri = self.trusted_uri(&key_ref)?;
        let blob = wrapped.blob.clone();
        if blob.len() < 1 + IV_LEN + TAG_LEN || blob[0] != BLOB_VERSION {
            return Err(refused(
                &key_ref,
                "the wrapped key is not a PKCS#11 backend blob",
            ));
        }
        let aad = aad.to_vec();
        let plain = self
            .with_session(move |t| {
                let key = find_one(&t.session, &uri, ObjectClass::SECRET_KEY, &key_ref)?;
                let mut iv = blob[1..1 + IV_LEN].to_vec();
                let params = GcmParams::new(&mut iv, &aad, ((TAG_LEN * 8) as u64).into()).map_err(|e| refused(&key_ref, e.to_string()))?;
                t.session
                    .decrypt(&Mechanism::AesGcm(params), key, &blob[1 + IV_LEN..])
                    .map_err(|_| refused(&key_ref, "the wrapped key does not authenticate (altered, or bound to another key id)"))
            })
            .await?;
        Ok(SecretBytes::new(plain))
    }

    async fn health(&self) -> BackendHealth {
        let key = Some(self.key_ref.clone());
        let uri = self.key.clone();
        let kr = self.key_ref.clone();
        let checked = self
            .with_session(move |t| {
                let info = t
                    ._module
                    .get_token_info(t.slot)
                    .map_err(|e| unavailable(format!("C_GetTokenInfo: {e}")))?;
                let handle = find_one(&t.session, &uri, ObjectClass::SECRET_KEY, &kr)?;
                Ok((
                    t.hardware,
                    unfit(&t.session, handle),
                    format!(
                        "{} {} ({})",
                        info.manufacturer_id().trim(),
                        info.model().trim(),
                        t.label
                    ),
                ))
            })
            .await;
        let (hardware, problem, token) = match checked {
            Ok(c) => c,
            Err(e) => {
                return BackendHealth::unhealthy(PKCS11, key, Protection::Unknown, e.to_string());
            }
        };
        let protection = if hardware {
            Protection::Hsm
        } else {
            Protection::Software
        };
        if let Some(why) = problem {
            return BackendHealth::unhealthy(PKCS11, key, protection, why);
        }
        match probe_round_trip(self, &self.key_ref).await {
            Ok(()) => BackendHealth::healthy(
                PKCS11,
                key,
                protection,
                format!(
                    "sensitive, non-extractable AES key on {token}, {} slot",
                    if hardware { "hardware" } else { "software" }
                ),
            ),
            Err(e) => BackendHealth::unhealthy(PKCS11, key, protection, e.to_string()),
        }
    }

    fn signer(&self) -> Option<&dyn KeySigner> {
        Some(self)
    }

    fn creator(&self) -> Option<&dyn KeyCreator> {
        Some(self)
    }
}

/// Signing keys are generated on the keyring's token
/// (`C_GenerateKeyPair`, `CKM_EC_KEY_PAIR_GEN` on P-256 or
/// `CKM_EC_EDWARDS_KEY_PAIR_GEN` on Ed25519), as token objects labelled
/// with the key's name and a fresh random `CKA_ID`. The private key is
/// `CKA_SENSITIVE`, not `CKA_EXTRACTABLE`, and signs only. A key's
/// reference names the token, the label and the id. Retiring one clears
/// the private key's `CKA_SIGN`, or destroys the private key when the token
/// refuses that; the public key object stays.
#[async_trait::async_trait]
impl KeyCreator for Pkcs11 {
    fn location(&self) -> String {
        format!("PKCS#11 token {}", self.key.token)
    }

    async fn create_signing_key(&self, key: &NewSigningKey) -> Result<PublicKey, BackendError> {
        key.check(PKCS11)?;
        let uri = Pkcs11Uri {
            token: self.key.token.clone(),
            object: Some(key.name.clone()),
            id: Some(random_bytes(16).map_err(|e| unavailable(format!("the random id: {e}")))?),
        };
        let key_ref = uri.canonical();
        let (name, algorithm, kr) = (key.name.clone(), key.algorithm, key_ref.clone());
        let id = uri.id.clone().unwrap_or_default();
        self.with_session(move |t| {
            let session = t
                ._module
                .open_rw_session(t.slot)
                .map_err(|e| unavailable(format!("C_OpenSession (read-write): {e}")))?;
            let label = Attribute::Label(name.as_bytes().to_vec());
            let taken = session
                .find_objects(std::slice::from_ref(&label))
                .map_err(|e| refused(&kr, format!("C_FindObjects: {e}")))?;
            if !taken.is_empty() {
                return Err(refused(&kr, "an object of this label exists already"));
            }
            let (mechanism, params) = match algorithm {
                SigningAlgorithm::EcdsaP256Sha256 => {
                    (Mechanism::EccKeyPairGen, P256_PARAMS.to_vec())
                }
                SigningAlgorithm::Ed25519 => {
                    (Mechanism::EccEdwardsKeyPairGen, ED25519_OID.to_vec())
                }
            };
            let public = [
                Attribute::Token(true),
                Attribute::Private(false),
                Attribute::Verify(true),
                Attribute::EcParams(params),
                label.clone(),
                Attribute::Id(id.clone()),
            ];
            let private = [
                Attribute::Token(true),
                Attribute::Private(true),
                Attribute::Sensitive(true),
                Attribute::Extractable(false),
                Attribute::Sign(true),
                Attribute::Modifiable(true),
                label,
                Attribute::Id(id),
            ];
            session
                .generate_key_pair(&mechanism, &public, &private)
                .map_err(|e| refused(&kr, format!("C_GenerateKeyPair: {e}")))?;
            Ok(())
        })
        .await?;
        let public = self.public_key(&key_ref).await?;
        if public.algorithm != key.algorithm {
            return Err(refused(&key_ref, "the created key has another algorithm"));
        }
        Ok(public)
    }

    async fn retire_signing_key(&self, key_ref: &str) -> Result<(), BackendError> {
        let uri = Pkcs11Uri::parse(key_ref).map_err(|why| refused(key_ref, why))?;
        if uri.token != self.key.token {
            return Err(refused(key_ref, "the key is on another token"));
        }
        let kr = key_ref.to_owned();
        self.with_session(move |t| {
            let session = t
                ._module
                .open_rw_session(t.slot)
                .map_err(|e| unavailable(format!("C_OpenSession (read-write): {e}")))?;
            let found = session
                .find_objects(&template(&uri, ObjectClass::PRIVATE_KEY))
                .map_err(|e| refused(&kr, format!("C_FindObjects: {e}")))?;
            let private = match found.as_slice() {
                // Destroyed by an earlier retirement.
                [] => return Ok(()),
                [one] => *one,
                _ => return Err(refused(&kr, "the URI names more than one private key")),
            };
            if session
                .update_attributes(private, &[Attribute::Sign(false)])
                .is_ok()
                && bool_attr_sign(&session, private) == Some(false)
            {
                return Ok(());
            }
            session
                .destroy_object(private)
                .map_err(|e| refused(&kr, format!("C_DestroyObject: {e}")))
        })
        .await
    }
}

fn bool_attr_sign(session: &Session, handle: ObjectHandle) -> Option<bool> {
    session
        .get_attributes(handle, &[AttributeType::Sign])
        .ok()?
        .into_iter()
        .find_map(|a| match a {
            Attribute::Sign(b) => Some(b),
            _ => None,
        })
}

/// The EC point of a `CKA_EC_POINT` value: a DER OCTET STRING around it, or
/// the raw point (tokens differ).
fn ec_point(value: &[u8]) -> Vec<u8> {
    if value.len() >= 2
        && value[0] == 0x04
        && matches!(value[1], 32 | 65)
        && value[1] as usize == value.len() - 2
    {
        // An OCTET STRING of a short length whose content is the point.
        return value[2..].to_vec();
    }
    if value.len() >= 3
        && value[0] == 0x04
        && value[1] == 0x81
        && value[2] as usize == value.len() - 3
    {
        return value[3..].to_vec();
    }
    value.to_vec()
}

#[async_trait::async_trait]
impl KeySigner for Pkcs11 {
    /// `key_ref` names the private key and its public key (the same label
    /// or id): P-256 (`CKM_ECDSA`) or Ed25519 (`CKM_EDDSA`).
    async fn public_key(&self, key_ref: &str) -> Result<PublicKey, BackendError> {
        let uri = Pkcs11Uri::parse(key_ref).map_err(|why| refused(key_ref, why))?;
        let kr = key_ref.to_owned();
        self.with_session(move |t| {
            let public = find_one(&t.session, &uri, ObjectClass::PUBLIC_KEY, &kr)?;
            let attrs = t
                .session
                .get_attributes(public, &[AttributeType::EcParams, AttributeType::EcPoint])
                .map_err(|e| refused(&kr, format!("C_GetAttributeValue: {e}")))?;
            let (mut params, mut point) = (Vec::new(), Vec::new());
            for a in attrs {
                match a {
                    Attribute::EcParams(p) => params = p,
                    Attribute::EcPoint(p) => point = ec_point(&p),
                    _ => {}
                }
            }
            let (algorithm, spki) = if params == P256_PARAMS {
                (
                    SigningAlgorithm::EcdsaP256Sha256,
                    signing::p256_spki(&point),
                )
            } else if params == ED25519_OID || params.ends_with(b"edwards25519") {
                (SigningAlgorithm::Ed25519, signing::ed25519_spki(&point))
            } else {
                return Err(refused(&kr, "the key is neither P-256 nor Ed25519"));
            };
            let spki = spki.ok_or_else(|| refused(&kr, "the public point does not decode"))?;
            Ok(PublicKey {
                key_ref: uri.canonical(),
                algorithm,
                spki_der: spki,
            })
        })
        .await
    }

    async fn sign(
        &self,
        key_ref: &str,
        algorithm: SigningAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        let uri = Pkcs11Uri::parse(key_ref).map_err(|why| refused(key_ref, why))?;
        let kr = key_ref.to_owned();
        let message = message.to_vec();
        self.with_session(move |t| {
            let private = find_one(&t.session, &uri, ObjectClass::PRIVATE_KEY, &kr)?;
            let sig = match algorithm {
                SigningAlgorithm::EcdsaP256Sha256 => t
                    .session
                    .sign(&Mechanism::Ecdsa, private, &crate::crypto::sha256(&message))
                    .map_err(|e| refused(&kr, format!("C_Sign: {e}")))?,
                SigningAlgorithm::Ed25519 => t
                    .session
                    .sign(
                        &Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)),
                        private,
                        &message,
                    )
                    .map_err(|e| refused(&kr, format!("C_Sign: {e}")))?,
            };
            if sig.len() != 64 {
                return Err(refused(&kr, "the signature is not 64 bytes"));
            }
            Ok(sig)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ec_points_are_unwrapped_from_octet_strings() {
        let mut point = vec![0x04];
        point.extend_from_slice(&[1u8; 64]);
        let mut der = vec![0x04, 65];
        der.extend_from_slice(&point);
        assert_eq!(ec_point(&der), point);
        assert_eq!(ec_point(&point), point);
        let mut long = vec![0x04, 0x81, 65];
        long.extend_from_slice(&point);
        assert_eq!(ec_point(&long), point);
    }
}
