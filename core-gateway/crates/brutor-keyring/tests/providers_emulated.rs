// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The provider backends against the real servers' emulators: LocalStack
//! (AWS KMS), a Vault dev server (Transit), Lowkey Vault (Azure Key Vault)
//! and SoftHSM (PKCS#11). Each test wraps and unwraps, is refused under
//! another AAD, an altered blob and an untrusted key, reports its health,
//! carries a keyring through a load and re-wraps between the local backend
//! and the provider, and signs with the backend's asymmetric keys.
//!
//! `crates/brutor-keyring/interop/run.sh` starts the emulators and sets the
//! variables read here; without them a test is skipped and says so, unless
//! the run says the emulators are there (`BRUTOR_TEST_KEYRING_BACKENDS=required`):
//! then it fails. With `BRUTOR_TEST_KEYRING_INTEROP_DIR` set, each test also
//! writes a root its backend wrapped (`rust-<backend>.json`) and unwraps the
//! one the Control Plane's keyring wrapped (`python-<backend>.json`), when
//! the run has made it (`BRUTOR_TEST_KEYRING_INTEROP=required`: it must have).

use std::path::PathBuf;
use std::sync::Arc;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use brutor_keyring::keyring::root_aad;
use brutor_keyring::providers::{self, Connect, uri::Pkcs11Uri};
use brutor_keyring::signing::SigningAlgorithm;
use brutor_keyring::{
    BackendError, Backends, KeyBackend, Keyring, LocalBackend, MemorySink, Protection, Purpose,
    WrappedKey, envelope, rotation,
};

const MASTER: &[u8] = b"0123456789abcdef0123456789abcdef-providers-emulated";

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The variables of one emulator, or `None` (skipped, said so) unless the
/// run promised them.
fn fixture(backend: &str, names: &[&str]) -> Option<Vec<String>> {
    let values: Vec<Option<String>> = names.iter().map(|n| var(n)).collect();
    if values.iter().all(Option::is_some) {
        return Some(values.into_iter().map(Option::unwrap).collect());
    }
    let missing: Vec<&str> = names
        .iter()
        .zip(&values)
        .filter(|(_, v)| v.is_none())
        .map(|(n, _)| *n)
        .collect();
    if var("BRUTOR_TEST_KEYRING_BACKENDS").as_deref() == Some("required") {
        panic!(
            "BRUTOR_TEST_KEYRING_BACKENDS=required and the {backend} emulator is not set up: {missing:?}"
        );
    }
    eprintln!(
        "SKIPPED: the {backend} emulator is not set up ({missing:?}); run crates/brutor-keyring/interop/run.sh"
    );
    None
}

fn suffix() -> String {
    brutor_keyring::secret::random_bytes(4)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The checks every backend passes.
/// A backend of the same configuration that also trusts a key: the one the
/// Control Plane's test wrapped its vector under (each test makes its own).
type Trusting = Box<
    dyn Fn(
            String,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Arc<dyn KeyBackend>> + Send>>
        + Send
        + Sync,
>;

async fn exercise(
    backend: Arc<dyn KeyBackend>,
    untrusted: WrappedKey,
    expect: Protection,
    trusting: Trusting,
) {
    let name = backend.name().to_owned();
    let key_ref = backend.default_key_ref().unwrap();

    let health = backend.health().await;
    assert!(health.healthy, "{name}: {health:?}");
    assert_eq!(health.protection, expect, "{name}: {health:?}");

    let aad = root_aad("kr-emulated01");
    let wrapped = backend
        .wrap(&key_ref, b"thirty-two bytes of root key ok!", &aad)
        .await
        .unwrap();
    assert_eq!(wrapped.backend, name);
    assert_eq!(
        backend.unwrap(&wrapped, &aad).await.unwrap().as_slice(),
        b"thirty-two bytes of root key ok!"
    );
    // Another version's AAD, an altered blob, an untrusted key: refused.
    let other = backend.unwrap(&wrapped, &root_aad("kr-emulated02")).await;
    assert!(
        matches!(other, Err(BackendError::Refused { .. })),
        "{name}: {other:?}"
    );
    let mut altered = wrapped.clone();
    let mid = altered.blob.len() / 2;
    altered.blob[mid] ^= 0x01;
    assert!(
        backend.unwrap(&altered, &aad).await.is_err(),
        "{name}: an altered blob unwrapped"
    );
    let refused = backend.unwrap(&untrusted, &aad).await.unwrap_err();
    assert!(
        refused.to_string().contains("neither the configured"),
        "{name}: {refused}"
    );

    // A keyring under the backend, sealed with, re-wrapped to the local
    // backend and back: the same root opens the same value throughout.
    let sink = MemorySink::new();
    let local: Arc<dyn KeyBackend> = Arc::new(LocalBackend::new(MASTER).unwrap());
    let local_ref = local.default_key_ref().unwrap();
    let backends = Backends::new().with(local.clone()).with(backend.clone());
    let mut doc = rotation::init(backend.as_ref(), &key_ref, 1, &sink)
        .await
        .unwrap();
    let ring = Keyring::load(&doc, &backends, "test", &sink).await.unwrap();
    let sealed =
        envelope::seal(&ring, Purpose::AtRest, b"ctx", b"kept across re-wraps", 2).unwrap();
    assert_eq!(
        rotation::rewrap(&mut doc, &backends, local.as_ref(), &local_ref, &sink)
            .await
            .unwrap(),
        1
    );
    let ring = Keyring::load(&doc, &Backends::new().with(local.clone()), "test", &sink)
        .await
        .unwrap();
    assert_eq!(
        envelope::open(&ring, Purpose::AtRest, b"ctx", &sealed)
            .unwrap()
            .as_slice(),
        b"kept across re-wraps"
    );
    assert_eq!(
        rotation::rewrap(&mut doc, &backends, backend.as_ref(), &key_ref, &sink)
            .await
            .unwrap(),
        1
    );
    let only_provider = Backends::new().with(backend.clone());
    let ring = Keyring::load(&doc, &only_provider, "test", &sink)
        .await
        .unwrap();
    assert_eq!(
        envelope::open(&ring, Purpose::AtRest, b"ctx", &sealed)
            .unwrap()
            .as_slice(),
        b"kept across re-wraps"
    );
    assert!(sink.names().contains(&"root_rewrapped"));

    interop(backend.as_ref(), trusting).await;
}

/// The cross-language vectors: a root this backend wraps for the Control
/// Plane to unwrap, and one it wrapped for this crate to unwrap.
async fn interop(backend: &dyn KeyBackend, trusting: Trusting) {
    let Some(dir) = var("BRUTOR_TEST_KEYRING_INTEROP_DIR").map(PathBuf::from) else {
        return;
    };
    let name = backend.name();
    let aad = root_aad("kr-interop0001");
    let root = brutor_keyring::secret::random_bytes(32).unwrap();
    let wrapped = backend
        .wrap(&backend.default_key_ref().unwrap(), &root, &aad)
        .await
        .unwrap();
    let out = serde_json::json!({
        "backend": wrapped.backend, "key_ref": wrapped.key_ref,
        "blob": STANDARD.encode(&wrapped.blob), "aad": STANDARD.encode(&aad), "root": STANDARD.encode(&root),
    });
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(format!("rust-{name}.json")),
        serde_json::to_vec_pretty(&out).unwrap(),
    )
    .unwrap();

    let theirs = dir.join(format!("python-{name}.json"));
    if !theirs.exists() {
        if var("BRUTOR_TEST_KEYRING_INTEROP").as_deref() == Some("required") {
            panic!(
                "{name}: {} is missing (the Control Plane's pass did not run)",
                theirs.display()
            );
        }
        eprintln!(
            "SKIPPED: {name}: no Control Plane vector yet ({})",
            theirs.display()
        );
        return;
    }
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&theirs).unwrap()).unwrap();
    let s = |k: &str| v[k].as_str().unwrap().to_owned();
    let wrapped = WrappedKey {
        backend: s("backend"),
        key_ref: s("key_ref"),
        blob: STANDARD.decode(s("blob")).unwrap(),
    };
    let aad = STANDARD.decode(s("aad")).unwrap();
    let root = trusting(wrapped.key_ref.clone())
        .await
        .unwrap(&wrapped, &aad)
        .await
        .unwrap();
    assert_eq!(
        root.as_slice(),
        STANDARD.decode(s("root")).unwrap(),
        "{name}: the Control Plane's root"
    );
    eprintln!(
        "INTEROP: {name}: unwrapped the Control Plane's root ({})",
        wrapped.key_ref
    );
}

fn verify(algorithm: SigningAlgorithm, spki: &[u8], message: &[u8], sig: &[u8]) {
    let (alg, raw): (
        &'static dyn aws_lc_rs::signature::VerificationAlgorithm,
        &[u8],
    ) = match algorithm {
        SigningAlgorithm::EcdsaP256Sha256 => (&ECDSA_P256_SHA256_FIXED, &spki[26..]),
        SigningAlgorithm::Ed25519 => (&ED25519, &spki[12..]),
    };
    UnparsedPublicKey::new(alg, raw)
        .verify(message, sig)
        .expect("the signature verifies under the public key");
    let mut bad = message.to_vec();
    bad.push(0);
    assert!(UnparsedPublicKey::new(alg, raw).verify(&bad, sig).is_err());
}

async fn signs(backend: &Arc<dyn KeyBackend>, key_ref: &str, algorithm: SigningAlgorithm) {
    let signer = backend.signer().expect("the backend signs");
    let public = signer.public_key(key_ref).await.unwrap();
    assert_eq!(public.algorithm, algorithm, "{key_ref}");
    let message = b"an evidence statement to sign";
    let sig = signer.sign(key_ref, algorithm, message).await.unwrap();
    assert_eq!(sig.len(), 64);
    verify(algorithm, &public.spki_der, message, &sig);
    let other = match algorithm {
        SigningAlgorithm::EcdsaP256Sha256 => SigningAlgorithm::Ed25519,
        SigningAlgorithm::Ed25519 => SigningAlgorithm::EcdsaP256Sha256,
    };
    assert!(
        signer.sign(key_ref, other, message).await.is_err(),
        "{key_ref}: signed under another algorithm"
    );
    #[cfg(feature = "cose")]
    cose_signs(backend.clone(), key_ref, algorithm).await;
}

/// A signing key the backend creates (a tenant's evidence key): it signs
/// under the public half the creation answered, a second key of the name is
/// refused (where keys have names), and once retired it signs nothing more
/// while its public half stays readable. Retiring again succeeds.
async fn creates(backend: &Arc<dyn KeyBackend>, algorithm: SigningAlgorithm, named: bool) {
    use brutor_keyring::signing::NewSigningKey;
    let creator = backend.creator().expect("the backend creates signing keys");
    assert!(!creator.location().is_empty());
    let spec = NewSigningKey {
        name: format!("brutor-evidence-test-{}", suffix()),
        algorithm,
        description: "an emulated tenant evidence key".into(),
        labels: vec![("brutor-purpose".into(), "evidence".into())],
    };
    let public = creator
        .create_signing_key(&spec)
        .await
        .unwrap_or_else(|e| panic!("{}: {e}", spec.name));
    assert_eq!(public.algorithm, algorithm);
    signs(backend, &public.key_ref, algorithm).await;
    if named {
        let again = creator.create_signing_key(&spec).await;
        assert!(again.is_err(), "{}: created twice", spec.name);
    }
    let mut bad = spec.clone();
    bad.name = "Not A Name".into();
    assert!(creator.create_signing_key(&bad).await.is_err());

    creator.retire_signing_key(&public.key_ref).await.unwrap();
    let signer = backend.signer().unwrap();
    assert!(
        signer
            .sign(&public.key_ref, algorithm, b"after retirement")
            .await
            .is_err(),
        "{}: a retired key signed",
        public.key_ref
    );
    let still = signer.public_key(&public.key_ref).await;
    if let Ok(p) = still {
        assert_eq!(p.spki_der, public.spki_der);
    }
    creator.retire_signing_key(&public.key_ref).await.unwrap();
}

/// The key as the evidence key: COSE_Sign1 statements signed inside the
/// backend (EdDSA, or ES256 for P-256), the kid the key's normal form, and
/// every signature verifying under the public half alone.
#[cfg(feature = "cose")]
async fn cose_signs(backend: Arc<dyn KeyBackend>, key_ref: &str, algorithm: SigningAlgorithm) {
    use brutor_cose::key::CoseSigner as _;
    use brutor_cose::sign1::{self, alg};
    let key = brutor_keyring::cose::CoseKey::connect(backend, key_ref)
        .await
        .unwrap_or_else(|e| panic!("{key_ref}: {e}"));
    let want = match algorithm {
        SigningAlgorithm::EcdsaP256Sha256 => alg::ES256,
        SigningAlgorithm::Ed25519 => alg::EDDSA,
    };
    assert_eq!(key.public_key().alg(), want, "{key_ref}");
    // Several signatures: ECDSA's are randomised in most backends, and each
    // must come out in the one (low-S) form and verify.
    for i in 0..3u8 {
        let s = sign1::sign(vec![], vec![], Some(&[i; 32]), &key)
            .await
            .unwrap_or_else(|e| panic!("{key_ref}: {e}"));
        let raw = s.encode().unwrap();
        let d = sign1::CoseSign1::decode(&raw).unwrap();
        assert_eq!(d.alg(), Some(want));
        let named = d.kid_key().unwrap();
        assert_eq!(&named, key.public_key());
        d.verify(&named, None).unwrap();
        let mut tampered = d.clone();
        tampered.payload = Some(vec![i ^ 1; 32]);
        assert!(tampered.verify(&named, None).is_err());
    }
}

// ── AWS KMS (LocalStack) ────────────────────────────────────────────────

#[cfg(feature = "aws-kms")]
#[tokio::test]
async fn aws_kms_on_localstack() {
    use aws_sdk_kms::config::{BehaviorVersion, Credentials, Region};
    use aws_sdk_kms::types::{KeySpec, KeyUsageType};
    let Some(v) = fixture("AWS KMS", &["BRUTOR_TEST_KEYRING_AWS_ENDPOINT"]) else {
        return;
    };
    let endpoint = v[0].clone();
    let sdk = aws_config::defaults(BehaviorVersion::latest())
        .region(Region::new("us-east-1"))
        .credentials_provider(Credentials::new("test", "test", None, None, "emulator"))
        .endpoint_url(&endpoint)
        .load()
        .await;
    let admin = aws_sdk_kms::Client::new(&sdk);
    let create = |spec: KeySpec, usage: KeyUsageType| {
        let admin = admin.clone();
        async move {
            admin
                .create_key()
                .key_spec(spec)
                .key_usage(usage)
                .send()
                .await
                .unwrap()
                .key_metadata()
                .unwrap()
                .arn()
                .unwrap()
                .to_owned()
        }
    };
    let key = create(KeySpec::SymmetricDefault, KeyUsageType::EncryptDecrypt).await;
    let next = create(KeySpec::SymmetricDefault, KeyUsageType::EncryptDecrypt).await;
    let alias = format!("alias/brutor-k2-{}", suffix());
    admin
        .create_alias()
        .alias_name(&alias)
        .target_key_id(&key)
        .send()
        .await
        .unwrap();
    let settings = |key_id: &str, previous: Vec<String>| providers::AwsKmsSettings {
        key_id: key_id.to_owned(),
        region: Some("us-east-1".into()),
        endpoint: Some(endpoint.clone()),
        previous,
    };
    // The alias resolves to the key's ARN; every wrap names the ARN.
    let backend = providers::aws_kms::AwsKms::connect_with(settings(&alias, vec![]), sdk.clone())
        .await
        .unwrap();
    assert_eq!(backend.key_arn(), key);
    let other = providers::aws_kms::AwsKms::connect_with(settings(&next, vec![]), sdk.clone())
        .await
        .unwrap();
    let untrusted = other
        .wrap(&next, &[7u8; 32], &root_aad("kr-emulated01"))
        .await
        .unwrap();
    // A previous key is trusted once it is listed.
    let listed =
        providers::aws_kms::AwsKms::connect_with(settings(&alias, vec![next.clone()]), sdk.clone())
            .await
            .unwrap();
    assert_eq!(
        listed
            .unwrap(&untrusted, &root_aad("kr-emulated01"))
            .await
            .unwrap()
            .as_slice(),
        &[7u8; 32]
    );
    let backend: Arc<dyn KeyBackend> = Arc::new(backend);
    let (alias2, endpoint2, sdk2) = (alias.clone(), endpoint.clone(), sdk.clone());
    let trusting: Trusting = Box::new(move |k| {
        let s = providers::AwsKmsSettings {
            key_id: alias2.clone(),
            region: Some("us-east-1".into()),
            endpoint: Some(endpoint2.clone()),
            previous: vec![k],
        };
        let sdk = sdk2.clone();
        Box::pin(async move {
            Arc::new(
                providers::aws_kms::AwsKms::connect_with(s, sdk)
                    .await
                    .unwrap(),
            ) as Arc<dyn KeyBackend>
        })
    });
    exercise(backend.clone(), untrusted, Protection::Hsm, trusting).await;

    let signing = create(KeySpec::EccNistP256, KeyUsageType::SignVerify).await;
    signs(&backend, &signing, SigningAlgorithm::EcdsaP256Sha256).await;
    // KMS keys have no names: a second key of a name is another key.
    creates(&backend, SigningAlgorithm::EcdsaP256Sha256, false).await;
    // A disabled key is unhealthy, with the reason.
    admin.disable_key().key_id(&key).send().await.unwrap();
    let h = backend.health().await;
    assert!(!h.healthy && h.detail.contains("Disabled"), "{h:?}");
    admin.enable_key().key_id(&key).send().await.unwrap();
}

// ── Vault Transit (dev server) ──────────────────────────────────────────

#[cfg(feature = "vault-transit")]
async fn vault_admin(
    addr: &str,
    root: &str,
    method: reqwest::Method,
    path: &str,
    body: serde_json::Value,
) -> serde_json::Value {
    let r = reqwest::Client::new()
        .request(method, format!("{addr}/v1/{path}"))
        .header("X-Vault-Token", root)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = r.status();
    let text = r.text().await.unwrap();
    assert!(
        status.is_success() || text.contains("path is already in use"),
        "{path}: {status} {text}"
    );
    serde_json::from_str(&text).unwrap_or(serde_json::Value::Null)
}

#[cfg(feature = "vault-transit")]
#[tokio::test]
async fn vault_transit_on_a_dev_server() {
    use reqwest::Method;
    let Some(v) = fixture(
        "Vault",
        &[
            "BRUTOR_TEST_KEYRING_VAULT_ADDR",
            "BRUTOR_TEST_KEYRING_VAULT_ROOT_TOKEN",
        ],
    ) else {
        return;
    };
    let (addr, root) = (v[0].clone(), v[1].clone());
    let s = suffix();
    let mount = format!("k2transit{s}");
    vault_admin(
        &addr,
        &root,
        Method::POST,
        &format!("sys/mounts/{mount}"),
        serde_json::json!({"type": "transit"}),
    )
    .await;
    for (name, body) in [
        ("root", serde_json::json!({"type": "aes256-gcm96"})),
        ("next", serde_json::json!({"type": "aes256-gcm96"})),
        (
            "exportable",
            serde_json::json!({"type": "aes256-gcm96", "exportable": true}),
        ),
        ("sign-p256", serde_json::json!({"type": "ecdsa-p256"})),
        ("sign-ed", serde_json::json!({"type": "ed25519"})),
    ] {
        vault_admin(
            &addr,
            &root,
            Method::POST,
            &format!("{mount}/keys/{name}"),
            body,
        )
        .await;
    }
    // AppRole: a role whose policy reaches this mount only.
    vault_admin(
        &addr,
        &root,
        Method::POST,
        "sys/auth/approle",
        serde_json::json!({"type": "approle"}),
    )
    .await;
    let policy =
        format!("path \"{mount}/*\" {{ capabilities = [\"create\", \"read\", \"update\"] }}");
    vault_admin(
        &addr,
        &root,
        Method::PUT,
        &format!("sys/policies/acl/k2-{s}"),
        serde_json::json!({"policy": policy}),
    )
    .await;
    vault_admin(
        &addr,
        &root,
        Method::POST,
        &format!("auth/approle/role/k2-{s}"),
        serde_json::json!({"token_policies": [format!("k2-{s}")], "token_ttl": "20m"}),
    )
    .await;
    let role_id = vault_admin(
        &addr,
        &root,
        Method::GET,
        &format!("auth/approle/role/k2-{s}/role-id"),
        serde_json::json!({}),
    )
    .await["data"]["role_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let secret_id = vault_admin(
        &addr,
        &root,
        Method::POST,
        &format!("auth/approle/role/k2-{s}/secret-id"),
        serde_json::json!({}),
    )
    .await["data"]["secret_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = std::env::temp_dir().join(format!("k2-vault-{s}"));
    std::fs::create_dir_all(&dir).unwrap();
    let secret_file = dir.join("secret-id");
    std::fs::write(&secret_file, &secret_id).unwrap();

    let settings = |key: &str, previous: Vec<String>| providers::VaultTransitSettings {
        addr: addr.clone(),
        namespace: None,
        mount: mount.clone(),
        key: key.to_owned(),
        auth: providers::VaultAuth::AppRole {
            mount: "approle".into(),
            role_id: role_id.clone(),
            secret_id_file: secret_file.clone(),
        },
        previous,
    };
    let connect = Connect::default();
    let backend =
        providers::vault_transit::VaultTransit::connect(settings("root", vec![]), &connect)
            .unwrap();
    let other = providers::vault_transit::VaultTransit::connect(settings("next", vec![]), &connect)
        .unwrap();
    let untrusted = other
        .wrap(
            &format!("{mount}/keys/next"),
            &[7u8; 32],
            &root_aad("kr-emulated01"),
        )
        .await
        .unwrap();
    let backend: Arc<dyn KeyBackend> = Arc::new(backend);
    let (addr2, root2, mount2) = (addr.clone(), root.clone(), mount.clone());
    let trusting: Trusting = Box::new(move |k| {
        let s = providers::VaultTransitSettings {
            addr: addr2.clone(),
            namespace: None,
            mount: mount2.clone(),
            key: "root".into(),
            auth: providers::VaultAuth::Token(root2.clone()),
            previous: vec![k],
        };
        Box::pin(async move {
            Arc::new(
                providers::vault_transit::VaultTransit::connect(s, &Connect::default()).unwrap(),
            ) as Arc<dyn KeyBackend>
        })
    });
    exercise(backend.clone(), untrusted, Protection::Software, trusting).await;

    // A rotation of the Transit key: old wraps still unwrap; new wraps use v2.
    let before = backend
        .wrap(&format!("{mount}/keys/root"), &[1u8; 32], b"a")
        .await
        .unwrap();
    vault_admin(
        &addr,
        &root,
        Method::POST,
        &format!("{mount}/keys/root/rotate"),
        serde_json::json!({}),
    )
    .await;
    let after = backend
        .wrap(&format!("{mount}/keys/root"), &[1u8; 32], b"a")
        .await
        .unwrap();
    assert!(before.blob.starts_with(b"vault:v1:") && after.blob.starts_with(b"vault:v2:"));
    assert_eq!(
        backend.unwrap(&before, b"a").await.unwrap().as_slice(),
        &[1u8; 32]
    );

    // An exportable key is unhealthy: its material could leave Vault.
    let exportable =
        providers::vault_transit::VaultTransit::connect(settings("exportable", vec![]), &connect)
            .unwrap();
    let h = exportable.health().await;
    assert!(!h.healthy && h.detail.contains("exportable"), "{h:?}");
    // A wrong secret id: the log-in is refused, by name.
    std::fs::write(&secret_file, "not-the-secret-id").unwrap();
    let fresh = providers::vault_transit::VaultTransit::connect(settings("root", vec![]), &connect)
        .unwrap();
    let h = fresh.health().await;
    assert!(!h.healthy, "{h:?}");
    std::fs::write(&secret_file, &secret_id).unwrap();

    signs(
        &backend,
        &format!("{mount}/keys/sign-p256/1"),
        SigningAlgorithm::EcdsaP256Sha256,
    )
    .await;
    signs(
        &backend,
        &format!("{mount}/keys/sign-ed/1"),
        SigningAlgorithm::Ed25519,
    )
    .await;
    creates(&backend, SigningAlgorithm::EcdsaP256Sha256, true).await;
    creates(&backend, SigningAlgorithm::Ed25519, true).await;
    std::fs::remove_dir_all(&dir).ok();
}

// ── Azure Key Vault (Lowkey Vault) ──────────────────────────────────────

#[cfg(feature = "azure-key-vault")]
#[tokio::test]
async fn azure_key_vault_on_lowkey_vault() {
    let Some(v) = fixture(
        "Azure Key Vault",
        &[
            "BRUTOR_TEST_KEYRING_AZURE_VAULT",
            "BRUTOR_TEST_KEYRING_AZURE_IDENTITY_ENDPOINT",
            "BRUTOR_TEST_KEYRING_AZURE_CA",
        ],
    ) else {
        return;
    };
    let (vault, identity, ca) = (v[0].clone(), v[1].clone(), v[2].clone());
    let pem = std::fs::read(&ca).unwrap();
    let admin = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&pem).unwrap())
        .build()
        .unwrap();
    let s = suffix();
    let create = |name: String, body: serde_json::Value| {
        let admin = admin.clone();
        let vault = vault.clone();
        async move {
            let r = admin
                .post(format!("{vault}/keys/{name}/create?api-version=7.4"))
                .bearer_auth("emulator")
                .json(&body)
                .send()
                .await
                .unwrap();
            assert!(
                r.status().is_success(),
                "{name}: {}",
                r.text().await.unwrap()
            );
        }
    };
    // Lowkey Vault checks the encrypt and decrypt operations on wrapKey and
    // unwrapKey (Key Vault checks wrapKey and unwrapKey): the wrapping keys
    // carry both.
    create(format!("root-{s}"), serde_json::json!({"kty": "RSA-HSM", "key_size": 2048, "key_ops": ["wrapKey", "unwrapKey", "encrypt", "decrypt"]})).await;
    create(format!("next-{s}"), serde_json::json!({"kty": "RSA", "key_size": 2048, "key_ops": ["wrapKey", "unwrapKey", "encrypt", "decrypt"]})).await;
    create(
        format!("signonly-{s}"),
        serde_json::json!({"kty": "RSA", "key_size": 2048, "key_ops": ["sign", "verify"]}),
    )
    .await;
    create(
        format!("sign-{s}"),
        serde_json::json!({"kty": "EC", "crv": "P-256", "key_ops": ["sign", "verify"]}),
    )
    .await;

    let connect = Connect {
        extra_roots_pem: Some(pem.clone()),
    };
    let settings = |name: &str| providers::AzureKeyVaultSettings {
        key_id: format!("{vault}/keys/{name}"),
        authority_host: "https://login.microsoftonline.com".into(),
        credential: providers::AzureCredential::ManagedIdentity {
            client_id: None,
            endpoint: Some((identity.clone(), "emulator-identity-header".into())),
        },
        previous: vec![],
    };
    let backend =
        providers::azure_kv::AzureKeyVault::connect(settings(&format!("root-{s}")), &connect)
            .unwrap();
    let other =
        providers::azure_kv::AzureKeyVault::connect(settings(&format!("next-{s}")), &connect)
            .unwrap();
    let untrusted = other
        .wrap(
            &format!("{vault}/keys/next-{s}"),
            &[7u8; 32],
            &root_aad("kr-emulated01"),
        )
        .await
        .unwrap();
    assert!(
        untrusted
            .key_ref
            .starts_with(&format!("{vault}/keys/next-{s}/")),
        "{}",
        untrusted.key_ref
    );
    let backend: Arc<dyn KeyBackend> = Arc::new(backend);
    let base = settings(&format!("root-{s}"));
    let connect2 = connect.clone();
    let trusting: Trusting = Box::new(move |k| {
        let mut s = base.clone();
        s.previous = vec![k];
        let connect = connect2.clone();
        Box::pin(async move {
            Arc::new(providers::azure_kv::AzureKeyVault::connect(s, &connect).unwrap())
                as Arc<dyn KeyBackend>
        })
    });
    exercise(backend.clone(), untrusted, Protection::Hsm, trusting).await;

    // A key that may not wrap is unhealthy, by reason.
    let sign_only =
        providers::azure_kv::AzureKeyVault::connect(settings(&format!("signonly-{s}")), &connect)
            .unwrap();
    let h = sign_only.health().await;
    assert!(!h.healthy && h.detail.contains("wrapKey"), "{h:?}");

    let sign_key = admin
        .get(format!("{vault}/keys/sign-{s}?api-version=7.4"))
        .bearer_auth("emulator")
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap()["key"]["kid"]
        .as_str()
        .unwrap()
        .to_owned();
    let signer = backend.signer().unwrap();
    let public = signer.public_key(&sign_key).await.unwrap();
    let sig = signer
        .sign(
            &sign_key,
            SigningAlgorithm::EcdsaP256Sha256,
            b"an evidence statement",
        )
        .await
        .unwrap();
    verify(
        SigningAlgorithm::EcdsaP256Sha256,
        &public.spki_der,
        b"an evidence statement",
        &sig,
    );
    assert!(
        signer
            .sign(&sign_key, SigningAlgorithm::Ed25519, b"x")
            .await
            .is_err()
    );
    creates(&backend, SigningAlgorithm::EcdsaP256Sha256, true).await;
    // Key Vault has no Ed25519.
    let ed = brutor_keyring::signing::NewSigningKey {
        name: format!("brutor-evidence-ed-{}", suffix()),
        algorithm: SigningAlgorithm::Ed25519,
        description: String::new(),
        labels: Vec::new(),
    };
    assert!(
        backend
            .creator()
            .unwrap()
            .create_signing_key(&ed)
            .await
            .is_err()
    );
}

// ── PKCS#11 (SoftHSM) ───────────────────────────────────────────────────

#[cfg(feature = "pkcs11")]
#[tokio::test]
async fn pkcs11_on_softhsm() {
    let Some(v) = fixture(
        "PKCS#11",
        &[
            "BRUTOR_TEST_KEYRING_PKCS11_MODULE",
            "BRUTOR_TEST_KEYRING_PKCS11_TOKEN",
            "BRUTOR_TEST_KEYRING_PKCS11_PIN",
        ],
    ) else {
        return;
    };
    let (module, token, pin) = (PathBuf::from(&v[0]), v[1].clone(), v[2].clone());
    // The setup made these objects on the token (interop/softhsm-setup.sh).
    let uri =
        |object: &str| Pkcs11Uri::parse(&format!("pkcs11:token={token};object={object}")).unwrap();
    let settings = |object: &str, previous: Vec<Pkcs11Uri>| providers::Pkcs11Settings {
        module: module.clone(),
        key: uri(object),
        pin: pin.clone(),
        previous,
    };
    let backend = providers::pkcs11::Pkcs11::connect(settings("brutor-root", vec![]))
        .await
        .unwrap();
    let other = providers::pkcs11::Pkcs11::connect(settings("brutor-next", vec![]))
        .await
        .unwrap();
    let untrusted = other
        .wrap(
            &uri("brutor-next").canonical(),
            &[7u8; 32],
            &root_aad("kr-emulated01"),
        )
        .await
        .unwrap();
    let backend: Arc<dyn KeyBackend> = Arc::new(backend);
    let base = settings("brutor-root", vec![]);
    let trusting: Trusting = Box::new(move |k| {
        let mut s = base.clone();
        s.previous = vec![Pkcs11Uri::parse(&k).unwrap()];
        Box::pin(async move {
            Arc::new(providers::pkcs11::Pkcs11::connect(s).await.unwrap()) as Arc<dyn KeyBackend>
        })
    });
    exercise(backend.clone(), untrusted, Protection::Software, trusting).await;

    // A key that could leave the token is refused.
    let extractable = providers::pkcs11::Pkcs11::connect(settings("brutor-extractable", vec![]))
        .await
        .unwrap();
    let h = extractable.health().await;
    assert!(!h.healthy && h.detail.contains("extractable"), "{h:?}");
    let err = extractable
        .wrap(&uri("brutor-extractable").canonical(), &[1u8; 32], b"a")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("extractable"), "{err}");

    signs(
        &backend,
        &uri("brutor-sign-p256").canonical(),
        SigningAlgorithm::EcdsaP256Sha256,
    )
    .await;
    signs(
        &backend,
        &uri("brutor-sign-ed25519").canonical(),
        SigningAlgorithm::Ed25519,
    )
    .await;
    creates(&backend, SigningAlgorithm::EcdsaP256Sha256, true).await;
    creates(&backend, SigningAlgorithm::Ed25519, true).await;
}

/// A wrong PIN is refused at connect. Its own test: the log-in state is the
/// process's, per token, and a process that logged in already is not asked
/// for the PIN again (nextest runs each test in its own process).
#[cfg(feature = "pkcs11")]
#[tokio::test]
async fn pkcs11_refuses_a_wrong_pin() {
    let Some(v) = fixture(
        "PKCS#11",
        &[
            "BRUTOR_TEST_KEYRING_PKCS11_MODULE",
            "BRUTOR_TEST_KEYRING_PKCS11_TOKEN",
            "BRUTOR_TEST_KEYRING_PKCS11_PIN",
        ],
    ) else {
        return;
    };
    let key = Pkcs11Uri::parse(&format!("pkcs11:token={};object=brutor-root", v[1])).unwrap();
    let wrong = providers::Pkcs11Settings {
        module: PathBuf::from(&v[0]),
        key,
        pin: "000000".into(),
        previous: vec![],
    };
    let err = providers::pkcs11::Pkcs11::connect(wrong).await.unwrap_err();
    assert!(err.to_string().contains("C_Login"), "{err}");
}

// ── configuration to backends ───────────────────────────────────────────

#[cfg(feature = "vault-transit")]
#[tokio::test]
async fn configured_backends_check_at_start() {
    let Some(v) = fixture(
        "Vault",
        &[
            "BRUTOR_TEST_KEYRING_VAULT_ADDR",
            "BRUTOR_TEST_KEYRING_VAULT_ROOT_TOKEN",
        ],
    ) else {
        return;
    };
    let (addr, root) = (v[0].clone(), v[1].clone());
    let s = suffix();
    let mount = format!("k2start{s}");
    vault_admin(
        &addr,
        &root,
        reqwest::Method::POST,
        &format!("sys/mounts/{mount}"),
        serde_json::json!({"type": "transit"}),
    )
    .await;
    vault_admin(
        &addr,
        &root,
        reqwest::Method::POST,
        &format!("{mount}/keys/root"),
        serde_json::json!({"type": "aes256-gcm96"}),
    )
    .await;
    let env = std::collections::HashMap::from([
        ("BRUTOR_KEYRING_BACKEND", "vault-transit".to_owned()),
        ("BRUTOR_KEYRING_VAULT_ADDR", addr.clone()),
        ("BRUTOR_KEYRING_VAULT_TRANSIT_MOUNT", mount.clone()),
        ("BRUTOR_KEYRING_VAULT_TRANSIT_KEY", "root".to_owned()),
        ("BRUTOR_KEYRING_VAULT_TOKEN", root.clone()),
    ]);
    let settings = providers::Settings::read(&|n: &str| env.get(n).cloned()).unwrap();
    let configured = providers::ConfiguredBackends::connect(settings.clone(), &Connect::default())
        .await
        .unwrap();
    let results = configured.check_at_start().await.unwrap();
    assert_eq!(results.len(), 1);
    assert!(results[0].healthy);
    // An HSM is required and the Transit key is a software key: refused.
    let mut strict = settings.clone();
    strict.require_hsm = true;
    let strict = providers::ConfiguredBackends::connect(strict, &Connect::default())
        .await
        .unwrap();
    let err = strict.check_at_start().await.unwrap_err();
    assert!(
        err.contains("software") && err.contains("BRUTOR_KEYRING_REQUIRE_HSM_ENABLED"),
        "{err}"
    );
    // A missing key: refused at start with the backend and the reason.
    let mut missing = settings;
    missing.vault_transit.as_mut().unwrap().key = "absent".into();
    let missing = providers::ConfiguredBackends::connect(missing, &Connect::default())
        .await
        .unwrap();
    let err = missing.check_at_start().await.unwrap_err();
    assert!(err.starts_with("vault-transit:"), "{err}");
    let backends = configured.backends(Arc::new(LocalBackend::new(MASTER).unwrap()));
    assert_eq!(
        backends.names(),
        vec!["local".to_owned(), "vault-transit".to_owned()]
    );
}
