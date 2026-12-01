// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A test tool (the live-cloud scenario `kms-backends`): the active key
//! backend of a configuration, read with the crate's own reader, checked
//! and used.
//!
//! ```text
//! backend_probe <config> health            the active backend's health, as JSON
//! backend_probe <config> wrap <file>        wrap a random root for a test key id; write it and the root
//! backend_probe <config> unwrap <file>      unwrap a file another probe (or the Control Plane's) wrote
//! ```
//!
//! `<config>` is a JSON object of the keyring's variables (`BRUTOR_KEYRING_*`)
//! and their values: the probe reads no environment.
//!
//! A file holds the wrapped root, its AAD and the root in clear: it is a
//! test vector of a throwaway key, never a real one.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use brutor_keyring::keyring::root_aad;
use brutor_keyring::providers::{ConfiguredBackends, Connect, Settings};
use brutor_keyring::{KeyBackend, LocalBackend, WrappedKey};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        fail("usage: backend_probe <config> health | wrap <file> | unwrap <file>");
    }
    let config: std::collections::BTreeMap<String, String> = serde_json::from_slice(
        &std::fs::read(args.remove(0)).unwrap_or_else(|e| fail(&e.to_string())),
    )
    .unwrap_or_else(|e| fail(&e.to_string()));
    let settings = Settings::read(&|name: &str| config.get(name).cloned())
        .unwrap_or_else(|e| fail(&e.to_string()));
    let configured = ConfiguredBackends::connect(settings, &Connect::default())
        .await
        .unwrap_or_else(|e| fail(&e.to_string()));
    let local: Arc<dyn KeyBackend> = Arc::new(LocalBackend::new(&[7u8; 32]).unwrap());
    let backends = configured.backends(local);
    let backend = backends
        .get(configured.active())
        .unwrap_or_else(|e| fail(&e.to_string()))
        .clone();
    match args.first().map(String::as_str) {
        Some("health") => println!(
            "{}",
            serde_json::to_string(&backend.health().await).unwrap()
        ),
        Some("wrap") => {
            let aad = root_aad("kr-liveprobe01");
            let root = brutor_keyring::secret::random_bytes(32).unwrap();
            let w = backend
                .wrap(&backend.default_key_ref().unwrap(), &root, &aad)
                .await
                .unwrap_or_else(|e| fail(&e.to_string()));
            let v = serde_json::json!({"backend": w.backend, "key_ref": w.key_ref, "blob": STANDARD.encode(&w.blob),
                                       "aad": STANDARD.encode(&aad), "root": STANDARD.encode(&root)});
            std::fs::write(&args[1], v.to_string()).unwrap();
            println!(
                "{}",
                serde_json::json!({"wrapped": true, "key_ref": w.key_ref})
            );
        }
        Some("unwrap") => {
            let v: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&args[1]).unwrap()).unwrap();
            let s = |k: &str| v[k].as_str().unwrap().to_owned();
            let w = WrappedKey {
                backend: s("backend"),
                key_ref: s("key_ref"),
                blob: STANDARD.decode(s("blob")).unwrap(),
            };
            let b = backends
                .get(&w.backend)
                .unwrap_or_else(|e| fail(&e.to_string()));
            let root = b
                .unwrap(&w, &STANDARD.decode(s("aad")).unwrap())
                .await
                .unwrap_or_else(|e| fail(&e.to_string()));
            let same = root.as_slice() == STANDARD.decode(s("root")).unwrap().as_slice();
            println!(
                "{}",
                serde_json::json!({"unwrapped": same, "key_ref": w.key_ref})
            );
            if !same {
                std::process::exit(1);
            }
        }
        _ => fail("usage: backend_probe <config> health | wrap <file> | unwrap <file>"),
    }
}

fn fail(why: &str) -> ! {
    eprintln!("backend_probe: {why}");
    std::process::exit(1)
}
