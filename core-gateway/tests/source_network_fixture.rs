// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The network, class, client label and sighting key of a call, held to the
//! shared cases in `tests/fixtures/source_network_cases.json`. The control
//! plane derives sightings it has to recover from the audit log with the
//! same rules and reads the same file, so a sighting recovered there is the
//! one the gateway would have recorded.

use brutor_gateway_core::services::source_network::{classify, client_label, prefix, sighting_key};
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/source_network_cases.json");

fn section(name: &str) -> Vec<Value> {
    let fixture: Value = serde_json::from_str(FIXTURE).expect("the fixture is JSON");
    assert_eq!(fixture["schema"], "brutor/source-network-cases/1");
    let cases = fixture[name].as_array().expect("a list of cases").clone();
    assert!(!cases.is_empty(), "{name} is empty");
    cases
}

#[test]
fn every_prefix_case() {
    for case in section("prefix_cases") {
        let ip = case["ip"].as_str().expect("ip");
        let got = ip
            .trim()
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| (prefix(ip), classify(ip).as_str().to_string()));
        let want = case["source_network"].as_str().map(|net| {
            (
                net.to_string(),
                case["network_class"].as_str().expect("a class").to_string(),
            )
        });
        assert_eq!(got, want, "{ip}");
    }
}

#[test]
fn every_client_label_case() {
    for case in section("client_label_cases") {
        let ua = case["user_agent"].as_str();
        assert_eq!(
            client_label(ua),
            case["client_label"].as_str().expect("a label"),
            "{ua:?}"
        );
    }
}

#[test]
fn every_sighting_key_case() {
    for case in section("sighting_key_cases") {
        let kind = case["credential_kind"].as_str().expect("kind");
        let reference = case["credential_ref"].as_str().expect("reference");
        assert_eq!(
            sighting_key(kind, reference).as_deref(),
            case["sighting_key"].as_str(),
            "{kind} {reference}"
        );
    }
}

mod cloud_ranges {
    use super::*;
    use brutor_gateway_core::services::source_network::{Settings, Snapshot};
    use brutor_time::UtcDateTime;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pc-source-network-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Write a set of files byte for byte into an empty directory.
    fn write_set(name: &str, files: &Value) -> PathBuf {
        let dir = temp_dir(name);
        for (file, text) in files.as_object().expect("files") {
            std::fs::write(dir.join(file), text.as_str().expect("text")).unwrap();
        }
        dir
    }

    fn classify_all(snapshot: &Snapshot, cases: &[Value], context: &str) {
        assert!(!cases.is_empty(), "{context}: no classification case");
        for case in cases {
            let ip = case["ip"].as_str().expect("ip");
            let facts = snapshot.facts(ip.parse().expect("an address"));
            assert_eq!(
                (
                    facts.source_network.as_str(),
                    facts.network_class.as_str(),
                    facts.network_label.as_deref()
                ),
                (
                    case["source_network"].as_str().expect("network"),
                    case["network_class"].as_str().expect("class"),
                    case["network_label"].as_str()
                ),
                "{context}: {ip}"
            );
        }
    }

    #[test]
    fn the_base_set_classifies_every_case() {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let dir = write_set("base", &fixture["cloud_range_files"]);
        let now: UtcDateTime = "2026-11-23T12:00:00Z".parse().unwrap();
        let settings = Settings {
            ranges_dir: Some(dir.clone()),
            mmdb_paths: vec![],
        };
        let snapshot = Snapshot::load(&settings, now);
        classify_all(&snapshot, &section("classification_cases"), "base");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn every_directory_variant_reports_and_classifies() {
        for variant in section("cloud_range_variants") {
            let name = variant["name"].as_str().expect("name");
            let dir = write_set(name, &variant["files"]);
            let now: UtcDateTime = variant["clock"].as_str().unwrap().parse().unwrap();
            let settings = Settings {
                ranges_dir: Some(dir.clone()),
                mmdb_paths: vec![],
            };
            let snapshot = Snapshot::load(&settings, now);
            let status = snapshot.status_json(now);
            assert_eq!(
                status["cloud_ranges"], variant["expect_status"],
                "{name}: status"
            );
            let text = status.to_string();
            assert!(
                !text.contains(dir.to_str().unwrap()),
                "{name}: a path in the status"
            );
            classify_all(
                &snapshot,
                variant["classification_cases"].as_array().unwrap(),
                name,
            );
            std::fs::remove_dir_all(dir).ok();
        }
    }
}

#[path = "support/mmdb_writer.rs"]
mod mmdb_writer;

/// A directory of its own for one test.
fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pc-source-network-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

mod operator_databases {
    use super::mmdb_writer::{Data, build, map, s};
    use super::*;
    use brutor_gateway_core::services::source_network::{
        Classification, NetworkClass, Settings, Snapshot,
    };
    use brutor_time::UtcDateTime;
    use std::path::PathBuf;

    fn asn(n: u32) -> Data {
        map(&[
            ("autonomous_system_number", Data::U32(n)),
            (
                "autonomous_system_organization",
                s("An Example Network GmbH"),
            ),
        ])
    }

    fn country(cc: &str) -> Data {
        map(&[("country", map(&[("iso_code", s(cc))]))])
    }

    fn write(dir: &std::path::Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn label(snapshot: &Snapshot, ip: &str) -> (NetworkClass, Option<String>) {
        let facts = snapshot.facts(ip.parse().unwrap());
        (
            facts.network_class,
            facts.network_label.map(|l| l.to_string()),
        )
    }

    fn maxmind_pair(dir: &std::path::Path) -> Vec<PathBuf> {
        let asn_db = build(
            "GeoLite2-ASN",
            &[
                ("203.0.113.0/24", asn(64500)),
                ("192.0.2.0/25", asn(64501)),
                ("192.0.2.128/25", asn(64502)),
                ("2001:db8:100::/40", asn(64503)),
            ],
        );
        let country_db = build(
            "GeoLite2-Country",
            &[
                ("203.0.113.0/24", country("de")),
                ("198.51.100.0/24", country("FR")),
                ("2001:db8::/32", country("NL")),
            ],
        );
        vec![
            write(dir, "asn.mmdb", &asn_db),
            write(dir, "country.mmdb", &country_db),
        ]
    }

    #[test]
    fn maxmind_asn_and_country_in_two_files() {
        let dir = scratch("maxmind");
        let settings = Settings {
            ranges_dir: None,
            mmdb_paths: maxmind_pair(&dir),
        };
        let snapshot = Snapshot::load(&settings, UtcDateTime::now());
        assert_eq!(
            label(&snapshot, "203.0.113.9"),
            (NetworkClass::Other, Some("as64500:DE".into()))
        );
        assert_eq!(label(&snapshot, "198.51.100.9").1.as_deref(), Some("FR"));
        assert_eq!(label(&snapshot, "8.8.8.8").1, None);
        assert_eq!(
            label(&snapshot, "2001:db8:100::1").1.as_deref(),
            Some("as64503:NL")
        );
        // Special ranges carry no label, whatever the database says.
        assert_eq!(label(&snapshot, "10.0.0.1"), (NetworkClass::Private, None));
        // The organisation's name is never in a label.
        let status = snapshot.status_json(UtcDateTime::now());
        assert!(!status.to_string().contains("Example Network"));
        assert!(!status.to_string().contains(dir.to_str().unwrap()));
        assert_eq!(status["mmdb"]["configured"], true);
        assert_eq!(status["mmdb"]["files"][0]["database_type"], "GeoLite2-ASN");
        assert_eq!(status["mmdb"]["files"][0]["build_epoch"], 1_795_132_800u64);
        assert_eq!(status["mmdb"]["files"][1]["loaded"], true);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_network_split_finer_than_a_24_is_labelled_per_address() {
        let dir = scratch("finer");
        let settings = Settings {
            ranges_dir: None,
            mmdb_paths: maxmind_pair(&dir),
        };
        let snapshot = Snapshot::load(&settings, UtcDateTime::now());
        // Repeated, in both orders: the cache must not hand one half's
        // label to the other.
        for _ in 0..3 {
            assert_eq!(label(&snapshot, "192.0.2.5").1.as_deref(), Some("as64501"));
            assert_eq!(
                label(&snapshot, "192.0.2.200").1.as_deref(),
                Some("as64502")
            );
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn ipinfo_combined_files() {
        let dir = scratch("ipinfo");
        let old = build(
            "ipinfo country_asn.mmdb",
            &[(
                "203.0.113.0/24",
                map(&[
                    ("asn", s("AS64510")),
                    ("country", s("US")),
                    ("as_name", s("Example")),
                ]),
            )],
        );
        let lite = build(
            "ipinfo lite.mmdb",
            &[(
                "198.51.100.0/24",
                map(&[
                    ("asn", s("AS64511")),
                    ("country_code", s("GB")),
                    ("country", s("United Kingdom")),
                ]),
            )],
        );
        for (bytes, ip, want) in [
            (old, "203.0.113.1", "as64510:US"),
            (lite, "198.51.100.1", "as64511:GB"),
        ] {
            let settings = Settings {
                ranges_dir: None,
                mmdb_paths: vec![write(&dir, "ipinfo.mmdb", &bytes)],
            };
            let snapshot = Snapshot::load(&settings, UtcDateTime::now());
            assert_eq!(label(&snapshot, ip).1.as_deref(), Some(want));
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn an_unknown_schema_a_missing_file_and_garbage_give_no_label() {
        let dir = scratch("unknown");
        let unknown = write(
            &dir,
            "other.mmdb",
            &build("Some-Other-Vendor", &[("203.0.113.0/24", asn(1))]),
        );
        let garbage = write(&dir, "garbage.mmdb", b"not a database at all");
        for (paths, errors) in [
            (vec![unknown.clone()], vec!["schema_unknown"]),
            (
                vec![dir.join("absent.mmdb"), garbage.clone()],
                vec!["missing", "invalid"],
            ),
        ] {
            let snapshot = Snapshot::load(
                &Settings {
                    ranges_dir: None,
                    mmdb_paths: paths,
                },
                UtcDateTime::now(),
            );
            assert_eq!(label(&snapshot, "203.0.113.1").1, None);
            let status = snapshot.status_json(UtcDateTime::now());
            let got: Vec<&str> = status["mmdb"]["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f["error"].as_str().unwrap())
                .collect();
            assert_eq!(got, errors);
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_cloud_range_wins_over_the_database() {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let dir = scratch("cloud-first");
        for (file, text) in fixture["cloud_range_files"].as_object().unwrap() {
            std::fs::write(dir.join(file), text.as_str().unwrap()).unwrap();
        }
        let mmdb = write(
            &dir,
            "asn.mmdb",
            &build(
                "GeoLite2-ASN",
                &[("198.51.100.0/24", asn(16509)), ("8.8.8.0/24", asn(15169))],
            ),
        );
        let snapshot = Snapshot::load(
            &Settings {
                ranges_dir: Some(dir.clone()),
                mmdb_paths: vec![mmdb],
            },
            "2026-11-23T12:00:00Z".parse().unwrap(),
        );
        assert_eq!(
            label(&snapshot, "198.51.100.7"),
            (NetworkClass::Cloud, Some("aws:eu-west-1".into()))
        );
        assert_eq!(
            label(&snapshot, "8.8.8.8"),
            (NetworkClass::Other, Some("as15169".into()))
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn a_changed_database_is_reloaded_and_an_unchanged_one_is_not() {
        let dir = scratch("reload");
        let path = write(
            &dir,
            "asn.mmdb",
            &build("GeoLite2-ASN", &[("203.0.113.0/24", asn(64500))]),
        );
        let settings = Settings {
            ranges_dir: None,
            mmdb_paths: vec![path.clone()],
        };
        let classification = Classification::unconfigured();
        classification.load(&settings).await;
        assert_eq!(
            label(&classification.snapshot(), "203.0.113.1")
                .1
                .as_deref(),
            Some("as64500")
        );
        assert!(
            !classification.reload_if_changed(&settings).await,
            "nothing changed"
        );
        std::fs::write(
            &path,
            build("GeoLite2-ASN", &[("203.0.113.0/24", asn(64999))]),
        )
        .unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5))
            .unwrap();
        // A snapshot taken before the reload keeps answering as it was.
        let before = classification.snapshot();
        assert!(classification.reload_if_changed(&settings).await);
        assert_eq!(label(&before, "203.0.113.1").1.as_deref(), Some("as64500"));
        assert_eq!(
            label(&classification.snapshot(), "203.0.113.1")
                .1
                .as_deref(),
            Some("as64999")
        );
        std::fs::remove_dir_all(dir).ok();
    }
}

mod range_fetch {
    use super::*;
    use brutor_gateway_core::services::outbound_policy::{OutboundPolicy, client_builder_with};
    use brutor_gateway_core::services::source_network::cloud_ranges::{
        self, PROVENANCE_FILE, Provenance, Provider,
    };
    use brutor_gateway_core::services::source_network::fetch::{Origin, Outcome, Plan, run_once};
    use brutor_time::UtcDateTime;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn client() -> reqwest::Client {
        client_builder_with(OutboundPolicy::with_allowed(&["127.0.0.0/8", "localhost"]).unwrap())
            .build()
            .unwrap()
    }

    fn base(provider: &str) -> String {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let name = fixture["cloud_range_constants"]["files"][provider]
            .as_str()
            .unwrap()
            .to_string();
        fixture["cloud_range_files"][name]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn aws_with(sync: u64, date: &str) -> String {
        let mut doc: Value = serde_json::from_str(&base("aws")).unwrap();
        doc["syncToken"] = Value::from(sync.to_string());
        doc["createDate"] = Value::from(date);
        serde_json::to_string_pretty(&doc).unwrap()
    }

    async fn serve(server: &MockServer, at: &str, status: u16, body: String) {
        server.reset().await;
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .mount(server)
            .await;
    }

    fn now() -> UtcDateTime {
        "2026-11-23T12:00:00Z".parse().unwrap()
    }

    fn provenance(dir: &std::path::Path) -> Provenance {
        Provenance::parse(&std::fs::read(dir.join(PROVENANCE_FILE)).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn fetched_files_are_installed_verified_and_load() {
        let dir = scratch("fetch");
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/aws.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(base("aws")))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/gcp.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(base("gcp")))
            .mount(&server)
            .await;
        let azure = dir.join("downloaded-service-tags.json");
        std::fs::write(&azure, base("azure")).unwrap();
        let plan = Plan {
            dir: dir.join("ranges"),
            sources: vec![
                (
                    Provider::Aws,
                    Origin::Url(format!("{}/aws.json", server.uri())),
                ),
                (
                    Provider::Gcp,
                    Origin::Url(format!("{}/gcp.json", server.uri())),
                ),
                (Provider::Azure, Origin::File(azure.clone())),
            ],
            every: None,
        };
        let outcomes = run_once(&plan, &client(), now()).await.unwrap();
        assert!(
            outcomes
                .values()
                .all(|o| matches!(o, Outcome::Installed { .. })),
            "{outcomes:?}"
        );
        let (_, status) = cloud_ranges::load(&plan.dir, now());
        assert!(status.providers.iter().all(|p| p.loaded), "{status:?}");
        // The provenance never records the operator's local path.
        let text = std::fs::read_to_string(plan.dir.join(PROVENANCE_FILE)).unwrap();
        assert!(!text.contains(azure.to_str().unwrap()));
        assert_eq!(
            provenance(&plan.dir).entry(Provider::Aws).unwrap().serial,
            Some(1_795_132_800)
        );

        // Readable by the gateway's user whatever the umask; no temporary
        // file left behind.
        #[cfg(unix)]
        for provider in Provider::ALL {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(plan.dir.join(provider.file_name()))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o644, "{provider:?}");
        }
        assert!(
            std::fs::read_dir(&plan.dir)
                .unwrap()
                .flatten()
                .all(|e| !e.file_name().to_string_lossy().starts_with(".fetch-")),
            "a temporary file is left"
        );

        // A refresh of AWS and Google only keeps the Azure file and its entry.
        let azure_entry = provenance(&plan.dir).entry(Provider::Azure).cloned();
        let refresh = Plan {
            sources: plan.sources[..2].to_vec(),
            ..plan.clone()
        };
        run_once(&refresh, &client(), now()).await.unwrap();
        assert_eq!(
            provenance(&plan.dir).entry(Provider::Azure).cloned(),
            azure_entry
        );

        // The same publication again: unchanged, its fetch time renewed.
        let later: UtcDateTime = "2026-11-24T12:00:00Z".parse().unwrap();
        let outcomes = run_once(&plan, &client(), later).await.unwrap();
        assert!(matches!(
            outcomes[&Provider::Aws],
            Outcome::Unchanged { .. }
        ));
        assert_eq!(
            provenance(&plan.dir)
                .entry(Provider::Aws)
                .unwrap()
                .fetched_at,
            later
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn a_replayed_or_bad_download_keeps_the_installed_file() {
        let dir = scratch("refuse");
        let server = MockServer::start().await;
        let plan = Plan {
            dir: dir.clone(),
            sources: vec![(
                Provider::Aws,
                Origin::Url(format!("{}/aws.json", server.uri())),
            )],
            every: None,
        };
        serve(&server, "/aws.json", 200, base("aws")).await;
        run_once(&plan, &client(), now()).await.unwrap();
        let installed = std::fs::read(dir.join(Provider::Aws.file_name())).unwrap();
        let entry = provenance(&dir).entry(Provider::Aws).cloned().unwrap();

        for (status, body, why) in [
            // An older publication (its createDate a day earlier): a replay.
            (
                200,
                aws_with(1_795_046_400, "2026-11-19-00-00-00"),
                "older publication",
            ),
            // The installed serial with other content.
            (
                200,
                aws_with(1_795_132_800, "2026-11-20-00-00-00").replace("eu-west-1", "eu-west-9"),
                "serial",
            ),
            // Stamps that disagree.
            (
                200,
                aws_with(1_795_219_200, "2026-11-20-00-00-00"),
                "stamps disagree",
            ),
            (200, "{\"prefixes\": \"x\"}".to_string(), "parse"),
            (404, String::new(), "404"),
        ] {
            serve(&server, "/aws.json", status, body).await;
            let outcomes = run_once(&plan, &client(), now()).await.unwrap();
            assert!(
                matches!(outcomes[&Provider::Aws], Outcome::Kept { .. }),
                "{why}: {outcomes:?}"
            );
            assert_eq!(
                std::fs::read(dir.join(Provider::Aws.file_name())).unwrap(),
                installed,
                "{why}"
            );
            assert_eq!(provenance(&dir).entry(Provider::Aws), Some(&entry), "{why}");
            let (_, loaded) = cloud_ranges::load(&dir, now());
            assert!(
                loaded.providers[0].loaded,
                "{why}: the installed file still loads"
            );
        }

        // A newer publication is installed.
        serve(
            &server,
            "/aws.json",
            200,
            aws_with(1_795_219_200, "2026-11-21-00-00-00"),
        )
        .await;
        let outcomes = run_once(&plan, &client(), now()).await.unwrap();
        assert!(matches!(
            outcomes[&Provider::Aws],
            Outcome::Installed {
                serial: Some(1_795_219_200),
                ..
            }
        ));
        std::fs::remove_dir_all(dir).ok();
    }

    /// The tool's client speaks HTTPS only and follows no redirect; and a
    /// download whose answer comes from another URL than the one asked is
    /// refused even by a client that follows redirects.
    #[tokio::test]
    async fn only_https_and_no_redirect_reach_the_installed_files() {
        use brutor_gateway_core::services::source_network::fetch::{download, restricted};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/gcp.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(base("gcp")))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/moved.json"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/gcp.json", server.uri())),
            )
            .mount(&server)
            .await;
        let open = || {
            client_builder_with(
                OutboundPolicy::with_allowed(&["127.0.0.0/8", "localhost"]).unwrap(),
            )
        };

        // Plain HTTP: refused before anything is sent.
        let tool = restricted(open()).build().unwrap();
        let got = download(&tool, &format!("{}/gcp.json", server.uri())).await;
        assert!(got.is_err(), "{got:?}");

        // No redirect is followed.
        let no_redirect = open()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let got = download(&no_redirect, &format!("{}/moved.json", server.uri())).await;
        assert!(got.as_ref().is_err_and(|e| e.contains("302")), "{got:?}");

        // A client that follows one lands elsewhere: refused all the same.
        let follows = open().build().unwrap();
        let got = download(&follows, &format!("{}/moved.json", server.uri())).await;
        assert!(
            got.as_ref().is_err_and(|e| e.contains("another URL")),
            "{got:?}"
        );

        // The asked URL itself: downloaded.
        assert!(
            download(&follows, &format!("{}/gcp.json", server.uri()))
                .await
                .is_ok()
        );
    }

    /// A Google file whose creation time goes back is refused and the
    /// installed one kept, with the installed file present or removed (the
    /// provenance keeps its time and its prefix count).
    #[tokio::test]
    async fn a_google_rollback_keeps_the_installed_file() {
        let dir = scratch("gcp-rollback");
        let server = MockServer::start().await;
        let plan = Plan {
            dir: dir.clone(),
            sources: vec![(
                Provider::Gcp,
                Origin::Url(format!("{}/gcp.json", server.uri())),
            )],
            every: None,
        };
        serve(&server, "/gcp.json", 200, base("gcp")).await;
        run_once(&plan, &client(), now()).await.unwrap();
        let entry = provenance(&dir).entry(Provider::Gcp).cloned().unwrap();
        assert_eq!(
            entry.published_at,
            Some("2026-11-20T00:00:00Z".parse().unwrap()),
            "the publication time is recorded"
        );
        assert_eq!(entry.prefixes, Some(4));

        let mut older: Value = serde_json::from_str(&base("gcp")).unwrap();
        older["creationTime"] = Value::from("2026-11-19T00:00:00.000000");
        older["syncToken"] = Value::from("1795999999999");
        for remove_installed in [false, true] {
            if remove_installed {
                std::fs::remove_file(dir.join(Provider::Gcp.file_name())).unwrap();
            }
            serve(&server, "/gcp.json", 200, older.to_string()).await;
            let outcomes = run_once(&plan, &client(), now()).await.unwrap();
            assert!(
                matches!(&outcomes[&Provider::Gcp], Outcome::Kept { reason } if reason.contains("before the installed")),
                "removed={remove_installed}: {outcomes:?}"
            );
            assert_eq!(
                provenance(&dir).entry(Provider::Gcp).cloned(),
                Some(entry.clone()),
                "the provenance is kept"
            );
        }
        // A file shaped otherwise than Google's: refused.
        let mut odd: Value = serde_json::from_str(&base("gcp")).unwrap();
        odd["creationTime"] = Value::from("2026-11-21T00:00:00.000000");
        odd["prefixes"][0]["service"] = Value::from("Something Else");
        serve(&server, "/gcp.json", 200, odd.to_string()).await;
        let outcomes = run_once(&plan, &client(), now()).await.unwrap();
        assert!(
            matches!(&outcomes[&Provider::Gcp], Outcome::Kept { reason } if reason.contains("not shaped like Google")),
            "{outcomes:?}"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn a_download_over_64_mib_is_refused() {
        let dir = scratch("cap");
        let server = MockServer::start().await;
        let body = format!(
            "{{\"prefixes\": [], \"pad\": \"{}\"}}",
            "x".repeat(64 * 1024 * 1024)
        );
        serve(&server, "/aws.json", 200, body).await;
        let plan = Plan {
            dir: dir.clone(),
            sources: vec![(
                Provider::Aws,
                Origin::Url(format!("{}/aws.json", server.uri())),
            )],
            every: None,
        };
        let outcomes = run_once(&plan, &client(), now()).await.unwrap();
        match &outcomes[&Provider::Aws] {
            Outcome::Kept { reason } => assert!(reason.contains("64 MiB"), "{reason}"),
            other => panic!("{other:?}"),
        }
        assert!(!dir.join(Provider::Aws.file_name()).exists());
        std::fs::remove_dir_all(dir).ok();
    }
}
