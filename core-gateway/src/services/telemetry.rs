// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Telemetry Initialization
//!
//! For internal database logging see background_write.rs
//!
//! Configures the three pillars of observability for the proxy:
//!
//! ### 1. Logging (always on)
//! Human-readable lines, or JSON lines with `BRUTOR_LOG_JSON_ENABLED=true`
//! (for a log collector), via `tracing-subscriber`, filtered by `RUST_LOG`.
//!
//! ### 2. Distributed Tracing (opt-in via `OTEL_EXPORTER_OTLP_ENDPOINT`)
//! Exports spans to any OpenTelemetry-compatible collector using OTLP/gRPC.
//! Works with Datadog, New Relic, Grafana Tempo, Jaeger, and Honeycomb.
//! Propagates W3C `traceparent` headers for cross-service correlation.
//!
//! ### 3. Prometheus Metrics (opt-in via `BRUTOR_METRICS_ENABLED=true`)
//! Exposes a `/metrics` endpoint for Prometheus scraping. Recorded metrics:
//!
//! | Metric | Type | Description |
//! |--------|------|-------------|
//! | `proxy_requests_total` | Counter | Total requests by proxy_type, method, status |
//! | `proxy_request_duration_seconds` | Histogram | Latency distribution |
//! | `proxy_llm_tokens_total` | Counter | Token usage by direction (prompt/completion) |
//! | `proxy_llm_estimated_cost_microdollars` | Counter | Estimated cost in microdollars (÷1M for USD) |
//! | `proxy_active_streams` | Gauge | Currently open SSE streams |
//! | `proxy_guardrail_blocks_total` | Counter | Requests blocked by guardrails |
//!
//! ### Environment Variables
//!
//! | Variable | Default | Description |
//! |----------|---------|-------------|
//! | `OTEL_EXPORTER_OTLP_ENDPOINT` | _(disabled)_ | OTLP collector URL (e.g. `http://localhost:4317`) |
//! | `OTEL_SERVICE_NAME` | `brutor-gateway-core` | Service name in traces |
//! | `BRUTOR_METRICS_ENABLED` | `false` | Enable Prometheus `/metrics` endpoint |
//! | `BRUTOR_METRICS_LISTEN_ADDR` | `0.0.0.0:9464` | Its own listener; `/metrics` is never on the proxy port |
//! | `BRUTOR_LOG_JSON_ENABLED` | `false` | JSON lines instead of human-readable ones |
//! | `RUST_LOG` | `brutor_gateway_core=info` | Log level filter |

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use tracing_subscriber::EnvFilter;

use crate::env_registry::Env;
use crate::env_vars;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Holds the Prometheus render handle, used by the `/metrics` endpoint.
pub struct TelemetryState {
    pub prometheus_handle: Option<PrometheusHandle>,
}

/// Where the builder takes the telemetry state from.
pub enum Source {
    /// A state that is already made (a test's: no recorder).
    Given(TelemetryState),
    /// [`init`], which the builder calls once it has read the environment.
    /// What a binary's `main` hands over.
    Environment,
}

impl From<TelemetryState> for Source {
    fn from(state: TelemetryState) -> Self {
        Self::Given(state)
    }
}

/// Initialize all telemetry subsystems from `env` (the environment the
/// binary loaded: `config::load`).
///
/// Returns a `TelemetryState` containing the Prometheus handle (if metrics
/// are enabled). Must be called once at startup before any spans or metrics
/// are recorded.
pub fn init(env: &Env) -> TelemetryState {
    // --- Prometheus metrics ---
    let metrics_enabled = env.flag(&env_vars::BRUTOR_METRICS_ENABLED);

    let prometheus_handle = if metrics_enabled {
        match prometheus_builder().and_then(|b| b.install_recorder()) {
            Ok(handle) => {
                tracing::info!(
                    "Prometheus metrics enabled — served on BRUTOR_METRICS_LISTEN_ADDR /metrics"
                );
                Some(handle)
            }
            Err(e) => {
                eprintln!("Failed to install Prometheus recorder: {e}");
                None
            }
        }
    } else {
        None
    };

    // --- Tracing subscriber ---
    let env_filter = log_filter(env);

    let colour = std::io::IsTerminal::is_terminal(&std::io::stdout());

    // Build optional OTel layer — `Option<Layer>` implements `Layer` as a
    // pass-through when `None`, so a single subscriber stack works for both
    // the OTel-enabled and OTel-disabled cases.
    let otel_endpoint = env.string(&env_vars::OTEL_EXPORTER_OTLP_ENDPOINT);
    let service_name = env
        .string(&env_vars::OTEL_SERVICE_NAME)
        .unwrap_or_else(|| "brutor-gateway-core".into());
    let otel_layer = otel_endpoint.as_deref().and_then(|endpoint| {
        match init_otel_tracer(endpoint, service_name) {
            Ok(layer) => {
                // Use eprintln since tracing isn't initialized yet
                eprintln!("OpenTelemetry tracing enabled (OTLP → {endpoint})");
                Some(layer)
            }
            Err(e) => {
                eprintln!("OpenTelemetry init failed, traces disabled: {e}");
                None
            }
        }
    });

    // Each layer has its own filter (`RUST_LOG` for the log and the OTel
    // export), so the acquire-wait layer can see sqlx's TRACE checkout
    // reports without the log seeing them.
    tracing_subscriber::registry()
        .with(otel_layer.map(|l| l.with_filter(log_filter(env))))
        .with(log_layers(
            env_filter,
            log_json_from(env),
            colour,
            std::io::stdout,
        ))
        .init();

    TelemetryState { prometheus_handle }
}

/// The log filter `env` configures (`RUST_LOG`, the variable's default when
/// it is unset). A filter that does not parse is refused: the gateway does
/// not start with it (`config::check`). It used to be replaced by the
/// default, and the gateway logged at a level nobody had asked for.
pub fn log_filter_from(env: &Env) -> Result<EnvFilter, crate::env_registry::EnvError> {
    let var = &env_vars::RUST_LOG;
    let directives = env.required_string(var)?;
    EnvFilter::try_new(&directives).map_err(|_| env_vars::invalid(var, var.accepted))
}

/// The layer that writes the log to `writer`: JSON lines when `json`
/// (`BRUTOR_LOG_JSON_ENABLED`), human-readable lines otherwise, coloured when
/// `colour` (a terminal).
pub fn fmt_layer<S, W>(
    json: bool,
    colour: bool,
    writer: W,
) -> Box<dyn Layer<S> + Send + Sync + 'static>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
{
    if json {
        tracing_subscriber::fmt::layer()
            .json()
            .with_writer(writer)
            .boxed()
    } else {
        tracing_subscriber::fmt::layer()
            .with_ansi(colour)
            .with_writer(writer)
            .boxed()
    }
}

/// The log and the acquire-wait histogram, over any subscriber: the log
/// layer ([`fmt_layer`] to `writer`) filtered by `env_filter` (`RUST_LOG`)
/// and [`stdout_log_filter`] (the run judgement is OTel export only), and
/// `diagnostics::AcquireWaitLayer` filtered to sqlx's checkout reports.
pub fn log_layers<S, W>(
    env_filter: EnvFilter,
    json: bool,
    colour: bool,
    writer: W,
) -> impl Layer<S> + Send + Sync + 'static
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
{
    fmt_layer(json, colour, writer)
        .with_filter(stdout_log_filter())
        .with_filter(env_filter)
        .and_then(
            crate::services::diagnostics::AcquireWaitLayer
                .with_filter(crate::services::diagnostics::acquire_wait_filter()),
        )
}

/// The Prometheus exporter's builder: every histogram is exported as a
/// Prometheus histogram (`_bucket`, `_sum`, `_count`), so it aggregates
/// across replicas; without buckets the exporter renders a summary, whose
/// quantiles cannot be combined. Each family has the buckets of its range
/// ([`HISTOGRAM_BUCKETS`]); one without an entry gets [`DEFAULT_BUCKETS`].
pub fn prometheus_builder() -> Result<PrometheusBuilder, metrics_exporter_prometheus::BuildError> {
    let mut builder = PrometheusBuilder::new().set_buckets(DEFAULT_BUCKETS)?;
    for (family, buckets) in HISTOGRAM_BUCKETS {
        builder = builder.set_buckets_for_metric(
            metrics_exporter_prometheus::Matcher::Full((*family).to_string()),
            buckets,
        )?;
    }
    Ok(builder)
}

/// Request and call latencies, 5 ms to 5 minutes (a streamed LLM answer
/// runs for minutes). Also the buckets of a histogram without an entry in
/// [`HISTOGRAM_BUCKETS`].
pub const DEFAULT_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0,
];

/// Waits that are healthy well under a millisecond: a pool checkout, a slot
/// in a local queue. Up to 30 s (past every acquire timeout).
pub const QUEUE_WAIT_BUCKETS: &[f64] = &[
    0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
    30.0,
];

/// How far behind its call a record is written: milliseconds when the
/// writer keeps up, up to an hour while a spool or spill is replayed.
pub const LAG_BUCKETS: &[f64] = &[
    0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 300.0, 900.0, 3600.0,
];

/// The buckets of every histogram family the gateway records, by its full
/// name. `tests/histogram_buckets_guard.rs` holds that every
/// `histogram!` in the source has an entry here, so a new family is given
/// buckets that fit its range rather than the default.
pub const HISTOGRAM_BUCKETS: &[(&str, &[f64])] = &[
    ("proxy_request_duration_seconds", DEFAULT_BUCKETS),
    ("proxy_db_pool_acquire_wait_seconds", QUEUE_WAIT_BUCKETS),
    ("brutor_aws_sts_queue_wait_seconds", QUEUE_WAIT_BUCKETS),
    ("brutor_evidence_record_lag_seconds", LAG_BUCKETS),
];

/// Whether the log is written as JSON lines (`BRUTOR_LOG_JSON_ENABLED`).
pub fn log_json_from(env: &Env) -> bool {
    env.flag(&env_vars::BRUTOR_LOG_JSON_ENABLED)
}

/// [`log_filter_from`] where the environment was accepted (a start has
/// checked it): the filter, and the default's where there is none.
pub fn log_filter(env: &Env) -> EnvFilter {
    log_filter_from(env)
        .unwrap_or_else(|_| EnvFilter::new(env_vars::RUST_LOG.default.unwrap_or("info")))
}

/// Gracefully flush and shut down the OpenTelemetry trace pipeline.
/// Call this during application shutdown to ensure all pending spans are exported.
pub fn shutdown() {
    // SdkTracerProvider shutdown happens via Drop when the global provider
    // is replaced. We trigger it by setting a no-op provider.
    opentelemetry::global::set_tracer_provider(
        opentelemetry_sdk::trace::SdkTracerProvider::builder().build(),
    );
}

/// The OTLP trace exporter (gRPC) for `endpoint`. An `https` endpoint is
/// exported to over TLS, its certificate verified against the system's roots
/// and BRUTOR_EXTRA_CA_FILE's (`extra_ca::otlp_tls_config`): a collector
/// under the installation's or an operator's CA verifies, and telemetry never
/// has to travel in clear. An `http` endpoint is plain gRPC.
pub(crate) fn span_exporter(
    endpoint: &str,
) -> Result<opentelemetry_otlp::SpanExporter, opentelemetry_otlp::ExporterBuildError> {
    use opentelemetry_otlp::{WithExportConfig, WithTonicConfig};

    let builder = opentelemetry_otlp::SpanExporter::builder()
        .with_tonic()
        .with_endpoint(endpoint);
    let builder = if endpoint
        .trim_start()
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
    {
        builder.with_tls_config(crate::services::extra_ca::otlp_tls_config())
    } else {
        builder
    };
    builder.build()
}

/// Build the OpenTelemetry OTLP trace exporter and return a tracing layer.
fn init_otel_tracer(
    endpoint: &str,
    service_name: String,
) -> Result<
    tracing_opentelemetry::OpenTelemetryLayer<
        tracing_subscriber::Registry,
        opentelemetry_sdk::trace::SdkTracer,
    >,
    Box<dyn std::error::Error>,
> {
    use opentelemetry::KeyValue;
    use opentelemetry::trace::TracerProvider;
    use opentelemetry_sdk::Resource;

    let exporter = span_exporter(endpoint)?;

    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(
            Resource::builder()
                .with_attributes([
                    KeyValue::new("service.name", service_name),
                    KeyValue::new("service.version", env!("CARGO_PKG_VERSION").to_string()),
                ])
                .build(),
        )
        .build();

    let tracer = provider.tracer("brutor-gateway-core");

    // Register as global provider so shutdown works
    opentelemetry::global::set_tracer_provider(provider);

    let layer = tracing_opentelemetry::layer().with_tracer(tracer);

    Ok(layer)
}

// ---------------------------------------------------------------------------
// The run's judgement, exported over OTel
// ---------------------------------------------------------------------------

/// Name of the span a finalized run is reported on. The gateway has no
/// per-run root span of its own — a run is many requests, finalized later by
/// the background writer or the sweeper — so each finalization opens this
/// one short span, carrying the run's identity and its judgement, and the
/// `gen_ai.evaluation.result` event inside it.
pub const RUN_SPAN_NAME: &str = "brutor.run";
/// The GenAI evaluation event (OTel semantic conventions, Development).
pub const EVALUATION_EVENT_NAME: &str = "gen_ai.evaluation.result";
/// `gen_ai.evaluation.name` of the declared-outcome evaluation.
pub const EVALUATION_NAME: &str = "brutor.declared_outcome";
/// The tracing target of the run span and its evaluation event. They are
/// OTel export, not log lines — one per finalized run filled the stdout log
/// — so [`stdout_log_filter`] keeps them off stdout. Under the crate prefix
/// so the default `brutor_gateway_core=info` filter still passes them to the
/// OTel layer.
pub const RUN_JUDGEMENT_TARGET: &str = "brutor_gateway_core::otel::run_judgement";

/// The stdout (JSON log) layer's own filter: everything the global filter
/// lets through, except the run judgement, which only the OTel layer wants.
pub fn stdout_log_filter() -> tracing_subscriber::filter::FilterFn {
    tracing_subscriber::filter::filter_fn(|m| m.target() != RUN_JUDGEMENT_TARGET)
}

/// What a finalized run reports: the three answers and the
/// classification derived from them.
#[derive(Debug, Clone, Copy)]
pub struct RunJudgement<'a> {
    pub run_id: &'a str,
    pub root_task_id: &'a str,
    pub ai_system_id: Option<&'a str>,
    pub terminal_state: &'a str,
    pub outcome_id: Option<&'a str>,
    pub outcome_conformance: &'a str,
    pub counts_toward_baseline: Option<bool>,
    pub error_cause: Option<&'a str>,
    pub run_class: &'a str,
}

/// The span attributes, by their exported names. Absent optionals are
/// omitted, never sent as empty strings: "no outcome" and an outcome named
/// `""` must not look alike in a backend.
pub fn run_span_attributes(j: &RunJudgement<'_>) -> Vec<(&'static str, String)> {
    let mut out = vec![
        ("brutor.run.id", j.run_id.to_string()),
        ("brutor.run.root_task_id", j.root_task_id.to_string()),
        ("brutor.run.terminal_state", j.terminal_state.to_string()),
        (
            "brutor.outcome.conformance",
            j.outcome_conformance.to_string(),
        ),
        ("brutor.run.class", j.run_class.to_string()),
    ];
    if let Some(s) = j.ai_system_id {
        out.push(("brutor.ai_system", s.to_string()));
    }
    if let Some(o) = j.outcome_id {
        out.push(("brutor.outcome.id", o.to_string()));
    }
    if let Some(c) = j.counts_toward_baseline {
        out.push(("brutor.outcome.counts_toward_baseline", c.to_string()));
    }
    if let Some(e) = j.error_cause {
        out.push(("brutor.error.cause", e.to_string()));
    }
    out
}

/// Emit the run's judgement: a `brutor.run` span with the outcome
/// attributes, and a `gen_ai.evaluation.result` event inside it naming the
/// evaluation `brutor.declared_outcome` and labelling it with the run class.
/// With `OTEL_EXPORTER_OTLP_ENDPOINT` set the OTel layer exports both;
/// without it they are ordinary tracing records.
pub fn record_run_judgement(j: &RunJudgement<'_>) {
    let span = tracing::info_span!(
        target: RUN_JUDGEMENT_TARGET,
        "brutor.run",
        "otel.name" = RUN_SPAN_NAME,
        "brutor.run.id" = j.run_id,
        "brutor.run.root_task_id" = j.root_task_id,
        "brutor.run.terminal_state" = j.terminal_state,
        "brutor.run.class" = j.run_class,
        "brutor.ai_system" = tracing::field::Empty,
        "brutor.outcome.id" = tracing::field::Empty,
        "brutor.outcome.conformance" = j.outcome_conformance,
        "brutor.outcome.counts_toward_baseline" = tracing::field::Empty,
        "brutor.error.cause" = tracing::field::Empty,
    );
    if let Some(s) = j.ai_system_id {
        span.record("brutor.ai_system", s);
    }
    if let Some(o) = j.outcome_id {
        span.record("brutor.outcome.id", o);
    }
    if let Some(c) = j.counts_toward_baseline {
        span.record("brutor.outcome.counts_toward_baseline", c);
    }
    if let Some(e) = j.error_cause {
        span.record("brutor.error.cause", e);
    }
    let _entered = span.enter();
    // The OTel layer names an event after its message.
    tracing::event!(
        target: RUN_JUDGEMENT_TARGET,
        tracing::Level::INFO,
        gen_ai.evaluation.name = EVALUATION_NAME,
        gen_ai.evaluation.score.label = j.run_class,
        brutor.outcome.conformance = j.outcome_conformance,
        "gen_ai.evaluation.result"
    );
}

#[cfg(test)]
mod log_format_tests {
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::layer::SubscriberExt;

    /// A writer that keeps what is written.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'w> tracing_subscriber::fmt::MakeWriter<'w> for Captured {
        type Writer = Captured;
        fn make_writer(&'w self) -> Self::Writer {
            self.clone()
        }
    }

    fn log_one_event(json: bool) -> String {
        let captured = Captured::default();
        let subscriber =
            tracing_subscriber::registry().with(super::fmt_layer(json, false, captured.clone()));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(tenant_id = "acme", "media store opened");
        });
        String::from_utf8(captured.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn json_on_writes_one_json_object_per_line() {
        let out = log_one_event(true);
        let line = out.lines().next().expect("a line");
        let value: serde_json::Value = serde_json::from_str(line).expect("a JSON line");
        assert_eq!(value["level"], "INFO");
        assert_eq!(value["fields"]["message"], "media store opened");
        assert_eq!(value["fields"]["tenant_id"], "acme");
    }

    #[test]
    fn json_off_writes_human_readable_lines() {
        let out = log_one_event(false);
        let line = out.lines().next().expect("a line");
        assert!(
            serde_json::from_str::<serde_json::Value>(line).is_err(),
            "{line}"
        );
        assert!(line.contains("INFO"), "{line}");
        assert!(line.contains("media store opened"), "{line}");
        assert!(line.contains("tenant_id=\"acme\""), "{line}");
        assert!(!line.contains('\u{1b}'), "no colour off a terminal: {line}");
    }
}

#[cfg(test)]
mod run_judgement_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing_subscriber::layer::{Context, Layer};

    fn judgement() -> RunJudgement<'static> {
        RunJudgement {
            run_id: "run-1",
            root_task_id: "root-1",
            ai_system_id: Some("sys-1"),
            terminal_state: "completed",
            outcome_id: Some("application_processed.loan_approved"),
            outcome_conformance: "declared",
            counts_toward_baseline: Some(true),
            error_cause: None,
            run_class: "success",
        }
    }

    #[test]
    fn the_spec_attributes_are_named_exactly() {
        let attrs = run_span_attributes(&judgement());
        let get = |k: &str| attrs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str());
        assert_eq!(
            get("brutor.outcome.id"),
            Some("application_processed.loan_approved")
        );
        assert_eq!(get("brutor.outcome.conformance"), Some("declared"));
        assert_eq!(get("brutor.outcome.counts_toward_baseline"), Some("true"));
        assert_eq!(get("brutor.error.cause"), None, "absent, never empty");
        let failed = RunJudgement {
            terminal_state: "errored",
            outcome_id: None,
            outcome_conformance: "unreported",
            counts_toward_baseline: None,
            error_cause: Some("model_unavailable"),
            run_class: "failed",
            ..judgement()
        };
        let attrs = run_span_attributes(&failed);
        let get = |k: &str| attrs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("brutor.error.cause"), Some("model_unavailable"));
        assert_eq!(get("brutor.outcome.id"), None);
        assert_eq!(get("brutor.outcome.counts_toward_baseline"), None);
        assert_eq!(EVALUATION_EVENT_NAME, "gen_ai.evaluation.result");
        assert_eq!(EVALUATION_NAME, "brutor.declared_outcome");
    }

    /// Records span fields and event fields as `name=value` strings.
    #[derive(Default, Clone)]
    struct Capture(Arc<Mutex<Vec<String>>>);
    struct V<'a>(&'a mut Vec<String>);
    impl Visit for V<'_> {
        fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
            self.0.push(format!("{}={:?}", f.name(), v));
        }
        fn record_str(&mut self, f: &Field, v: &str) {
            self.0.push(format!("{}={v}", f.name()));
        }
        fn record_bool(&mut self, f: &Field, v: bool) {
            self.0.push(format!("{}={v}", f.name()));
        }
    }
    impl<S: tracing::Subscriber> Layer<S> for Capture {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _: &tracing::span::Id,
            _: Context<'_, S>,
        ) {
            let mut g = self.0.lock().unwrap();
            g.push(format!("span:{}", attrs.metadata().name()));
            attrs.record(&mut V(&mut g));
        }
        fn on_record(
            &self,
            _: &tracing::span::Id,
            r: &tracing::span::Record<'_>,
            _: Context<'_, S>,
        ) {
            r.record(&mut V(&mut self.0.lock().unwrap()));
        }
        fn on_event(&self, e: &tracing::Event<'_>, _: Context<'_, S>) {
            let mut g = self.0.lock().unwrap();
            g.push(format!("event:{}", e.metadata().name()));
            e.record(&mut V(&mut g));
        }
    }

    #[test]
    fn the_span_and_the_evaluation_event_carry_the_judgement() {
        use tracing_subscriber::layer::SubscriberExt;
        let cap = Capture::default();
        let sub = tracing_subscriber::registry().with(cap.clone());
        tracing::subscriber::with_default(sub, || {
            record_run_judgement(&RunJudgement {
                terminal_state: "errored",
                outcome_conformance: "unreported",
                outcome_id: None,
                counts_toward_baseline: None,
                error_cause: Some("blocked_by_policy"),
                run_class: "failed",
                ..judgement()
            })
        });
        let got = cap.0.lock().unwrap().clone();
        let has = |s: &str| got.iter().any(|g| g == s);
        assert!(has("span:brutor.run"), "{got:?}");
        assert!(has("brutor.outcome.conformance=unreported"), "{got:?}");
        assert!(has("brutor.error.cause=blocked_by_policy"), "{got:?}");
        assert!(has("brutor.run.class=failed"), "{got:?}");
        assert!(
            !got.iter().any(|g| g.starts_with("brutor.outcome.id=")),
            "{got:?}"
        );
        assert!(
            got.iter()
                .any(|g| g.starts_with("message=") && g.contains(EVALUATION_EVENT_NAME)),
            "the OTel layer names the event after its message: {got:?}"
        );
        assert!(
            has("gen_ai.evaluation.name=brutor.declared_outcome"),
            "{got:?}"
        );
        assert!(has("gen_ai.evaluation.score.label=failed"), "{got:?}");
    }

    /// The judgement is OTel export, not a log line: one per finalized run
    /// would fill the stdout log. The stdout layer's filter
    /// drops it; the OTel layer (unfiltered) still receives it, and every
    /// other record still reaches stdout.
    #[test]
    fn the_judgement_reaches_otel_but_not_the_stdout_log() {
        use tracing_subscriber::layer::SubscriberExt;
        let otel = Capture::default();
        let stdout = Capture::default();
        let sub = tracing_subscriber::registry()
            .with(otel.clone())
            .with(stdout.clone().with_filter(stdout_log_filter()));
        tracing::subscriber::with_default(sub, || {
            record_run_judgement(&judgement());
            tracing::info!("an ordinary log line");
        });
        let otel = otel.0.lock().unwrap().clone();
        let stdout = stdout.0.lock().unwrap().clone();
        let evaluation = |g: &Vec<String>| {
            g.iter()
                .any(|l| l.starts_with("message=") && l.contains(EVALUATION_EVENT_NAME))
        };
        assert!(evaluation(&otel), "{otel:?}");
        assert!(!evaluation(&stdout), "{stdout:?}");
        assert!(
            stdout.iter().any(|l| l.contains("an ordinary log line")),
            "{stdout:?}"
        );
        // The default log filter keys on the crate prefix: the judgement's
        // target must stay under it, or no filter would pass it to OTel.
        assert!(RUN_JUDGEMENT_TARGET.starts_with("brutor_gateway_core::"));
    }
}

#[cfg(test)]
mod otlp_tls_tests {
    const EXPORT_PATH: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";

    use crate::grpc_tls_stub;

    fn span() -> opentelemetry_sdk::trace::SpanData {
        use opentelemetry::InstrumentationScope;
        use opentelemetry::trace::{
            SpanContext, SpanId, SpanKind, Status, TraceFlags, TraceId, TraceState,
        };

        let now = std::time::SystemTime::now();
        opentelemetry_sdk::trace::SpanData {
            span_context: SpanContext::new(
                TraceId::from_bytes([1; 16]),
                SpanId::from_bytes([1; 8]),
                TraceFlags::SAMPLED,
                false,
                TraceState::default(),
            ),
            parent_span_id: SpanId::INVALID,
            parent_span_is_remote: false,
            span_kind: SpanKind::Internal,
            name: "brutor.tls-test".into(),
            start_time: now,
            end_time: now,
            attributes: Vec::new(),
            dropped_attributes_count: 0,
            events: Default::default(),
            links: Default::default(),
            status: Status::Unset,
            instrumentation_scope: InstrumentationScope::builder("brutor-gateway-core").build(),
        }
    }

    /// An OTLP collector behind TLS with a certificate the installation's CA
    /// signed: the gateway's trace exporter (BRUTOR_EXTRA_CA_FILE read as at
    /// a start) exports to it where the case's trust holds that CA, and is
    /// refused everywhere else (`test_tls::CASES`: the installation's CA, the
    /// system's roots alone, an unknown CA, and the extra CA added to the
    /// system's roots rather than replacing them). Each case runs in a child
    /// process. Skipped without the fixture; a failure where the run requires
    /// it (`BRUTOR_TEST_TLS=required`).
    #[tokio::test]
    async fn an_https_collector_is_exported_to_over_tls_by_the_installation_trust() {
        use opentelemetry_sdk::trace::SpanExporter;

        let Some(tls) = crate::test_tls::fixture() else {
            return;
        };
        let test = crate::test_tls::test_path(
            module_path!(),
            "an_https_collector_is_exported_to_over_tls_by_the_installation_trust",
        );
        let Some(case) = crate::test_tls::each_case_in_a_child(&tls, &test, &[]) else {
            return;
        };
        // An OTLP collector: the empty ExportTraceServiceResponse to every export.
        let collector = grpc_tls_stub::start(
            &tls.server_cert,
            &tls.server_key,
            [(EXPORT_PATH, Vec::new())].into_iter().collect(),
        )
        .await;
        let exporter = super::span_exporter(&collector.url).expect("the exporter");
        match exporter.export(vec![span()]).await {
            Ok(()) => {
                assert!(case.trusted, "{}: exported ({})", case.name, case.why);
                assert_eq!(
                    collector.calls(EXPORT_PATH),
                    1,
                    "the collector got the span"
                );
            }
            Err(refused) => {
                assert!(
                    !case.trusted,
                    "{}: refused ({}): {refused}",
                    case.name, case.why
                );
                assert_eq!(collector.calls(EXPORT_PATH), 0, "{refused}");
                assert!(
                    refused.to_string().contains("certificate"),
                    "not refused at the certificate: {refused}"
                );
            }
        }
    }

    #[test]
    fn an_https_endpoint_is_given_the_trust_and_an_http_one_is_plain() {
        // Both build; the https one with the installation's trust (an http
        // endpoint given a TLS configuration would be refused by tonic).
        crate::services::tls_crypto::ensure_crypto_provider();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        assert!(super::span_exporter("http://otel-collector:4317").is_ok());
        assert!(super::span_exporter("https://otel-collector:4317").is_ok());
        assert!(super::span_exporter("HTTPS://otel-collector:4317").is_ok());
    }
}

#[cfg(test)]
mod histogram_tests {
    //! Every latency family is exported as a Prometheus histogram, and the
    //! main pool's checkouts reach `proxy_db_pool_acquire_wait_seconds`.
    use super::*;

    fn render(record: impl FnOnce()) -> String {
        let recorder = prometheus_builder().expect("builder").build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, record);
        handle.render()
    }

    #[test]
    fn every_family_renders_as_a_histogram_with_its_buckets() {
        let out = render(|| {
            for (name, _) in HISTOGRAM_BUCKETS {
                metrics::histogram!(*name).record(0.2);
            }
            metrics::histogram!("brutor_family_without_an_entry_seconds").record(0.2);
        });
        for (name, buckets) in HISTOGRAM_BUCKETS
            .iter()
            .copied()
            .chain([("brutor_family_without_an_entry_seconds", DEFAULT_BUCKETS)])
        {
            assert!(
                out.contains(&format!("# TYPE {name} histogram")),
                "{name}:\n{out}"
            );
            assert!(!out.contains(&format!("# TYPE {name} summary")), "{name}");
            for le in buckets {
                assert!(
                    out.contains(&format!("{name}_bucket{{le=\"{le}\"}}")),
                    "{name} bucket {le}:\n{out}"
                );
            }
            assert!(
                out.contains(&format!("{name}_bucket{{le=\"+Inf\"}} 1")),
                "{name}"
            );
            assert!(out.contains(&format!("{name}_sum 0.2")), "{name}");
            assert!(out.contains(&format!("{name}_count 1")), "{name}");
        }
    }

    #[test]
    fn bucket_bounds_rise_strictly_and_are_positive() {
        for (name, b) in HISTOGRAM_BUCKETS
            .iter()
            .copied()
            .chain([("default", DEFAULT_BUCKETS)])
        {
            assert!(!b.is_empty(), "{name}");
            assert!(b.iter().all(|v| v.is_finite() && *v > 0.0), "{name}");
            assert!(b.windows(2).all(|w| w[0] < w[1]), "{name}");
        }
        let names: std::collections::HashSet<_> =
            HISTOGRAM_BUCKETS.iter().map(|(n, _)| n).collect();
        assert_eq!(
            names.len(),
            HISTOGRAM_BUCKETS.len(),
            "a family is listed once"
        );
    }

    /// The log stack `init` installs, writing to a buffer, with the
    /// acquire-wait layer beside it: what the metrics and the log show after
    /// `emit`.
    fn under_the_log_stack(emit: impl FnOnce()) -> (String, String) {
        use tracing_subscriber::layer::SubscriberExt;
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let w = buf.clone();
        let writer = move || CapturedWriter(w.clone());
        let subscriber = tracing_subscriber::registry().with(log_layers(
            EnvFilter::new("brutor_gateway_core=info"),
            true,
            false,
            writer,
        ));
        let metrics = render(|| tracing::subscriber::with_default(subscriber, emit));
        let log = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        (metrics, log)
    }

    // What sqlx emits for one checkout (`sqlx-core` pool/inner.rs).
    fn checkout(secs: f64) {
        tracing::trace!(target: "sqlx::pool::acquire", aquired_after_secs = secs, "acquired connection");
    }

    struct CapturedWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for CapturedWriter {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_main_pool_checkout_is_one_acquire_wait_observation_and_no_log_line() {
        let (m, log) = under_the_log_stack(|| checkout(0.25));
        assert!(
            m.contains("# TYPE proxy_db_pool_acquire_wait_seconds histogram"),
            "{m}"
        );
        assert!(
            m.contains("proxy_db_pool_acquire_wait_seconds_count 1"),
            "{m}"
        );
        assert!(
            m.contains("proxy_db_pool_acquire_wait_seconds_sum 0.25"),
            "{m}"
        );
        assert!(
            m.contains("proxy_db_pool_acquire_wait_seconds_bucket{le=\"0.25\"} 1"),
            "{m}"
        );
        assert!(
            m.contains("proxy_db_pool_acquire_wait_seconds_bucket{le=\"0.1\"} 0"),
            "{m}"
        );
        assert!(!m.contains("proxy_db_pool_slow_acquires_total"), "{m}");
        assert!(
            log.is_empty(),
            "RUST_LOG does not open the log to sqlx TRACE: {log}"
        );
    }

    #[test]
    fn a_slow_checkout_is_counted_as_slow() {
        // The main pool reports slow checkouts at TRACE too.
        let (m, _) = under_the_log_stack(|| {
            tracing::trace!(target: "sqlx::pool::acquire", aquired_after_secs = 3.0_f64, slow_acquire_threshold_secs = 2.0_f64, "acquired connection, but time to acquire exceeded slow threshold");
        });
        assert!(m.contains("proxy_db_pool_slow_acquires_total 1"), "{m}");
        assert!(
            m.contains("proxy_db_pool_acquire_wait_seconds_count 1"),
            "{m}"
        );
    }

    #[test]
    fn another_pools_warn_and_other_targets_are_not_counted() {
        // Every other pool keeps sqlx's defaults: a slow checkout is a WARN
        // event, which stays out of the main pool's histogram.
        let (m, _) = under_the_log_stack(|| {
            tracing::warn!(target: "sqlx::pool::acquire", aquired_after_secs = 3.0_f64, slow_acquire_threshold_secs = 2.0_f64, "acquired connection, but time to acquire exceeded slow threshold");
            tracing::trace!(target: "sqlx::query", aquired_after_secs = 0.25_f64, "not a checkout");
        });
        assert!(
            !m.contains("proxy_db_pool_acquire_wait_seconds_count"),
            "{m}"
        );
    }

    #[test]
    fn the_log_still_writes_what_rust_log_lets_through() {
        let (_, log) = under_the_log_stack(|| {
            tracing::info!(target: "brutor_gateway_core::x", "kept");
            tracing::debug!(target: "brutor_gateway_core::x", "below the level");
            tracing::info!(target: RUN_JUDGEMENT_TARGET, "otel only");
        });
        assert!(log.contains("kept"), "{log}");
        assert!(!log.contains("below the level"), "{log}");
        assert!(!log.contains("otel only"), "{log}");
    }
}
