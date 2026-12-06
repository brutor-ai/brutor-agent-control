// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The generated client against an in-memory transport: what goes on the
//! wire for each kind of parameter and body, how a success decodes, and how
//! a refusal, an undecodable answer and a lost answer come back.

use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use brutor_api::{
    Body, Error, Method, Request, Response, Transport, TransportError, control_plane, runtime,
};

// The in-memory transport and the executor, test code only.
#[cfg(test)]
mod harness {
    use super::*;

    /// Answers one canned response and records the request.
    pub struct Canned {
        pub answer: Mutex<Option<Result<Response, TransportError>>>,
        pub seen: Mutex<Vec<Request>>,
    }

    impl Canned {
        pub fn new(status: u16, body: &str) -> Canned {
            Canned {
                answer: Mutex::new(Some(Ok(Response {
                    status,
                    content_type: Some("application/json".to_owned()),
                    headers: vec![("X-Request-ID".to_owned(), "req-42".to_owned())],
                    body: body.as_bytes().to_vec(),
                }))),
                seen: Mutex::new(Vec::new()),
            }
        }

        pub fn failing() -> Canned {
            Canned {
                answer: Mutex::new(Some(Err("connection refused".into()))),
                seen: Mutex::new(Vec::new()),
            }
        }

        pub fn request(&self) -> Request {
            self.seen.lock().unwrap().pop().expect("a request was sent")
        }
    }

    impl Transport for Canned {
        fn send(
            &self,
            request: Request,
        ) -> impl Future<Output = Result<Response, TransportError>> + Send {
            self.seen.lock().unwrap().push(request);
            let answer = self
                .answer
                .lock()
                .unwrap()
                .take()
                .expect("one request per test");
            async move { answer }
        }
    }

    /// Runs a future that never waits (the canned transport answers at once).
    pub fn ready<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("the in-memory transport never waits"),
        }
    }
}

use harness::{Canned, ready};

const RESOLVED: &str = r#"{"id": "apr_1", "status": "approved", "message": "approved", "resolved_at": "2026-11-26T10:00:00", "resolved_by": "admin", "a_member_added_later": 1}"#;

#[test]
fn a_path_parameter_and_a_json_body_go_on_the_wire() {
    let client = control_plane::Client::new(Canned::new(200, RESOLVED));
    let body = control_plane::types::ToolApprovalResolveRequest {
        note: Some("looks right".to_owned()),
    };
    let answer = ready(client.post_approvals_approval_id_approve("apr 1/x", Some(&body))).unwrap();
    assert_eq!(answer.id, "apr_1");
    assert_eq!(answer.status, "approved");
    // A timestamp is the text the server wrote: no format is enforced.
    assert_eq!(answer.resolved_at, "2026-11-26T10:00:00");

    let request = client.transport().request();
    assert_eq!(request.operation.method, Method::Post);
    assert_eq!(
        request.operation.path,
        "/v1/admin/approvals/{approval_id}/approve"
    );
    assert_eq!(request.path, "/v1/admin/approvals/apr%201%2Fx/approve");
    assert_eq!(request.accept, "application/json");
    assert_eq!(
        request.body,
        Body::Json(br#"{"note":"looks right"}"#.to_vec())
    );
}

#[test]
fn an_optional_body_left_out_sends_none() {
    let client = control_plane::Client::new(Canned::new(200, RESOLVED));
    ready(client.post_approvals_approval_id_reject("apr_1", None)).unwrap();
    assert_eq!(client.transport().request().body, Body::Empty);
}

#[test]
fn query_parameters_skip_what_is_absent() {
    let client = control_plane::Client::new(Canned::new(404, r#"{"detail": "no such run"}"#));
    let query = control_plane::types::GetRunsRunIdQuery {
        tenant_id: Some("default".to_owned()),
    };
    let _ = ready(client.get_runs_run_id("run_1", &query));
    let request = client.transport().request();
    assert_eq!(
        request.query,
        vec![("tenant_id".to_owned(), "default".to_owned())]
    );
    assert_eq!(
        request.path_and_query(),
        "/v1/admin/runs/run_1?tenant_id=default"
    );

    let client = control_plane::Client::new(Canned::new(404, "{}"));
    let _ = ready(client.get_runs_run_id("run_1", &Default::default()));
    assert!(client.transport().request().query.is_empty());
}

#[test]
fn a_dot_segment_or_an_empty_parameter_is_refused_before_sending() {
    for bad in ["", ".", ".."] {
        let client = control_plane::Client::new(Canned::new(200, RESOLVED));
        let err = ready(client.post_approvals_approval_id_approve(bad, None)).unwrap_err();
        assert!(matches!(err, Error::Encode { .. }), "{bad:?}: {err}");
        assert!(client.transport().seen.lock().unwrap().is_empty());
    }
}

#[test]
fn a_refusal_comes_back_whole_and_says_whether_it_is_documented() {
    let client = control_plane::Client::new(Canned::new(
        403,
        r#"{"detail": {"code": "self_approval_refused"}}"#,
    ));
    let err = ready(client.post_approvals_approval_id_approve("apr_1", None)).unwrap_err();
    let Error::Refused(refusal) = err else {
        panic!("a refusal: {err}");
    };
    assert_eq!(refusal.status, 403);
    assert_eq!(
        refusal.operation.path,
        "/v1/admin/approvals/{approval_id}/approve"
    );
    assert_eq!(
        refusal.json().unwrap()["detail"]["code"],
        "self_approval_refused"
    );
    assert_eq!(refusal.documented, refusal.operation.documents_refusal(403));
    // What the CLI's error document and retry decision read.
    assert_eq!(refusal.request_id(), Some("req-42"));
    assert_eq!(refusal.header("x-REQUEST-id"), Some("req-42"));
    assert!(!refusal.operation.is_idempotent());
    assert_eq!(
        refusal.operation.to_string(),
        "POST /v1/admin/approvals/{approval_id}/approve"
    );

    // A 405 the document does not declare: how an older server lacks an operation.
    let client = control_plane::Client::new(Canned::new(405, ""));
    let Error::Refused(refusal) =
        ready(client.post_approvals_approval_id_approve("apr_1", None)).unwrap_err()
    else {
        panic!("a refusal");
    };
    assert!(!refusal.documented);
    assert_eq!(refusal.json(), None);
}

#[test]
fn an_answer_that_does_not_decode_is_a_decode_error() {
    let client = runtime::Client::new(Canned::new(200, r#"{"no_edition": true}"#));
    let err = ready(client.get_auth_info()).unwrap_err();
    assert!(matches!(err, Error::Decode { status: 200, .. }), "{err}");
}

#[test]
fn a_lost_answer_is_a_transport_error() {
    let client = runtime::Client::new(Canned::failing());
    let err = ready(client.get_auth_info()).unwrap_err();
    assert!(matches!(err, Error::Transport { .. }), "{err}");
    assert!(err.to_string().contains("GET /v1/auth/info"));
}

#[test]
fn the_runtime_edition_decodes() {
    let client = runtime::Client::new(Canned::new(200, r#"{"edition": "community"}"#));
    assert_eq!(ready(client.get_auth_info()).unwrap().edition, "community");
}

#[test]
fn a_no_content_success_decodes_to_unit() {
    let client = control_plane::Client::new(Canned::new(204, ""));
    ready(client.delete_service_accounts_account_id("sa_1")).unwrap();
    assert_eq!(
        client.transport().request().operation.method,
        Method::Delete
    );
}

#[test]
fn the_descriptors_list_every_function_once_in_order() {
    for operations in [&control_plane::OPERATIONS[..], &runtime::OPERATIONS[..]] {
        let keys: Vec<(&str, Method)> = operations.iter().map(|o| (o.path, o.method)).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(keys, sorted);
        for op in operations {
            assert!(!op.success.is_empty(), "{op}");
            assert!(op.success.iter().all(|s| (200..300).contains(s)), "{op}");
            assert!(op.refusals.iter().all(|s| (400..600).contains(s)), "{op}");
        }
    }
    assert_eq!(control_plane::DOCUMENT_SHA256.len(), 64);
    assert_eq!(runtime::DOCUMENT_SHA256.len(), 64);
}
