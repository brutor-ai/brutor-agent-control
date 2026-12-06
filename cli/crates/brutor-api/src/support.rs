// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! What the generated functions call: parameter and body encoding, sending
//! through the [`Transport`], and answer decoding. Public because the
//! Enterprise workspace's generated client calls it too; nothing else
//! should need it.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::{Error, Refusal};
use crate::operation::Operation;
use crate::request::{Body, Request, percent_encode_into};
use crate::response::{Download, Response};
use crate::transport::Transport;

/// One path parameter, percent-encoded as one segment. An empty value and
/// the dot segments `.` and `..` are refused: substituted into the path they
/// would address a different route.
pub fn path_segment<T: Serialize + ?Sized>(
    operation: &'static Operation,
    name: &str,
    value: &T,
) -> Result<String, Error> {
    let text =
        scalar(operation, name, &to_value(operation, value)?)?.ok_or_else(|| Error::Encode {
            operation,
            message: format!("path parameter `{name}` has no value"),
        })?;
    if text.is_empty() || text == "." || text == ".." {
        return Err(Error::Encode {
            operation,
            message: format!("path parameter `{name}` may not be {text:?}"),
        });
    }
    let mut out = String::with_capacity(text.len());
    percent_encode_into(&mut out, &text);
    Ok(out)
}

/// The fields of a generated parameter struct as name/value pairs: absent
/// and null fields are left out, an array repeats its name per element.
pub fn pairs<T: Serialize>(
    operation: &'static Operation,
    value: &T,
) -> Result<Vec<(String, String)>, Error> {
    let Value::Object(fields) = to_value(operation, value)? else {
        return Err(Error::Encode {
            operation,
            message: "the parameters do not serialize as an object".to_owned(),
        });
    };
    let mut out = Vec::with_capacity(fields.len());
    for (name, field) in &fields {
        match field {
            Value::Array(items) => {
                for item in items {
                    if let Some(text) = scalar(operation, name, item)? {
                        out.push((name.clone(), text));
                    }
                }
            }
            other => {
                if let Some(text) = scalar(operation, name, other)? {
                    out.push((name.clone(), text));
                }
            }
        }
    }
    Ok(out)
}

/// A JSON body.
pub fn json_body<T: Serialize + ?Sized>(
    operation: &'static Operation,
    value: &T,
) -> Result<Body, Error> {
    serde_json::to_vec(value)
        .map(Body::Json)
        .map_err(|e| Error::Encode {
            operation,
            message: format!("the body does not serialize: {e}"),
        })
}

/// A form body.
pub fn form_body<T: Serialize>(operation: &'static Operation, value: &T) -> Result<Body, Error> {
    pairs(operation, value).map(Body::Form)
}

/// Sends `request` through `transport`.
pub async fn send<T: Transport>(transport: &T, request: Request) -> Result<Response, Error> {
    let operation = request.operation;
    transport
        .send(request)
        .await
        .map_err(|source| Error::Transport { operation, source })
}

/// Decodes a JSON success into `T`.
pub fn decode_json<T: DeserializeOwned>(
    operation: &'static Operation,
    response: Response,
) -> Result<T, Error> {
    let response = success(operation, response)?;
    serde_json::from_slice(&response.body).map_err(|e| Error::Decode {
        operation,
        status: response.status,
        message: e.to_string(),
    })
}

/// Accepts a success without a body (whatever the server sent is dropped).
pub fn decode_empty(operation: &'static Operation, response: Response) -> Result<(), Error> {
    success(operation, response).map(drop)
}

/// Keeps a file success as bytes.
pub fn decode_download(
    operation: &'static Operation,
    response: Response,
) -> Result<Download, Error> {
    let response = success(operation, response)?;
    Ok(Download {
        content_type: response.content_type,
        headers: response.headers,
        data: response.body,
    })
}

fn success(operation: &'static Operation, response: Response) -> Result<Response, Error> {
    if operation.is_success(response.status) {
        return Ok(response);
    }
    Err(Error::Refused(Refusal {
        operation,
        status: response.status,
        documented: operation.documents_refusal(response.status),
        content_type: response.content_type,
        headers: response.headers,
        body: response.body,
    }))
}

fn to_value<T: Serialize + ?Sized>(
    operation: &'static Operation,
    value: &T,
) -> Result<Value, Error> {
    serde_json::to_value(value).map_err(|e| Error::Encode {
        operation,
        message: e.to_string(),
    })
}

fn scalar(
    operation: &'static Operation,
    name: &str,
    value: &Value,
) -> Result<Option<String>, Error> {
    match value {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        Value::Bool(b) => Ok(Some(b.to_string())),
        Value::Number(n) => Ok(Some(n.to_string())),
        Value::Array(_) | Value::Object(_) => Err(Error::Encode {
            operation,
            message: format!("parameter `{name}` is not a scalar"),
        }),
    }
}
