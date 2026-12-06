// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! A recorded OpenAPI 3.1 document: its operations, local `$ref`
//! resolution, parameters, and its digest.

use std::fmt;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// The methods an operation can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    pub const ALL: [Method; 5] = [
        Method::Get,
        Method::Post,
        Method::Put,
        Method::Patch,
        Method::Delete,
    ];

    pub fn parse(text: &str) -> Option<Method> {
        Method::ALL.into_iter().find(|m| m.as_str() == text)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }

    /// The key of the method in a path item.
    pub fn key(self) -> &'static str {
        match self {
            Method::Get => "get",
            Method::Post => "post",
            Method::Put => "put",
            Method::Patch => "patch",
            Method::Delete => "delete",
        }
    }

    /// The variant of `brutor_api::Method`.
    pub fn variant(self) -> &'static str {
        match self {
            Method::Get => "Get",
            Method::Post => "Post",
            Method::Put => "Put",
            Method::Patch => "Patch",
            Method::Delete => "Delete",
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A loaded document.
#[derive(Debug)]
pub struct Document {
    pub value: Value,
}

/// One operation of a document.
#[derive(Debug, Clone, Copy)]
pub struct OpRef<'a> {
    pub method: Method,
    pub path: &'a str,
    pub item: &'a Value,
    pub op: &'a Value,
}

impl fmt::Display for OpRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method, self.path)
    }
}

/// Where a parameter goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum In {
    Path,
    Query,
    Header,
    Cookie,
}

/// One parameter, resolved.
#[derive(Debug, Clone)]
pub struct Param<'a> {
    pub name: &'a str,
    pub location: In,
    pub required: bool,
    pub schema: &'a Value,
}

impl Document {
    pub fn parse(text: &str) -> Result<Document, String> {
        let value: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
        let version = value.get("openapi").and_then(Value::as_str).unwrap_or("");
        if !version.starts_with("3.1.") {
            return Err(format!(
                "an OpenAPI 3.1 document is expected, not `{version}`"
            ));
        }
        if !value.get("paths").is_some_and(Value::is_object) {
            return Err("the document has no `paths`".to_owned());
        }
        Ok(Document { value })
    }

    /// SHA-256 (lowercase hex) of the canonical JSON text (RFC 8785) of the
    /// document without `info.version`: the digest both servers report for
    /// the document they serve.
    pub fn digest(&self) -> Result<String, String> {
        let mut released = self.value.clone();
        if let Some(info) = released.get_mut("info").and_then(Value::as_object_mut) {
            info.remove("version");
        }
        let bytes = brutor_evidence::canon::canonical_bytes_ecmascript(&released)
            .map_err(|e| e.to_string())?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    /// Every operation, ordered by path and method.
    pub fn operations(&self) -> Vec<OpRef<'_>> {
        let mut out = Vec::new();
        if let Some(paths) = self.value.get("paths").and_then(Value::as_object) {
            for (path, item) in paths {
                for method in Method::ALL {
                    if let Some(op) = item.get(method.key()) {
                        out.push(OpRef {
                            method,
                            path,
                            item,
                            op,
                        });
                    }
                }
            }
        }
        out.sort_by(|a, b| (a.path, a.method).cmp(&(b.path, b.method)));
        out
    }

    /// Follows local `$ref`s from `value` to what they name.
    pub fn resolve<'a>(&'a self, mut value: &'a Value) -> Result<&'a Value, String> {
        for _ in 0..64 {
            let Some(reference) = value.get("$ref").and_then(Value::as_str) else {
                return Ok(value);
            };
            value = self.pointer(reference)?;
        }
        Err("a `$ref` chain does not end".to_owned())
    }

    /// The value a local reference (`#/...`) names.
    pub fn pointer(&self, reference: &str) -> Result<&Value, String> {
        let pointer = reference
            .strip_prefix('#')
            .ok_or_else(|| format!("`{reference}` is not a local reference"))?;
        self.value
            .pointer(pointer)
            .ok_or_else(|| format!("`{reference}` names nothing"))
    }

    /// The parameters of `op`: the path item's, overridden by the
    /// operation's own of the same name and location.
    pub fn parameters<'a>(&'a self, op: &OpRef<'a>) -> Result<Vec<Param<'a>>, String> {
        let mut out: Vec<Param<'a>> = Vec::new();
        for source in [op.item.get("parameters"), op.op.get("parameters")]
            .into_iter()
            .flatten()
        {
            let list = source.as_array().ok_or("`parameters` is not a list")?;
            for raw in list {
                let raw = self.resolve(raw)?;
                let name = raw
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or("a parameter has no name")?;
                let location = match raw.get("in").and_then(Value::as_str) {
                    Some("path") => In::Path,
                    Some("query") => In::Query,
                    Some("header") => In::Header,
                    Some("cookie") => In::Cookie,
                    other => return Err(format!("parameter `{name}` is in {other:?}")),
                };
                let required = location == In::Path
                    || raw
                        .get("required")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                let schema = raw
                    .get("schema")
                    .ok_or_else(|| format!("parameter `{name}` has no schema"))?;
                let param = Param {
                    name,
                    location,
                    required,
                    schema,
                };
                if let Some(existing) = out
                    .iter_mut()
                    .find(|p| p.name == name && p.location == location)
                {
                    *existing = param;
                } else {
                    out.push(param);
                }
            }
        }
        Ok(out)
    }
}

/// The names of the parameters a path template holds, in order.
pub fn template_params(path: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    for segment in path.split('/') {
        if let Some(inner) = segment.strip_prefix('{') {
            let name = inner
                .strip_suffix('}')
                .ok_or_else(|| format!("`{segment}` is not a whole-segment parameter"))?;
            out.push(name);
        } else if segment.contains('{') || segment.contains('}') {
            return Err(format!("`{segment}` is not a whole-segment parameter"));
        }
    }
    Ok(out)
}
