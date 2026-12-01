// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! Which submitted values a refusal may repeat: the words of a closed
//! vocabulary.
//!
//! [`JsonBody`](super::json_body) and [`url_params`](super::url_params) cut
//! every value a request sent out of their refusal, with one exception: a
//! value that EXACTLY equals a variant of the serde enum it was sent in, and
//! of the failing field (that member or one under it), is a word of the
//! published schema, not a secret. It stays.
//!
//! What is a variant is learnt from the target type itself: the value is
//! deserialised a second time through [`Recorder`], a deserializer that
//! wraps the real one and notes every place serde asks for an enum
//! (`deserialize_enum`, with the variant names serde derived). A string sent
//! at such a place that is one of those names, exactly (no other case, no
//! space, no prefix, no lookalike letter, not a number), is a member. Every
//! other value is free text: a value of a text field, of a member the type
//! does not declare, of a field serde reads through a buffer (a flattened,
//! internally tagged or untagged type), a number, a header. serde stops at
//! the first value it refuses, so the recording reads the value again
//! without what refused (`record`), to reach the members after it. A value sent anywhere as free text is cut
//! wherever it occurs, even where it equals a member elsewhere ([`Words`]).

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fmt;
use std::rc::Rc;

use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use serde_json::Value;

/// One step of a location in a request: a member's name or an item's index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seg {
    Key(String),
    Index(usize),
    /// A step serde did not name: no location under it is matched.
    Unknown,
}

/// A place serde asked for an enum, and the variant names it accepts there.
#[derive(Clone, Debug)]
struct Closed {
    path: Vec<Seg>,
    variants: &'static [&'static str],
}

type Log = Rc<RefCell<Vec<Closed>>>;

/// What a request sent, sorted into the words of a closed vocabulary and
/// everything else; see the module documentation.
#[derive(Debug, Default)]
pub struct Words {
    /// Every value sent, where it was sent: (location, text, a string?).
    leaves: Vec<(Vec<Seg>, String, bool)>,
    closed: Vec<Closed>,
}

impl Words {
    /// The values of a JSON body, the places `T` reads an enum in it.
    pub fn of_json<T: DeserializeOwned>(sent: &Value) -> Self {
        let mut words = Self::default();
        leaves(sent, &mut Vec::new(), &mut words.leaves);
        words.closed = record::<T>(sent);
        words
    }

    /// The values of a query string (`pairs`, as decoded), and the places
    /// `T` reads an enum in them, read as `axum::extract::Query` reads them.
    pub fn of_query<T: DeserializeOwned>(pairs: &[(String, String)]) -> Self {
        let mut left = pairs.to_vec();
        let mut closed = Vec::new();
        for _ in 0..MAX_PASSES {
            let encoded = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(left.iter())
                .finish();
            let log: Log = Rc::default();
            let read = serde_path_to_error::deserialize::<_, T>(Recorder {
                inner: serde_urlencoded::Deserializer::new(url::form_urlencoded::parse(
                    encoded.as_bytes(),
                )),
                path: Vec::new(),
                log: log.clone(),
            });
            closed.extend(log.borrow().iter().cloned());
            let Err(err) = read else { break };
            // A parameter that refused: read the others without it.
            match segments(err.path()).as_deref() {
                Some([Seg::Key(key), ..]) if left.iter().any(|(k, _)| k == key) => {
                    left.retain(|(k, _)| k != key)
                }
                _ => break,
            }
        }
        Self {
            leaves: pair_leaves(pairs),
            closed,
        }
    }

    /// The texts a refusal at `at` may repeat: members of the vocabulary
    /// of a closed place at or under `at` that were sent only at closed
    /// places they are members of. `None` (a location serde could not
    /// name): nothing.
    pub fn visible_to(&self, at: Option<&[Seg]>) -> BTreeSet<String> {
        let Some(at) = at else {
            return BTreeSet::new();
        };
        if at.contains(&Seg::Unknown) {
            return BTreeSet::new();
        }
        let mut members = BTreeSet::new();
        let mut free = BTreeSet::new();
        for (path, text, is_string) in &self.leaves {
            let member = *is_string
                && self
                    .closed
                    .iter()
                    .any(|c| &c.path == path && c.variants.contains(&text.as_str()));
            if member {
                members.insert(text.clone());
            } else {
                free.insert(text.clone());
            }
        }
        let scope: BTreeSet<&str> = self
            .closed
            .iter()
            .filter(|c| c.path.starts_with(at))
            .flat_map(|c| c.variants.iter().copied())
            .collect();
        members
            .into_iter()
            .filter(|m| !free.contains(m) && scope.contains(m.as_str()))
            .collect()
    }

    /// Whether `value`, sent at `at`, is itself a visible member there.
    pub fn is_visible_member(&self, at: &[Seg], value: &str) -> bool {
        self.closed
            .iter()
            .any(|c| c.path == at && c.variants.contains(&value))
            && self.visible_to(Some(at)).contains(value)
    }
}

/// A serde_path_to_error location as [`Seg`]s; `None` when a step is not
/// named.
pub fn segments(path: &serde_path_to_error::Path) -> Option<Vec<Seg>> {
    use serde_path_to_error::Segment;
    path.iter()
        .map(|s| match s {
            Segment::Seq { index } => Some(Seg::Index(*index)),
            Segment::Map { key } => Some(Seg::Key(key.clone())),
            Segment::Enum { variant } => Some(Seg::Key(variant.clone())),
            Segment::Unknown => None,
        })
        .collect()
}

fn leaves(value: &Value, path: &mut Vec<Seg>, out: &mut Vec<(Vec<Seg>, String, bool)>) {
    match value {
        Value::String(s) => out.push((path.clone(), s.clone(), true)),
        Value::Number(n) => out.push((path.clone(), n.to_string(), false)),
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                path.push(Seg::Index(i));
                leaves(v, path, out);
                path.pop();
            }
        }
        Value::Object(members) => {
            for (k, v) in members {
                path.push(Seg::Key(k.clone()));
                leaves(v, path, out);
                path.pop();
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

/// How many times a value is read again without what refused it.
const MAX_PASSES: usize = 256;

/// Where `T` reads an enum in `sent`. serde stops at the first value it
/// refuses, so `sent` is read again without that value (a member taken
/// out: serde reads every member a map holds before it misses one), until
/// it is read through or nothing more can be taken out. An item of a list
/// is not taken out (the items after it would move): its list is.
fn record<T: DeserializeOwned>(sent: &Value) -> Vec<Closed> {
    let mut doc = sent.clone();
    let mut closed = Vec::new();
    for _ in 0..MAX_PASSES {
        let log: Log = Rc::default();
        let read = serde_path_to_error::deserialize::<_, T>(Recorder {
            inner: &doc,
            path: Vec::new(),
            log: log.clone(),
        });
        closed.extend(log.borrow().iter().cloned());
        let Err(err) = read else { break };
        let Some(at) = segments(err.path()) else {
            break;
        };
        if !take_out(&mut doc, &at) {
            break;
        }
    }
    closed
}

/// Remove the member at `at` (or, for an item of a list or a place that is
/// not a member, the nearest member that holds it); false when nothing is.
fn take_out(doc: &mut Value, at: &[Seg]) -> bool {
    let mut at = at.to_vec();
    while let Some(last) = at.pop() {
        if let (Seg::Key(k), Some(Value::Object(m))) = (&last, place(doc, &at))
            && m.remove(k).is_some()
        {
            return true;
        }
    }
    false
}

/// The value at `at` in `doc`, if there is one.
fn place<'v>(doc: &'v mut Value, at: &[Seg]) -> Option<&'v mut Value> {
    at.iter().try_fold(doc, |v, seg| match (seg, v) {
        (Seg::Key(k), Value::Object(m)) => m.get_mut(k),
        (Seg::Index(i), Value::Array(items)) => items.get_mut(*i),
        _ => None,
    })
}

fn pair_leaves(pairs: &[(String, String)]) -> Vec<(Vec<Seg>, String, bool)> {
    pairs
        .iter()
        .map(|(k, v)| (vec![Seg::Key(k.clone())], v.clone(), true))
        .collect()
}

fn with(path: &[Seg], seg: Seg) -> Vec<Seg> {
    let mut p = path.to_vec();
    p.push(seg);
    p
}

// ---------------------------------------------------------------------------
// The recording deserializer
// ---------------------------------------------------------------------------

/// `inner`, noting where serde asks for an enum (see the module
/// documentation). Everything else is passed through unchanged.
pub(crate) struct Recorder<D> {
    inner: D,
    path: Vec<Seg>,
    log: Log,
}

struct Wrap<V> {
    inner: V,
    path: Vec<Seg>,
    log: Log,
}

macro_rules! forward_deserialize {
    ($($method:ident),* $(,)?) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
            let wrapped = Wrap { inner: visitor, path: self.path, log: self.log };
            self.inner.$method(wrapped)
        }
    )*};
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Recorder<D> {
    type Error = D::Error;

    forward_deserialize!(
        deserialize_any,
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_option,
        deserialize_unit,
        deserialize_seq,
        deserialize_map,
        deserialize_identifier,
        deserialize_ignored_any,
    );

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let wrapped = Wrap {
            inner: visitor,
            path: self.path,
            log: self.log,
        };
        self.inner.deserialize_unit_struct(name, wrapped)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let wrapped = Wrap {
            inner: visitor,
            path: self.path,
            log: self.log,
        };
        self.inner.deserialize_newtype_struct(name, wrapped)
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let wrapped = Wrap {
            inner: visitor,
            path: self.path,
            log: self.log,
        };
        self.inner.deserialize_tuple(len, wrapped)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let wrapped = Wrap {
            inner: visitor,
            path: self.path,
            log: self.log,
        };
        self.inner.deserialize_tuple_struct(name, len, wrapped)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let wrapped = Wrap {
            inner: visitor,
            path: self.path,
            log: self.log,
        };
        self.inner.deserialize_struct(name, fields, wrapped)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        self.log.borrow_mut().push(Closed {
            path: self.path.clone(),
            variants,
        });
        let wrapped = Wrap {
            inner: visitor,
            path: self.path,
            log: self.log,
        };
        self.inner.deserialize_enum(name, variants, wrapped)
    }

    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}

macro_rules! forward_visit {
    ($($method:ident: $ty:ty),* $(,)?) => {$(
        fn $method<E: de::Error>(self, v: $ty) -> Result<V::Value, E> {
            self.inner.$method(v)
        }
    )*};
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Wrap<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.inner.expecting(f)
    }

    forward_visit!(
        visit_bool: bool, visit_i8: i8, visit_i16: i16, visit_i32: i32, visit_i64: i64,
        visit_i128: i128, visit_u8: u8, visit_u16: u16, visit_u32: u32, visit_u64: u64,
        visit_u128: u128, visit_f32: f32, visit_f64: f64, visit_char: char, visit_str: &str,
        visit_borrowed_str: &'de str, visit_string: String, visit_bytes: &[u8],
        visit_borrowed_bytes: &'de [u8], visit_byte_buf: Vec<u8>,
    );

    fn visit_none<E: de::Error>(self) -> Result<V::Value, E> {
        self.inner.visit_none()
    }

    fn visit_unit<E: de::Error>(self) -> Result<V::Value, E> {
        self.inner.visit_unit()
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<V::Value, D::Error> {
        self.inner.visit_some(Recorder {
            inner: d,
            path: self.path,
            log: self.log,
        })
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<V::Value, D::Error> {
        self.inner.visit_newtype_struct(Recorder {
            inner: d,
            path: self.path,
            log: self.log,
        })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<V::Value, A::Error> {
        self.inner.visit_seq(Items {
            inner: seq,
            path: self.path,
            log: self.log,
            index: 0,
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<V::Value, A::Error> {
        self.inner.visit_map(Members {
            inner: map,
            path: self.path,
            log: self.log,
            key: Rc::default(),
        })
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<V::Value, A::Error> {
        self.inner.visit_enum(Variants {
            inner: data,
            path: self.path,
            log: self.log,
        })
    }
}

/// A seed whose value is read through a [`Recorder`] at `path`.
struct At<S> {
    inner: S,
    path: Vec<Seg>,
    log: Log,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for At<S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<S::Value, D::Error> {
        self.inner.deserialize(Recorder {
            inner: d,
            path: self.path,
            log: self.log,
        })
    }
}

struct Items<A> {
    inner: A,
    path: Vec<Seg>,
    log: Log,
    index: usize,
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Items<A> {
    type Error = A::Error;

    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, A::Error> {
        let path = with(&self.path, Seg::Index(self.index));
        self.index += 1;
        self.inner.next_element_seed(At {
            inner: seed,
            path,
            log: self.log.clone(),
        })
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

type Slot = Rc<RefCell<Option<String>>>;

struct Members<A> {
    inner: A,
    path: Vec<Seg>,
    log: Log,
    key: Slot,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Members<A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        self.key.replace(None);
        self.inner.next_key_seed(Named {
            inner: seed,
            slot: self.key.clone(),
        })
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, A::Error> {
        let seg = self.key.take().map_or(Seg::Unknown, Seg::Key);
        let path = with(&self.path, seg);
        self.inner.next_value_seed(At {
            inner: seed,
            path,
            log: self.log.clone(),
        })
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

struct Variants<A> {
    inner: A,
    path: Vec<Seg>,
    log: Log,
}

impl<'de, A: EnumAccess<'de>> EnumAccess<'de> for Variants<A> {
    type Error = A::Error;
    type Variant = Content<A::Variant>;

    fn variant_seed<S: DeserializeSeed<'de>>(
        self,
        seed: S,
    ) -> Result<(S::Value, Self::Variant), A::Error> {
        let slot: Slot = Rc::default();
        let (value, variant) = self.inner.variant_seed(Named {
            inner: seed,
            slot: slot.clone(),
        })?;
        let seg = slot.take().map_or(Seg::Unknown, Seg::Key);
        Ok((
            value,
            Content {
                inner: variant,
                path: with(&self.path, seg),
                log: self.log,
            },
        ))
    }
}

struct Content<A> {
    inner: A,
    path: Vec<Seg>,
    log: Log,
}

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for Content<A> {
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), A::Error> {
        self.inner.unit_variant()
    }

    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, A::Error> {
        self.inner.newtype_variant_seed(At {
            inner: seed,
            path: self.path,
            log: self.log,
        })
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, A::Error> {
        self.inner.tuple_variant(
            len,
            Wrap {
                inner: visitor,
                path: self.path,
                log: self.log,
            },
        )
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, A::Error> {
        self.inner.struct_variant(
            fields,
            Wrap {
                inner: visitor,
                path: self.path,
                log: self.log,
            },
        )
    }
}

/// A seed for a name (a member's key, a variant's tag) that notes what the
/// name was. Not a recorder: a name is where, never a value sent.
struct Named<S> {
    inner: S,
    slot: Slot,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Named<S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<S::Value, D::Error> {
        self.inner.deserialize(NameOf {
            inner: d,
            slot: self.slot,
        })
    }
}

struct NameOf<D> {
    inner: D,
    slot: Slot,
}

macro_rules! forward_name {
    ($($method:ident),* $(,)?) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
            self.inner.$method(Noting { inner: visitor, slot: self.slot })
        }
    )*};
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for NameOf<D> {
    type Error = D::Error;

    forward_name!(
        deserialize_any,
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_option,
        deserialize_unit,
        deserialize_seq,
        deserialize_map,
        deserialize_identifier,
        deserialize_ignored_any,
    );

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        v: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_unit_struct(
            name,
            Noting {
                inner: v,
                slot: self.slot,
            },
        )
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        v: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_newtype_struct(
            name,
            Noting {
                inner: v,
                slot: self.slot,
            },
        )
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, D::Error> {
        self.inner.deserialize_tuple(
            len,
            Noting {
                inner: v,
                slot: self.slot,
            },
        )
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        v: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_tuple_struct(
            name,
            len,
            Noting {
                inner: v,
                slot: self.slot,
            },
        )
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_struct(
            name,
            fields,
            Noting {
                inner: v,
                slot: self.slot,
            },
        )
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, D::Error> {
        self.inner.deserialize_enum(
            name,
            variants,
            Noting {
                inner: v,
                slot: self.slot,
            },
        )
    }

    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}

/// A visitor that notes the name it is given (as text) and passes it on.
struct Noting<V> {
    inner: V,
    slot: Slot,
}

macro_rules! note_visit {
    ($($method:ident: $ty:ty),* $(,)?) => {$(
        fn $method<E: de::Error>(self, v: $ty) -> Result<V::Value, E> {
            self.slot.replace(Some(v.to_string()));
            self.inner.$method(v)
        }
    )*};
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Noting<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.inner.expecting(f)
    }

    note_visit!(
        visit_bool: bool, visit_i8: i8, visit_i16: i16, visit_i32: i32, visit_i64: i64,
        visit_i128: i128, visit_u8: u8, visit_u16: u16, visit_u32: u32, visit_u64: u64,
        visit_u128: u128, visit_f32: f32, visit_f64: f64, visit_char: char, visit_str: &str,
        visit_borrowed_str: &'de str, visit_string: String,
    );

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<V::Value, E> {
        self.slot
            .replace(std::str::from_utf8(v).ok().map(str::to_owned));
        self.inner.visit_bytes(v)
    }

    fn visit_borrowed_bytes<E: de::Error>(self, v: &'de [u8]) -> Result<V::Value, E> {
        self.slot
            .replace(std::str::from_utf8(v).ok().map(str::to_owned));
        self.inner.visit_borrowed_bytes(v)
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<V::Value, E> {
        self.slot
            .replace(std::str::from_utf8(&v).ok().map(str::to_owned));
        self.inner.visit_byte_buf(v)
    }

    fn visit_none<E: de::Error>(self) -> Result<V::Value, E> {
        self.inner.visit_none()
    }

    fn visit_unit<E: de::Error>(self) -> Result<V::Value, E> {
        self.inner.visit_unit()
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<V::Value, D::Error> {
        self.inner.visit_some(NameOf {
            inner: d,
            slot: self.slot,
        })
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<V::Value, D::Error> {
        self.inner.visit_newtype_struct(NameOf {
            inner: d,
            slot: self.slot,
        })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<V::Value, A::Error> {
        self.inner.visit_seq(seq)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<V::Value, A::Error> {
        self.inner.visit_map(map)
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<V::Value, A::Error> {
        self.inner.visit_enum(data)
    }
}

// ---------------------------------------------------------------------------
// A path's parameters, read as axum reads them
// ---------------------------------------------------------------------------

/// A request path's parameters, deserialised as `axum::extract::Path` does:
/// a struct or map by name, a tuple or sequence in order, a single value
/// when there is one, each value parsed from its text. Used only to learn
/// where `T` reads an enum: each parameter's place is its name.
pub(crate) struct PathParams<'a> {
    pub params: &'a [(String, String)],
    pub log: Option<&'a RefCell<Vec<(String, &'static [&'static str])>>>,
}

/// Where a path's parameters are read as an enum, by name.
pub(crate) fn path_words<T: DeserializeOwned>(params: &[(String, String)]) -> Words {
    let mut left = params.to_vec();
    let log = RefCell::new(Vec::new());
    for _ in 0..MAX_PASSES {
        let read = serde_path_to_error::deserialize::<_, T>(PathParams {
            params: &left,
            log: Some(&log),
        });
        let Err(err) = read else { break };
        // A parameter read by name that refused: read the others without it.
        // (One read in order is not taken out: the others would move.)
        match segments(err.path()).as_deref() {
            Some([Seg::Key(key)]) if left.iter().any(|(k, _)| k == key) => {
                left.retain(|(k, _)| k != key)
            }
            _ => break,
        }
    }
    Words {
        leaves: pair_leaves(params),
        closed: log
            .into_inner()
            .into_iter()
            .map(|(k, variants)| Closed {
                path: vec![Seg::Key(k)],
                variants,
            })
            .collect(),
    }
}

#[derive(Debug)]
pub(crate) struct PathError(String);

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PathError {}

impl de::Error for PathError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        PathError(msg.to_string())
    }
}

type Rec<'a> = Option<&'a RefCell<Vec<(String, &'static [&'static str])>>>;

struct PathValue<'a> {
    key: &'a str,
    value: &'a str,
    log: Rec<'a>,
}

macro_rules! parse_value {
    ($($method:ident => $visit:ident: $ty:ty),* $(,)?) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, PathError> {
            let parsed: $ty = self.value.parse().map_err(|_| PathError("unparsable".into()))?;
            visitor.$visit(parsed)
        }
    )*};
}

impl<'de, 'a> Deserializer<'de> for PathValue<'a> {
    type Error = PathError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, PathError> {
        visitor.visit_str(self.value)
    }

    parse_value!(
        deserialize_bool => visit_bool: bool, deserialize_i8 => visit_i8: i8,
        deserialize_i16 => visit_i16: i16, deserialize_i32 => visit_i32: i32,
        deserialize_i64 => visit_i64: i64, deserialize_i128 => visit_i128: i128,
        deserialize_u8 => visit_u8: u8, deserialize_u16 => visit_u16: u16,
        deserialize_u32 => visit_u32: u32, deserialize_u64 => visit_u64: u64,
        deserialize_u128 => visit_u128: u128, deserialize_f32 => visit_f32: f32,
        deserialize_f64 => visit_f64: f64, deserialize_char => visit_char: char,
    );

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, PathError> {
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, PathError> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, PathError> {
        if let Some(log) = self.log {
            log.borrow_mut().push((self.key.to_owned(), variants));
        }
        de::value::StrDeserializer::<PathError>::new(self.value)
            .deserialize_enum(name, variants, visitor)
    }

    serde::forward_to_deserialize_any! {
        str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
    }
}

impl<'de, 'a> Deserializer<'de> for PathParams<'a> {
    type Error = PathError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, PathError> {
        self.deserialize_map(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, PathError> {
        visitor.visit_map(PathMap {
            params: self.params,
            log: self.log,
            at: 0,
        })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, PathError> {
        self.deserialize_map(visitor)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, PathError> {
        visitor.visit_seq(PathSeq {
            params: self.params,
            log: self.log,
            at: 0,
        })
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, PathError> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, PathError> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, PathError> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, PathError> {
        visitor.visit_some(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, PathError> {
        self.single()?.deserialize_enum(name, variants, visitor)
    }

    serde::forward_to_deserialize_any! {
        unit unit_struct identifier ignored_any
    }

    // A single value: the one parameter, parsed.
    fn deserialize_bool<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_bool(v)
    }
    fn deserialize_i8<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_i8(v)
    }
    fn deserialize_i16<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_i16(v)
    }
    fn deserialize_i32<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_i32(v)
    }
    fn deserialize_i64<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_i64(v)
    }
    fn deserialize_i128<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_i128(v)
    }
    fn deserialize_u8<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_u8(v)
    }
    fn deserialize_u16<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_u16(v)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_u32(v)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_u64(v)
    }
    fn deserialize_u128<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_u128(v)
    }
    fn deserialize_f32<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_f32(v)
    }
    fn deserialize_f64<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_f64(v)
    }
    fn deserialize_char<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_char(v)
    }
    fn deserialize_str<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_str(v)
    }
    fn deserialize_string<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_string(v)
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_bytes(v)
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, v: V) -> Result<V::Value, PathError> {
        self.single()?.deserialize_byte_buf(v)
    }
}

impl<'a> PathParams<'a> {
    fn single(self) -> Result<PathValue<'a>, PathError> {
        match self.params {
            [(key, value)] => Ok(PathValue {
                key,
                value,
                log: self.log,
            }),
            _ => Err(PathError("not one parameter".into())),
        }
    }
}

struct PathMap<'a> {
    params: &'a [(String, String)],
    log: Rec<'a>,
    at: usize,
}

impl<'de, 'a> MapAccess<'de> for PathMap<'a> {
    type Error = PathError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, PathError> {
        let Some((key, _)) = self.params.get(self.at) else {
            return Ok(None);
        };
        seed.deserialize(de::value::StrDeserializer::<PathError>::new(key))
            .map(Some)
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, PathError> {
        let (key, value) = &self.params[self.at];
        self.at += 1;
        seed.deserialize(PathValue {
            key,
            value,
            log: self.log,
        })
    }
}

struct PathSeq<'a> {
    params: &'a [(String, String)],
    log: Rec<'a>,
    at: usize,
}

impl<'de, 'a> SeqAccess<'de> for PathSeq<'a> {
    type Error = PathError;

    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, PathError> {
        let Some((key, value)) = self.params.get(self.at) else {
            return Ok(None);
        };
        self.at += 1;
        seed.deserialize(PathValue {
            key,
            value,
            log: self.log,
        })
        .map(Some)
    }
}

#[cfg(test)]
#[path = "vocabulary_tests.rs"]
mod tests;
