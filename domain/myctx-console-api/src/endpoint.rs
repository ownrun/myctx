//! What an endpoint is, and how its address is written. The list is in [`crate::endpoints`].

use std::fmt;
use std::marker::PhantomData;

use myctx_types::{
    AgentId, CallUuid, CircleName, ConnectedAccountUuid, QuestionUuid, RecordOrVersionUuid,
    RecordUuid, SessionUuid, UploadUuid, Username,
};
use serde::{Deserialize, Serialize};
use url::form_urlencoded;

use crate::query::QueryValues;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

/// The method and path of an endpoint. `{name}` in the path stands for one value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Address {
    pub method: Method,
    pub path: &'static str,
}

/// The address of an endpoint and what goes over it: the values in the path, the query, the body of
/// the request and the answer. `()` stands for no values, no query and no answer.
pub struct Endpoint<Path, Query, Body, Answer> {
    address: Address,
    types: PhantomData<fn(Path, Query, Body) -> Answer>,
}

/// The request has no body.
pub enum NoBody {}

/// The bytes of a file. Their type is only known when they arrive, so the endpoint shares its address
/// and query, and each side reads or writes the bytes itself.
pub enum RawBytes {}

/// `{}`, for a request that needs nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptyJson {}

impl<Path: PathValues, Query, Answer> Endpoint<Path, Query, NoBody, Answer> {
    pub(crate) const fn get(path: &'static str) -> Self {
        Self::new(Method::Get, path)
    }
}

impl<Path: PathValues, Query, Body, Answer> Endpoint<Path, Query, Body, Answer> {
    pub(crate) const fn post(path: &'static str) -> Self {
        Self::new(Method::Post, path)
    }

    pub(crate) const fn put(path: &'static str) -> Self {
        Self::new(Method::Put, path)
    }

    pub(crate) const fn patch(path: &'static str) -> Self {
        Self::new(Method::Patch, path)
    }

    pub(crate) const fn delete(path: &'static str) -> Self {
        Self::new(Method::Delete, path)
    }

    /// The list consists of constants, so a wrong number of values does not compile.
    const fn new(method: Method, path: &'static str) -> Self {
        assert!(
            count_names(path.as_bytes()) == Path::COUNT,
            "the path needs one name in braces for each value"
        );
        Self {
            address: Address { method, path },
            types: PhantomData,
        }
    }
}

impl<Path, Query, Body, Answer> Endpoint<Path, Query, Body, Answer> {
    #[must_use]
    pub const fn address(&self) -> Address {
        self.address
    }
}

impl<Path: PathValues, Query: QueryValues, Body, Answer> Endpoint<Path, Query, Body, Answer> {
    /// The path with its values and the query, both encoded.
    #[must_use]
    pub fn url(&self, path: &Path, query: &Query) -> String {
        let mut values = path.encoded().into_iter();
        let path = self
            .address
            .path
            .split('/')
            .map(|part| {
                // `new` has checked that there is a value for each name.
                part.starts_with('{')
                    .then(|| values.next())
                    .flatten()
                    .unwrap_or_else(|| part.to_string())
            })
            .collect::<Vec<_>>()
            .join("/");
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(
                query
                    .values()
                    .into_iter()
                    .filter_map(|(name, value)| Some((name, value?))),
            )
            .finish();
        if query.is_empty() {
            path
        } else {
            format!("{path}?{query}")
        }
    }
}

const fn count_names(path: &[u8]) -> usize {
    match path {
        [] => 0,
        [b'/', b'{', b'a'..=b'z', rest @ ..] => 1 + after_name(rest),
        [first, rest @ ..] => {
            assert!(
                *first != b'{' && *first != b'}',
                "a name in braces fills a whole part of the path"
            );
            count_names(rest)
        }
    }
}

const fn after_name(path: &[u8]) -> usize {
    assert!(
        matches!(path, [b'}'] | [b'}', b'/', ..] | [b'a'..=b'z' | b'_', ..]),
        "a name in braces fills a whole part of the path"
    );
    match path {
        [] => 0,
        [b'}', rest @ ..] => count_names(rest),
        [_, rest @ ..] => after_name(rest),
    }
}

/// What can stand for one `{name}` in a path.
pub trait PathValue: fmt::Display {}

impl PathValue for AgentId {}
impl PathValue for CircleName {}
impl PathValue for QuestionUuid {}
impl PathValue for CallUuid {}
impl PathValue for RecordOrVersionUuid {}
impl PathValue for RecordUuid {}
impl PathValue for SessionUuid {}
impl PathValue for ConnectedAccountUuid {}
impl PathValue for UploadUuid {}
impl PathValue for Username {}
/// The number of a version.
impl PathValue for i32 {}
/// The number of a part.
impl PathValue for u32 {}
/// The ID of a linked sign-in and the token of a draft. Only the server knows what is in them.
impl PathValue for String {}

/// The values of one path, in their order.
pub trait PathValues {
    const COUNT: usize;

    fn encoded(&self) -> Vec<String>;
}

impl PathValues for () {
    const COUNT: usize = 0;

    fn encoded(&self) -> Vec<String> {
        Vec::new()
    }
}

impl<A: PathValue> PathValues for A {
    const COUNT: usize = 1;

    fn encoded(&self) -> Vec<String> {
        vec![encode_segment(self)]
    }
}

impl<A: PathValue, B: PathValue> PathValues for (A, B) {
    const COUNT: usize = 2;

    fn encoded(&self) -> Vec<String> {
        vec![encode_segment(&self.0), encode_segment(&self.1)]
    }
}

/// Keep only the unreserved characters of RFC 3986, so that a value stays one part of the path.
fn encode_segment(value: &impl PathValue) -> String {
    value
        .to_string()
        .bytes()
        .map(|byte| match byte {
            b'-' | b'.' | b'_' | b'~' => char::from(byte).to_string(),
            _ if byte.is_ascii_alphanumeric() => char::from(byte).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}
