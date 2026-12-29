//! What do the console and the server send each other?
//!
//! Never knows: How either of them works.
//!
//! Portable JSON wire contracts shared between the `myctx` HTTP server and web clients. [`endpoints`] lists
//! every endpoint with its method, path and types.
//!
//! Keep this crate free of server (`axum`, `sqlx`, `tokio`) and browser (`leptos`, `web-sys`)
//! frameworks so both native and `wasm32-unknown-unknown` builds can import it directly.

pub mod agents;
pub mod auth;
pub mod circles;
pub mod content;
pub mod endpoint;
pub mod endpoints;
mod query;
pub mod sources;
#[cfg(test)]
mod tests;

use std::fmt;
use std::str::FromStr;

pub use jiff::Timestamp;
pub use jiff::civil::Date;
use myctx_types::{AclRole, CircleAccess, CircleName, Username};
pub use query::QueryValues;
use serde::{Deserialize, Deserializer, Serialize};

pub(crate) fn deserialize_opt_blank_as_none<'de, D, T>(
    deserializer: D,
) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    let Some(raw) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    raw.parse::<T>().map(Some).map_err(serde::de::Error::custom)
}

pub(crate) fn deserialize_opt_trimmed_blank_as_none<'de, D, T>(
    deserializer: D,
) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    let Some(raw) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed
        .parse::<T>()
        .map(Some)
        .map_err(serde::de::Error::custom)
}

pub(crate) fn deserialize_vec_skip_blank<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    let Some(raw) = Option::<Vec<String>>::deserialize(deserializer)? else {
        return Ok(Vec::new());
    };
    raw.into_iter()
        .filter(|item| !item.trim().is_empty())
        .map(|item| item.parse::<T>().map_err(serde::de::Error::custom))
        .collect()
}

/// Tell a key with `null` apart from a missing key: `#[serde(default)]` gives `None`, this `Some(None)`.
pub(crate) fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

pub(crate) fn deserialize_opt_query_i64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptQueryI64Visitor;

    impl<'de> serde::de::Visitor<'de> for OptQueryI64Visitor {
        type Value = Option<i64>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an optional integer or numeric string")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
            Ok(Some(value))
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            i64::try_from(value).map(Some).map_err(E::custom)
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed.parse::<i64>().map(Some).map_err(E::custom)
        }
    }

    deserializer.deserialize_option(OptQueryI64Visitor)
}

pub(crate) fn deserialize_opt_query_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptQueryBoolVisitor;

    impl<'de> serde::de::Visitor<'de> for OptQueryBoolVisitor {
        type Value = Option<bool>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an optional boolean or flag string (1/0/true/false/yes/no)")
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
        where
            D2: Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
            Ok(Some(value))
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            let trimmed = value.trim();
            match trimmed {
                "" => Ok(None),
                "0" => Ok(Some(false)),
                "1" => Ok(Some(true)),
                _ if trimmed.eq_ignore_ascii_case("true")
                    || trimmed.eq_ignore_ascii_case("yes") =>
                {
                    Ok(Some(true))
                }
                _ if trimmed.eq_ignore_ascii_case("false")
                    || trimmed.eq_ignore_ascii_case("no") =>
                {
                    Ok(Some(false))
                }
                _ => Err(E::custom("invalid boolean query flag")),
            }
        }
    }

    deserializer.deserialize_option(OptQueryBoolVisitor)
}

/// Generic `{ "ok": true }` acknowledgment envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OkResponse {
    pub ok: bool,
}

impl OkResponse {
    pub const OK: Self = Self { ok: true };
}

/// Generic `{ "deleted": true }` acknowledgment envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedResponse {
    pub deleted: bool,
}

/// Standard JSON error envelope returned by Console `/api/*` endpoints.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiErrorEnvelope {
    pub error: ApiErrorBody,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// Inner error details inside [`ApiErrorEnvelope`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauth_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Portable document member ACL entry serialized across Console responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentMemberView {
    pub member: Username,
    pub role: AclRole,
    /// They see what was current then, and everything after that.
    pub added_at: Timestamp,
}

/// Portable linked circle entry on a document serialized across Console responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentCircleView {
    pub circle: CircleName,
    pub access: CircleAccess,
    /// They see what was current then, and everything after that.
    pub added_at: Timestamp,
}
