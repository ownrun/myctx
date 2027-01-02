//! How a text or an address gets from the file into its type. No error shows what was entered: it can be a secret in the
//! wrong line.

use std::collections::HashSet;
use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;

use myctx_types::is_loopback_url;
use serde::de::{Error as _, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, forward_to_deserialize_any};
use url::Url;

/// Why an address is refused. The texts end with a full stop, because `nutype` puts another sentence after them.
#[derive(Debug, thiserror::Error)]
pub enum AddressRefused {
    #[error("must be an address that starts with https:// or http://, and has a host.")]
    NoWebAddress,
    #[error("must start with https://, because http:// is only for this machine.")]
    NotEncrypted,
    #[error("must not have {0}.")]
    Has(&'static str),
    #[error("must not have a path, because myctx needs a host name of its own.")]
    BelowAPath,
}

pub(crate) fn web_address(url: &Url) -> Result<(), AddressRefused> {
    if matches!(url.scheme(), "https" | "http") && url.host_str().is_some() {
        Ok(())
    } else {
        Err(AddressRefused::NoWebAddress)
    }
}

pub(crate) fn https_or_this_machine(url: &Url) -> Result<(), AddressRefused> {
    if url.scheme() == "https" || is_loopback_url(url) {
        Ok(())
    } else {
        Err(AddressRefused::NotEncrypted)
    }
}

pub(crate) fn no_login(url: &Url) -> Result<(), AddressRefused> {
    if url.username().is_empty() && url.password().is_none() {
        Ok(())
    } else {
        Err(AddressRefused::Has("a login"))
    }
}

pub(crate) fn no_query_or_fragment(url: &Url) -> Result<(), AddressRefused> {
    if url.query().is_none() && url.fragment().is_none() {
        Ok(())
    } else {
        Err(AddressRefused::Has("a query or a fragment"))
    }
}

pub(crate) fn no_path(url: &Url) -> Result<(), AddressRefused> {
    if matches!(url.path(), "/" | "") {
        Ok(())
    } else {
        Err(AddressRefused::Has("a path"))
    }
}

pub(crate) fn without_slashes_at_the_end(mut url: Url) -> Url {
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&path);
    url
}

/// For the `Url` in a type.
pub(crate) fn url<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Url, D::Error> {
    let entered = String::deserialize(deserializer)?;
    Url::parse(entered.trim()).map_err(|_not_a_url| D::Error::custom(AddressRefused::NoWebAddress))
}

/// A text that was read already, for a type that reads its own text. The one of `serde` does not know a type around it.
struct Text<E>(String, PhantomData<E>);

impl<'de, E: serde::de::Error> Deserializer<'de> for Text<E> {
    type Error = E;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, E> {
        visitor.visit_string(self.0)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, E> {
        visitor.visit_newtype_struct(self)
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit unit_struct seq
        tuple tuple_struct map struct enum identifier ignored_any
    }
}

/// An empty text is the same as no setting, as in a file that a template has filled.
pub(crate) fn none_if_empty<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let entered = String::deserialize(deserializer)?;
    if entered.trim().is_empty() {
        return Ok(None);
    }
    T::deserialize(Text(entered, PhantomData)).map(Some)
}

/// A list, or one text with spaces between the entries. Keeps the first of equal entries.
#[derive(Debug, Clone)]
pub(crate) struct Words<T>(Vec<T>);

impl<T> Words<T> {
    /// What was entered, or else `usual`.
    pub(crate) fn or<E>(entered: Option<Self>, usual: &[&str]) -> Result<Vec<T>, E>
    where
        T: for<'a> TryFrom<&'a str, Error = E>,
    {
        match entered {
            Some(Self(words)) => Ok(words),
            None => usual.iter().map(|word| T::try_from(word)).collect(),
        }
    }
}

impl<'de, T: Deserialize<'de> + Clone + Eq + Hash> Deserialize<'de> for Words<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OneOrMany<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for OneOrMany<T> {
            type Value = Vec<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of texts, or one text with spaces")
            }

            fn visit_str<E: serde::de::Error>(self, entered: &str) -> Result<Vec<T>, E> {
                entered
                    .split_whitespace()
                    .map(|word| T::deserialize(Text(word.to_owned(), PhantomData)))
                    .collect()
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Vec<T>, A::Error> {
                std::iter::from_fn(|| list.next_element().transpose()).collect()
            }
        }

        let words = deserializer.deserialize_any(OneOrMany(PhantomData))?;
        Ok(Self(without_repeats(words)))
    }
}

/// Keeps the first of equal entries.
pub(crate) fn without_repeats<T: Clone + Eq + Hash>(list: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut seen = HashSet::new();
    list.into_iter()
        .filter(|entry| seen.insert(entry.clone()))
        .collect()
}
