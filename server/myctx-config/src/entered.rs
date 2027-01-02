//! How a text or an address gets from the file into its type. No error shows what was entered: it can be a secret in the
//! wrong line.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;

use myctx_types::is_loopback_url;
use serde::de::{DeserializeSeed, Error as _, IntoDeserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use url::Url;

/// Check each name before its settings. Two different spellings can become the same key.
pub(crate) fn by_name<'de, D, K, V>(
    deserializer: D,
    expected: &'static str,
    duplicate: &'static str,
) -> Result<BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    struct Named<K, V> {
        entries: BTreeMap<K, V>,
        expected: &'static str,
        duplicate: &'static str,
    }

    impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Named<K, V> {
        type Value = BTreeMap<K, V>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.expected)
        }

        fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Self::Value, A::Error> {
            std::iter::from_fn(|| {
                let name = map.next_key_seed(&self).transpose()?;
                Some(name.and_then(|name| {
                    self.entries.insert(name, map.next_value()?);
                    Ok(())
                }))
            })
            .collect::<Result<(), _>>()?;
            Ok(self.entries)
        }
    }

    // Refuse a duplicate while we still have the place of the second name.
    impl<'de, K: Deserialize<'de> + Ord, V> DeserializeSeed<'de> for &Named<K, V> {
        type Value = K;

        fn deserialize<D: Deserializer<'de>>(self, key: D) -> Result<K, D::Error> {
            let name = K::deserialize(key)?;
            if self.entries.contains_key(&name) {
                return Err(D::Error::custom(self.duplicate));
            }
            Ok(name)
        }
    }

    deserializer.deserialize_map(Named {
        entries: BTreeMap::new(),
        expected,
        duplicate,
    })
}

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
    T::deserialize(entered.into_deserializer()).map(Some)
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
                    .enumerate()
                    .map(|(index, word)| {
                        T::deserialize(word.into_deserializer()).map_err(|refused: E| {
                            E::custom(format_args!("entry {}: {refused}", index + 1))
                        })
                    })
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
