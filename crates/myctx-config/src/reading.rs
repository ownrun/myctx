//! Reads `config.toml` into the types of this crate.
//!
//! The error of the TOML library repeats a value that does not fit, and that can be a secret in the wrong line. So the
//! library only parses the document. Our errors give the place and what was expected. A number or duration outside
//! its limits is also shown.

use std::fmt;
use std::iter::Enumerate;
use std::marker::PhantomData;
use std::ops::Range;

use serde::de::{
    DeserializeOwned, DeserializeSeed, Expected, IntoDeserializer, Unexpected, Visitor,
};
use serde::{Deserializer, de, forward_to_deserialize_any};
use toml::Spanned;
use toml::de::{DeArray, DeInteger, DeTable, DeValue};

pub(crate) fn parse_toml<T: DeserializeOwned>(text: &str) -> anyhow::Result<T> {
    let place = |span: Option<Range<usize>>| {
        let before = text.get(..span?.start)?;
        let line = before.split('\n').count();
        let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
        Some(format!("line {line}, column {column}"))
    };
    let (place, err) = match DeTable::parse(text) {
        Ok(table) => {
            let span = table.span();
            let table = Entered(Spanned::new(span, DeValue::Table(table.into_inner())));
            match table.read(PhantomData::<T>) {
                Ok(read) => return Ok(read),
                Err(refused) => (place(refused.span.clone()), anyhow::Error::new(refused)),
            }
        }
        Err(mut no_toml) => {
            no_toml.set_input(None);
            (place(no_toml.span()), anyhow::Error::new(no_toml))
        }
    };
    Err(match place {
        Some(place) => err.context(place),
        None => err,
    })
}

/// Why a setting is refused, and where it stands.
#[derive(Debug)]
struct Refused {
    reason: String,
    /// From the inside to the outside.
    path: Vec<Step>,
    span: Option<Range<usize>>,
}

#[derive(Debug)]
enum Step {
    Setting(String),
    Entry(usize),
}

impl Refused {
    /// The innermost place counts, because it is the first.
    fn at(mut self, span: Range<usize>) -> Self {
        self.span.get_or_insert(span);
        self
    }

    fn inside(mut self, step: Step) -> Self {
        self.path.push(step);
        self
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.path
            .iter()
            .enumerate()
            .rev()
            .try_for_each(|(steps_left, step)| match step {
                Step::Setting(name) if steps_left + 1 == self.path.len() => f.write_str(name),
                Step::Setting(name) => write!(f, ".{name}"),
                Step::Entry(index) if steps_left == 0 => write!(f, ", entry {}", index + 1),
                Step::Entry(index) => write!(f, "[{index}]"),
            })?;
        if !self.path.is_empty() {
            f.write_str(": ")?;
        }
        f.write_str(&self.reason)
    }
}

impl std::error::Error for Refused {}

impl de::Error for Refused {
    fn custom<T: fmt::Display>(reason: T) -> Self {
        Self {
            reason: reason.to_string(),
            path: Vec::new(),
            span: None,
        }
    }

    fn invalid_type(_entered: Unexpected<'_>, expected: &dyn Expected) -> Self {
        Self::custom(format_args!(
            "has a value of the wrong kind, expected {expected}"
        ))
    }

    fn invalid_value(_entered: Unexpected<'_>, expected: &dyn Expected) -> Self {
        Self::custom(format_args!(
            "has a value that does not fit, expected {expected}"
        ))
    }

    fn unknown_field(_entered: &str, expected: &'static [&'static str]) -> Self {
        Self::custom(format_args!(
            "unknown field, expected one of: {}",
            expected.join(", ")
        ))
    }

    fn unknown_variant(_entered: &str, expected: &'static [&'static str]) -> Self {
        Self::custom(format_args!("must be one of: {}", expected.join(", ")))
    }
}

/// A value of the file, with its place.
struct Entered<'i>(Spanned<DeValue<'i>>);

impl<'de> Entered<'de> {
    // A type may refuse a value after reading it, when the deserializer is already gone.
    fn read<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, Refused> {
        let span = self.0.span();
        seed.deserialize(self).map_err(|refused| refused.at(span))
    }

    fn visit<V: Visitor<'de>>(self, visitor: V, keys: Keys) -> Result<V::Value, Refused> {
        match self.0.into_inner() {
            DeValue::String(text) => visitor.visit_string(text.into_owned()),
            DeValue::Integer(number) => visit_integer(&number, visitor),
            DeValue::Float(number) => match number.as_str().parse() {
                Ok(number) => visitor.visit_f64(number),
                Err(_) => Err(de::Error::invalid_value(
                    Unexpected::Other("number"),
                    &visitor,
                )),
            },
            DeValue::Boolean(yes) => visitor.visit_bool(yes),
            DeValue::Datetime(_) => {
                Err(de::Error::invalid_type(Unexpected::Other("date"), &visitor))
            }
            DeValue::Array(list) => Entries {
                left: list.into_iter().enumerate(),
            }
            .read(visitor, "extra setting"),
            DeValue::Table(table) => visitor.visit_map(SettingsOf::new(table, keys)),
        }
    }
}

impl<'de> Deserializer<'de> for Entered<'de> {
    type Error = Refused;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        self.visit(visitor, Keys::Fields(&[]))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Refused> {
        self.visit(visitor, Keys::Fields(fields))
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        self.visit(visitor, Keys::Names)
    }

    /// TOML has no value for "nothing", so a setting that is there has one.
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Refused> {
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Refused> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Refused> {
        if name == PROVIDER {
            return visitor.visit_enum(self);
        }
        match self.0.into_inner() {
            DeValue::String(word) => {
                let word: de::value::CowStrDeserializer<'_, Refused> = word.into_deserializer();
                word.deserialize_enum(name, variants, visitor)
            }
            _ => Err(de::Error::unknown_variant("", variants)),
        }
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf unit unit_struct seq tuple
        tuple_struct identifier ignored_any
    }
}

// Serde's internally tagged enums buffer the fields without their spans. Read the tag straight from
// the table instead, even when it comes last. RawProvider uses this name for its enum.
const PROVIDER: &str = "provider";

impl<'de> de::EnumAccess<'de> for Entered<'de> {
    type Error = Refused;
    type Variant = ProviderFields<'de>;

    fn variant_seed<S: DeserializeSeed<'de>>(
        self,
        seed: S,
    ) -> Result<(S::Value, Self::Variant), Refused> {
        let (tag, fields) = match self.0.into_inner() {
            DeValue::Table(mut table) => (table.remove(PROVIDER), ProviderFields::Table(table)),
            // In a list the tag is always first.
            DeValue::Array(list) => {
                let mut left = list.into_iter().enumerate();
                let tag = left.next().map(|(_, tag)| tag);
                (tag, ProviderFields::List(Entries { left }))
            }
            _ => return Err(de::Error::custom("expected a table of provider settings")),
        };
        let tag = tag.ok_or_else(|| de::Error::missing_field(PROVIDER))?;
        let tag = Entered(tag)
            .read(seed)
            .map_err(|err| err.inside(Step::Setting(PROVIDER.into())))?;
        Ok((tag, fields))
    }
}

enum ProviderFields<'i> {
    Table(DeTable<'i>),
    List(Entries<'i>),
}

impl<'de> de::VariantAccess<'de> for ProviderFields<'de> {
    type Error = Refused;

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Refused> {
        match self {
            Self::Table(table) => visitor.visit_map(SettingsOf::new(table, Keys::Fields(fields))),
            Self::List(entries) => entries.read(visitor, "extra provider setting"),
        }
    }

    fn unit_variant(self) -> Result<(), Refused> {
        Err(de::Error::custom("a provider must have named fields"))
    }

    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, _seed: S) -> Result<S::Value, Refused> {
        Err(de::Error::custom("a provider must have named fields"))
    }

    fn tuple_variant<V: Visitor<'de>>(self, _len: usize, _visitor: V) -> Result<V::Value, Refused> {
        Err(de::Error::custom("a provider must have named fields"))
    }
}

struct Entries<'i> {
    left: Enumerate<<DeArray<'i> as IntoIterator>::IntoIter>,
}

impl<'de> Entries<'de> {
    // A derived struct reads only its own fields from a list. Report the first one left over.
    fn read<V: Visitor<'de>>(
        mut self,
        visitor: V,
        reason: &'static str,
    ) -> Result<V::Value, Refused> {
        let value = visitor.visit_seq(&mut self)?;
        if let Some((index, extra)) = self.left.next() {
            return Err(<Refused as de::Error>::custom(reason)
                .at(extra.span())
                .inside(Step::Entry(index)));
        }
        Ok(value)
    }
}

impl<'de> de::SeqAccess<'de> for Entries<'de> {
    type Error = Refused;

    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, Refused> {
        let Some((index, entry)) = self.left.next() else {
            return Ok(None);
        };
        Entered(entry)
            .read(seed)
            .map(Some)
            .map_err(|refused| refused.inside(Step::Entry(index)))
    }
}

enum Keys {
    /// Only names known to the struct may be shown. Ignored and untyped tables can contain arbitrary keys.
    Fields(&'static [&'static str]),
    /// A map checks its keys as StoreName, Username or EmbeddingProfile before reading the values.
    Names,
}

struct SettingsOf<'i> {
    left: Enumerate<<DeTable<'i> as IntoIterator>::IntoIter>,
    keys: Keys,
    /// Of the setting whose name was read last.
    value: Option<(Step, Spanned<DeValue<'i>>)>,
}

impl<'i> SettingsOf<'i> {
    fn new(table: DeTable<'i>, keys: Keys) -> Self {
        Self {
            left: table.into_iter().enumerate(),
            keys,
            value: None,
        }
    }
}

impl<'de> de::MapAccess<'de> for SettingsOf<'de> {
    type Error = Refused;

    fn next_key_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, Refused> {
        let Some((index, (name, value))) = self.left.next() else {
            return Ok(None);
        };
        let key = name.get_ref().as_ref();
        let step = match self.keys {
            Keys::Fields(fields) if !fields.contains(&key) => Step::Entry(index),
            Keys::Fields(_) | Keys::Names => Step::Setting(key.trim().to_owned()),
        };
        let name = Spanned::new(name.span(), DeValue::String(name.into_inner()));
        let read = Entered(name)
            .read(seed)
            .map_err(|refused| match self.keys {
                Keys::Names => refused.inside(Step::Entry(index)),
                Keys::Fields(_) => refused,
            })?;
        self.value = Some((step, value));
        Ok(Some(read))
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, Refused> {
        let (step, value) = self
            .value
            .take()
            .ok_or_else(|| <Refused as de::Error>::custom("a value was read before its name"))?;
        Entered(value)
            .read(seed)
            .map_err(|refused| refused.inside(step))
    }
}

/// A number that is too large for `serde` is as wrong as one that is too large for its setting.
fn visit_integer<'de, V: Visitor<'de>>(
    number: &DeInteger<'_>,
    visitor: V,
) -> Result<V::Value, Refused> {
    if let Ok(number) = i64::from_str_radix(number.as_str(), number.radix()) {
        return visitor.visit_i64(number);
    }
    match u64::from_str_radix(number.as_str(), number.radix()) {
        Ok(number) => visitor.visit_u64(number),
        Err(_) => Err(de::Error::invalid_value(
            Unexpected::Other("number"),
            &visitor,
        )),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context, Result};
    use rstest::rstest;

    use super::*;
    use crate::RawConfig;
    use crate::fixtures::base_toml;

    #[rstest]
    #[case::client_id(
        "[auth.provider]\nclient_id = ' '",
        "line 2, column 13: auth.provider.client_id: "
    )]
    #[case::console_scope(
        "[auth.external_as]\ndefault_scopes = ['console:full']",
        "line 2, column 19: auth.external_as.default_scopes, entry 1: must be one of "
    )]
    #[case::folder(
        "[files]\nblob_dir = ''",
        "line 2, column 12: files.blob_dir: must be the path of a folder."
    )]
    #[case::folder_of_a_store(
        "[files.stores.one]\ntype = 'local'\nblob_dir = ''",
        "line 3, column 12: files.stores.one.blob_dir: must be the path of a folder."
    )]
    #[case::generation(
        "[[files.stores.one.encryption.generations]]\nid = 0",
        "line 2, column 6: files.stores.one.encryption.generations[0].id: must be at least 1, not 0."
    )]
    #[case::active_generation(
        "[files.stores.one.encryption]\nactive_gen = 0",
        "line 2, column 14: files.stores.one.encryption.active_gen: must be at least 1, not 0."
    )]
    fn a_wrong_setting_is_named_by_its_place(
        #[case] toml: &str,
        #[case] reason: &str,
    ) -> Result<()> {
        let error = parse_toml::<RawConfig>(toml)
            .err()
            .context("it was accepted")?;
        let shown = format!("{error:#}");
        assert!(shown.starts_with(reason), "{shown}");
        Ok(())
    }

    #[rstest]
    #[case::capitals("ONE")]
    #[case::whitespace("' one '")]
    fn repeated_store_points_to_the_second_name(#[case] second: &str) -> Result<()> {
        let settings =
            format!("[files.stores.one]\ntype = 'local'\n[files.stores.{second}]\ntype = 'local'");
        let error = parse_toml::<RawConfig>(&settings)
            .err()
            .context("one store replaced another")?;
        assert_eq!(
            format!("{error:#}"),
            "line 3, column 15: files.stores, entry 2: two stores have the same name after trimming whitespace and ignoring case"
        );
        Ok(())
    }

    #[rstest]
    #[case::user("alice", "' alice'")]
    #[case::user_trimmed_first("' alice'", "alice")]
    fn repeated_quota_user_points_to_the_second_name(
        #[case] first: &str,
        #[case] second: &str,
    ) -> Result<()> {
        let settings = format!(
            "[quotas.users.{first}]\ndocuments = 0\n[quotas.users.{second}]\ndocuments = 200\n{}",
            base_toml("")
        );
        let error = parse_toml::<RawConfig>(&settings)
            .err()
            .context("one quota replaced another")?;
        assert_eq!(
            format!("{error:#}"),
            "line 3, column 15: quotas.users, entry 2: two users have the same name after trimming whitespace"
        );
        Ok(())
    }

    #[rstest]
    #[case::profile("default", "' default'")]
    #[case::profile_trimmed_first("' default'", "default")]
    fn repeated_profile_points_to_the_second_name(
        #[case] first: &str,
        #[case] second: &str,
    ) -> Result<()> {
        let settings = format!(
            "[embeddings.profiles.{first}]\nprovider='bge-m3'\nhost='novita'\ntoken='DEMO-token'\n\
         [embeddings.profiles.{second}]\nprovider='bge-m3'\nhost='ovhcloud'\ntoken='DEMO-other'\n{}",
            base_toml("")
        );
        let error = parse_toml::<RawConfig>(&settings)
            .err()
            .context("one profile replaced another")?;
        assert_eq!(
            format!("{error:#}"),
            "line 5, column 22: embeddings.profiles, entry 2: two profiles have the same name after trimming whitespace"
        );
        Ok(())
    }
}
