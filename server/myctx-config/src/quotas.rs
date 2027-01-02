use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::Username;

#[derive(Debug, Default, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum QuotaPeriod {
    Hour,
    Day,
    #[default]
    Month,
}

/// None inherits the per-user default for an override, otherwise it means unlimited.
/// Zero prohibits growth. TOML integers are bounded by PostgreSQL BIGINT.
#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct QuotaLimits {
    pub documents: Option<u64>,
    pub content_bytes: Option<u64>,
    pub file_bytes: Option<u64>,
    pub embedding_bytes: Option<u64>,
}

#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct QuotasConfig {
    pub period: QuotaPeriod,
    pub server: QuotaLimits,
    pub per_user: QuotaLimits,
    #[serde(deserialize_with = "users_by_name")]
    pub users: BTreeMap<Username, QuotaLimits>,
}

fn users_by_name<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<Username, QuotaLimits>, D::Error> {
    crate::entered::by_name(
        deserializer,
        "a table of users",
        "two users have the same name after trimming whitespace",
    )
}

impl QuotasConfig {
    pub fn limits_embeddings(&self) -> bool {
        [&self.server, &self.per_user]
            .into_iter()
            .chain(self.users.values())
            .any(|limits| limits.embedding_bytes.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_is_a_limit_and_typos_are_errors() -> anyhow::Result<()> {
        let q: QuotasConfig = crate::parse_toml(
            "period='day'\n[per_user]\ndocuments=3\n[users.alice]\nfile_bytes=0",
        )?;
        let alice = q.users.values().next().map(|limits| limits.file_bytes);
        assert_eq!(alice, Some(Some(0)));
        assert_eq!(q.period, QuotaPeriod::Day);
        [
            "period='week'",
            "[per_user]\ndocuments=-1",
            "[server]\nfiles_bytes=1",
            "[users.kid-1]\nfile_bytes=0",
        ]
        .into_iter()
        .for_each(|invalid| {
            assert!(crate::parse_toml::<QuotasConfig>(invalid).is_err());
        });
        Ok(())
    }
}
