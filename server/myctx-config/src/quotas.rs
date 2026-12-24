use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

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
    pub users: BTreeMap<Username, QuotaLimits>,
}

impl QuotasConfig {
    pub fn any_limit(&self, field: impl Fn(&QuotaLimits) -> Option<u64>) -> bool {
        [&self.server, &self.per_user]
            .into_iter()
            .chain(self.users.values())
            .any(|limits| field(limits).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_is_a_limit_and_typos_are_errors() -> anyhow::Result<()> {
        let q: QuotasConfig =
            toml::from_str("period='day'\n[per_user]\ndocuments=3\n[users.alice]\nfile_bytes=0")?;
        assert!(q.any_limit(|l| l.file_bytes));
        assert!(!q.any_limit(|l| l.embedding_bytes));
        assert_eq!(q.period, QuotaPeriod::Day);
        [
            "period='week'",
            "[per_user]\ndocuments=-1",
            "[server]\nfiles_bytes=1",
            "[users.postgres]\nfile_bytes=0",
        ]
        .into_iter()
        .for_each(|invalid| {
            assert!(toml::from_str::<QuotasConfig>(invalid).is_err());
        });
        Ok(())
    }
}
