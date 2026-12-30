//! The private `age` keys that a command gets, from the file that an option names or from the environment.

use std::path::Path;

use anyhow::{Context as _, Result};
use myctx_age_keys::ParsedIdentities;
use myctx_config::{
    EncryptedStoreCliConfig, RecipientPolicy, StoreEncryptionConfig, read_secret_file,
};
use secrecy::{ExposeSecret as _, SecretString};

pub(crate) fn read_identities(
    option: &str,
    file: &Path,
    allow_legacy_classical: bool,
) -> Result<ParsedIdentities> {
    read_secret_file(file)
        .map_err(anyhow::Error::from)
        .and_then(|text| ParsedIdentities::parse(text.expose_secret(), allow_legacy_classical))
        .with_context(|| format!("cannot use {option} {}", file.display()))
}

/// Only an old store that is read and no longer written may still have classical keys.
pub(crate) fn allows_classical(encryption: &StoreEncryptionConfig) -> bool {
    encryption.recipient_policy == RecipientPolicy::LegacyReadOnly
}

/// Takes the private keys of a store that came from the environment, for a command that also has `--identity`.
pub(crate) fn take_identities(bundle: &mut EncryptedStoreCliConfig) -> Result<SecretString> {
    bundle.identities.take().with_context(|| {
        format!(
            "missing age private identities for store {:?} (set MYCTX_STORE_{}_IDENTITIES_FILE, MYCTX_BLOBS_IDENTITIES_FILE, or pass --identity <path>)",
            bundle.store_name,
            bundle.store_name.env_suffix()
        )
    })
}
