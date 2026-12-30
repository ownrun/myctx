//! The private `age` keys that a command gets, from the file that an option names or from the environment.

use std::path::Path;

use anyhow::{Context as _, Result};
use myctx_age_keys::{ClassicalKeys, ParsedIdentities};
use myctx_config::{
    EncryptedStoreCliConfig, RecipientPolicy, StoreEncryptionConfig, read_secret_file,
};
use secrecy::{ExposeSecret as _, SecretString};

pub(crate) fn read_identities(
    option: &str,
    file: &Path,
    classical_keys: ClassicalKeys,
) -> Result<ParsedIdentities> {
    read_secret_file(file)
        .map_err(anyhow::Error::from)
        .and_then(|text| {
            Ok(ParsedIdentities::parse(
                text.expose_secret(),
                classical_keys,
            )?)
        })
        .with_context(|| format!("cannot use {option} {}", file.display()))
}

/// Only an old store that is read and no longer written may still have classical keys.
pub(crate) fn classical_keys(encryption: &StoreEncryptionConfig) -> ClassicalKeys {
    match encryption.recipient_policy {
        RecipientPolicy::LegacyReadOnly => ClassicalKeys::Allowed,
        RecipientPolicy::PqRequired => ClassicalKeys::Refused,
    }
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
