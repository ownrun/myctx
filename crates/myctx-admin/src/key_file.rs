//! The private `age` keys that a command gets, from the file that an option names or from the environment.

use std::path::Path;

use anyhow::{Context as _, Result};
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_config::{EncryptedStoreCliConfig, read_secret_file};

pub(crate) fn read_identities(
    option: &str,
    file: &Path,
    classical_keys: ClassicalKeys,
) -> Result<AgeIdentities> {
    read_secret_file(file)
        .map_err(anyhow::Error::from)
        .and_then(|text| Ok(AgeIdentities::parse(&text, classical_keys)?))
        // Without the path, because somebody may have pasted the key itself.
        .with_context(|| format!("cannot use the file in {option}"))
}

/// Takes the private keys of a store that came from the environment, for a command that also has `--identity`.
pub(crate) fn take_identities(bundle: &mut EncryptedStoreCliConfig) -> Result<AgeIdentities> {
    bundle.identities.take().with_context(|| {
        format!(
            "missing age private identities for store {:?} (set MYCTX_STORE_{}_IDENTITIES_FILE, MYCTX_BLOBS_IDENTITIES_FILE, or pass --identity <path>)",
            bundle.store_name,
            bundle.store_name.env_suffix()
        )
    })
}
