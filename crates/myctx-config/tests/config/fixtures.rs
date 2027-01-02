//! Settings and keys shared by unit tests and tests of the public interface.

use std::collections::BTreeMap;
use std::fs;

use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys, new_identity};
use myctx_types::StoreName;

use crate::{Config, RuntimeSecrets};

/// A file as the server requires it. Returns its path.
pub(crate) fn secret_file(dir: &tempfile::TempDir, name: &str, text: &str) -> Result<String> {
    let path = dir.path().join(name);
    fs::write(&path, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(path.to_str().context("path")?.to_owned())
}

pub(crate) fn test_identities() -> Result<AgeIdentities> {
    let (private, _public) = new_identity()?;
    Ok(AgeIdentities::parse(
        private.as_ref(),
        ClassicalKeys::Refused,
    )?)
}

/// The public keys tell which private ones were loaded.
pub(crate) fn public_keys(identities: Option<&AgeIdentities>) -> Result<Vec<AgeRecipient>> {
    Ok(identities.context("no private keys")?.recipients()?)
}

/// Stores that only take post-quantum keys.
pub(crate) fn encrypted_stores(names: &[&StoreName]) -> BTreeMap<StoreName, ClassicalKeys> {
    names
        .iter()
        .map(|name| ((*name).clone(), ClassicalKeys::Refused))
        .collect()
}

pub(crate) fn texts<T: AsRef<str>>(list: &[T]) -> Vec<&str> {
    list.iter().map(AsRef::as_ref).collect()
}

/// `client` goes into `[auth.provider]` and `external` into `[auth.external_as]`.
pub(crate) fn toml_with(client: &str, external: &str) -> String {
    base_toml(external).replace(
        "client_id = \"myctx-console\"",
        &format!("client_id = \"myctx-console\"\n{client}"),
    )
}

pub(crate) fn refused_without_the_secret<T>(loaded: Result<T>, reason: &str) -> Result<()> {
    let error = loaded.err().context("it was accepted")?;
    let shown = format!("{error:#}");
    assert!(shown.contains(reason), "{shown}");
    assert!(
        !shown.contains("DEMO") && !shown.contains("7341"),
        "{shown}"
    );
    Ok(())
}

pub(crate) fn base_toml(extra: &str) -> String {
    format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]
{extra}
"#
    )
}

/// Each of these stores is encrypted and has a private key.
pub(crate) fn store_test_secrets(stores: &[&str]) -> anyhow::Result<RuntimeSecrets> {
    let mut secrets = RuntimeSecrets::default();
    stores.iter().try_for_each(|name| {
        let keys = test_identities()?;
        secrets
            .store_identities
            .insert(StoreName::try_new(*name)?, keys);
        anyhow::Ok(())
    })?;
    Ok(secrets)
}

pub(crate) fn s3_store_block(
    name: &str,
    endpoint: &str,
    bucket: &str,
    prefix: &str,
    store_id: &str,
    recipient: &str,
) -> String {
    let commitment = "0123456789abcdef".repeat(4);
    format!(
        r#"
[files.stores.{name}]
type = "s3"
access_key_id = "AKIAEXAMPLE"
secret_access_key = "SECRETEXAMPLE"
endpoint = "{endpoint}"
region = "us-west-004"
bucket = "{bucket}"
prefix = "{prefix}"
path_style = true

[files.stores.{name}.encryption]
mode = "encrypted"
store_id = "{store_id}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
]
recipients = [
  "{recipient}",
]
"#
    )
}

pub(crate) fn local_enc_store_block(
    name: &str,
    blob_dir: &str,
    store_id: &str,
    recipient: &str,
    policy: &str,
) -> String {
    let commitment = "0123456789abcdef".repeat(4);
    format!(
        r#"
[files.stores.{name}]
type = "local"
blob_dir = "{blob_dir}"

[files.stores.{name}.encryption]
mode = "encrypted"
store_id = "{store_id}"
recipient_policy = "{policy}"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
]
recipients = [
  "{recipient}",
]
"#
    )
}

pub(crate) fn wrap_files_toml(files_body: &str) -> String {
    format!(
        "[server]\npublic_base_url = \"https://ctx.example.com\"\n\
         [auth.provider]\nid = \"rauthy\"\nissuer = \"https://id.example.com\"\nclient_id = \"lc\"\n{files_body}\n"
    )
}

/// Settings with these lines in `[server]` and these sections.
pub(crate) fn test_config(server: &str, sections: &str, secrets: RuntimeSecrets) -> Result<Config> {
    let toml = format!(
        r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"
{server}

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

{sections}
"#
    );
    Config::from_toml_and_secrets(&toml, secrets)
}
