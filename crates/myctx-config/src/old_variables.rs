use anyhow::Result;

/// Earlier releases read these variables. Ignoring one would leave a secret in a place that nobody looks at, or turn off the
/// search by meaning without a word.
pub(crate) fn refuse_old_variables() -> Result<()> {
    refuse(std::env::vars_os().map(|(name, value)| {
        (
            name.to_string_lossy().into_owned(),
            value.to_string_lossy().trim().is_empty(),
        )
    }))
}

/// Each variable has its name and whether it is empty.
fn refuse(variables: impl Iterator<Item = (String, bool)>) -> Result<()> {
    variables
        // Compose sets a variable without a value to an empty one.
        .filter(|(_, empty)| !empty)
        .try_for_each(|(name, _)| {
            let key = name.strip_suffix("_FILE").unwrap_or(&name);
            if key == "MYCTX_BLOBS_IDENTITIES"
                || key.strip_prefix("MYCTX_STORE_").and_then(|store| store.strip_suffix("_IDENTITIES")).is_some_and(|store| !store.is_empty())
            {
                anyhow::bail!(
                    "{name} is no longer read. Set store_key in [files.stores.<name>.encryption] for each affected store using {{ file = \"...\" }} or {{ encrypted = true }}. Remove the variable and keep the old key for backups"
                );
            }
            match new_place(&name) {
                Some(place) => anyhow::bail!(
                    "{name} is no longer read. Move {place} in config.toml and remove the variable, and the file if it names one. The changelog has an example"
                ),
                None => Ok(()),
            }
        })
}

fn new_place(variable: &str) -> Option<&'static str> {
    match variable {
        "MYCTX_MAIN_KEY" | "MYCTX_SERVER_KEY" | "MYCTX_SERVER_KEY_FILE" | "MYCTX_RESTORE_RECIPIENT" | "MYCTX_RESTORE_RECIPIENT_FILE" => Some("the database key to server.database_key after exporting it with `myctx db key export`"),
        "MYCTX_DB_URL" | "MYCTX_DB_URL_FILE" => {
            Some("the address of the database to db_url in [server]")
        }
        "MYCTX_EMBEDDING_PROVIDER"
        | "MYCTX_EMBEDDING_TOKEN_FILE"
        | "MYCTX_EMBEDDING_URL"
        | "MYCTX_LOCAL_EMBEDDING_URL"
        | "MYCTX_EMBEDDING_MODEL"
        | "MYCTX_EMBEDDING_DIMENSIONS"
        | "MYCTX_CLOUDFLARE_ACCOUNT_ID"
        | "MYCTX_WORKERS_AI_TOKEN_FILE"
        | "MYCTX_EMBEDDING_PROFILES" => {
            Some("the provider and its token to [embeddings.profiles.<name>]")
        }
        _ => is_s3_key(variable).then_some(
            "the S3 keys themselves to access_key_id, secret_access_key and session_token in [files.stores.<name>]",
        ),
    }
}

/// The name of the store is in the middle, or the variable was for the only store.
fn is_s3_key(variable: &str) -> bool {
    let name = variable.strip_suffix("_FILE").unwrap_or(variable);
    ["MYCTX_STORE_", "MYCTX_S3_"]
        .iter()
        .any(|start| name.starts_with(start))
        && ["_ACCESS_KEY_ID", "_SECRET_ACCESS_KEY", "_SESSION_TOKEN"]
            .iter()
            .any(|end| name.ends_with(end))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("MYCTX_DB_URL", false, true)]
    #[case("MYCTX_DB_URL_FILE", false, true)]
    #[case("DATABASE_URL", false, false)]
    #[case("MYCTX_EMBEDDING_TOKEN_FILE", false, true)]
    #[case("MYCTX_EMBEDDING_PROFILES", false, true)]
    #[case("MYCTX_EMBEDDING_URL", true, false)]
    #[case("MYCTX_S3_ACCESS_KEY_ID", false, true)]
    #[case("MYCTX_S3_SESSION_TOKEN_FILE", false, true)]
    #[case("MYCTX_STORE_MYB2_SECRET_ACCESS_KEY_FILE", false, true)]
    #[case("MYCTX_STORE_MYB2_ACCESS_KEY_ID", true, false)]
    #[case("MYCTX_STORE_MYB2_IDENTITIES_FILE", false, true)]
    #[case("MYCTX_STORE_LOCAL_ENC_IDENTITIES", false, true)]
    #[case("MYCTX_BLOBS_IDENTITIES", false, true)]
    #[case("MYCTX_BLOBS_IDENTITIES_FILE", false, true)]
    #[case("MYCTX_BLOBS_IDENTITIES_FILE", true, false)]
    #[case("MYCTX_STORE_LOCAL_ENC_IDENTITIES_FILE", true, false)]
    #[case("MYCTX_STORE_LOCAL_ENC_IDENTITIES_OTHER", false, false)]
    #[case("MYCTX_MAIN_KEY_FILE", false, false)]
    #[case("AWS_SECRET_ACCESS_KEY", false, false)]
    fn an_old_variable_is_refused(#[case] name: &str, #[case] empty: bool, #[case] refused: bool) {
        let checked = refuse(std::iter::once((name.to_owned(), empty)));
        assert_eq!(checked.is_err(), refused);
    }
}
