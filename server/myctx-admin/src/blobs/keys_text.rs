//! What `myctx keys` reads from the environment and prints for `config.toml`.

use std::path::PathBuf;

use anyhow::{Context, Result};
use myctx_age_keys::{AgeRecipient, ParsedIdentities};
use myctx_blobs::maintenance::{KeysInitOutcome, KeysInspectOutcome, KeysRecoverExistingOutcome};
use myctx_types::{GenerationCommitment, StoreId, StoreName};
use zeroize::Zeroizing;

/// Render the exact copy-paste TOML snippet for `[files.stores.<name>.encryption]`.
fn render_encryption_toml_snippet(
    store_name: &StoreName,
    store_id: StoreId,
    gen_id: u32,
    min_next_gen: u32,
    commitment: &GenerationCommitment,
    recipients: &[AgeRecipient],
) -> String {
    let mut out = String::new();
    out.push_str(&format!("[files.stores.{store_name}.encryption]\n"));
    out.push_str("mode = \"encrypted\"\n");
    out.push_str(&format!("store_id = \"{store_id}\"\n"));
    out.push_str("recipient_policy = \"pq-required\"\n");
    out.push_str(&format!("active_gen = {gen_id}\n"));
    out.push_str(&format!("min_next_gen = {min_next_gen}\n"));
    out.push_str("generations = [\n");
    out.push_str(&format!(
        "  {{ id = {gen_id}, commitment = \"{commitment}\" }},\n"
    ));
    out.push_str("]\n");
    out.push_str("recipients = [\n");
    recipients.iter().for_each(|r| {
        out.push_str(&format!("  \"{}\",\n", r.as_str()));
    });
    out.push_str("]\n");
    out
}

/// Render the exact copy-paste TOML snippet for `[files.stores.<name>.encryption]`.
pub fn render_keys_init_snippet(outcome: &KeysInitOutcome, recipients: &[AgeRecipient]) -> String {
    render_encryption_toml_snippet(
        &outcome.store_name,
        outcome.store_id,
        outcome.gen_id,
        outcome.min_next_gen,
        &outcome.commitment,
        recipients,
    )
}

/// Render the exact TOML update hint for `[files.stores.<name>.encryption]`.
pub fn render_keys_update_hint(outcome: &KeysInitOutcome) -> String {
    format!(
        "# Update [files.stores.{}.encryption] in config.toml:\n\
         # 1. Keep existing generations during migration and add the new generation:\n\
         #      {{ id = {}, commitment = \"{}\" }},\n\
         # 2. Switch active writes and advance the monotonic floor:\n\
         active_gen = {}\n\
         min_next_gen = {}\n",
        outcome.store_name,
        outcome.gen_id,
        outcome.commitment,
        outcome.gen_id,
        outcome.min_next_gen
    )
}

/// Render the trust-on-first-use TOML snippet for `[files.stores.<name>.encryption]`.
pub fn render_keys_recover_existing_snippet(
    outcome: &KeysRecoverExistingOutcome,
    recipients: &[AgeRecipient],
) -> String {
    render_encryption_toml_snippet(
        &outcome.store_name,
        outcome.store_id,
        outcome.gen_id,
        outcome.min_next_gen,
        &outcome.commitment,
        recipients,
    )
}

/// Render the trust-on-first-use TOML snippet for `[files.stores.<name>.encryption]`.
pub fn render_keys_inspect_snippet(
    outcome: &KeysInspectOutcome,
    recipients: &[AgeRecipient],
) -> String {
    format!(
        "# NOTE: Single-generation snippet for generation {} only.\n\
         # On an established multi-generation store, merge `{{ id = {}, commitment = \"{}\" }}`\n\
         # into your existing `generations = [...]` list and preserve your existing `active_gen`\n\
         # and `min_next_gen` instead of copying this block verbatim and dropping other generations.\n\
         {}",
        outcome.gen_id,
        outcome.gen_id,
        outcome.commitment,
        render_encryption_toml_snippet(
            &outcome.store_name,
            outcome.store_id,
            outcome.gen_id,
            outcome.min_next_gen,
            &outcome.commitment,
            recipients,
        )
    )
}

/// Optional best-effort lookup of env/file identities for `keys init` round-trip self-check.
/// Bounds file reads to 64 KiB, enforces owner-only permissions (`mode & 0o077 == 0`), and
/// zeroizes raw file/env buffers immediately after parsing.
pub fn lookup_optional_identities_from_env(
    store_name: &StoreName,
) -> Result<Option<ParsedIdentities>> {
    let suffix = store_name.env_suffix();
    let per_store_file = format!("MYCTX_STORE_{suffix}_IDENTITIES_FILE");
    let per_store_inline = format!("MYCTX_STORE_{suffix}_IDENTITIES");

    if let Some(parsed) = read_optional_identities_pair(&per_store_file, &per_store_inline)? {
        return Ok(Some(parsed));
    }
    read_optional_identities_pair("MYCTX_BLOBS_IDENTITIES_FILE", "MYCTX_BLOBS_IDENTITIES")
}

fn read_optional_identities_pair(
    file_var: &str,
    inline_var: &str,
) -> Result<Option<ParsedIdentities>> {
    if let Ok(path_str) = std::env::var(file_var)
        && !path_str.trim().is_empty()
    {
        let path = PathBuf::from(path_str.trim());
        let parsed = ParsedIdentities::from_file(&path, false)
            .with_context(|| format!("failed reading {file_var} at {}", path.display()))?;
        return Ok(Some(parsed));
    }
    if let Ok(inline) = std::env::var(inline_var) {
        let raw = Zeroizing::new(inline);
        if !raw.trim().is_empty() {
            let parsed = ParsedIdentities::parse(raw.trim(), false)
                .with_context(|| format!("failed parsing {inline_var}"))?;
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use myctx_config::Config;

    use super::*;

    #[test]
    fn keys_inspect_snippet_includes_multigen_merge_note_and_parses_as_toml() -> Result<()> {
        let id1 = age::pq::Identity::generate();
        let rec = AgeRecipient::try_new_pq(id1.to_public().to_string())?;
        let outcome = KeysInspectOutcome {
            store_name: StoreName::parse_strict("local_enc")?,
            store_id: StoreId::now_v7(),
            gen_id: 2,
            min_next_gen: 3,
            commitment: GenerationCommitment::try_new("b".repeat(64))?,
            envelope_location: "/srv/enc/keys/gen-2.age".to_string(),
            marker_present: true,
            marker_initial_store_name: Some(StoreName::parse_strict("local_enc")?),
        };
        let snippet = render_keys_inspect_snippet(&outcome, &[rec]);
        assert!(
            snippet.contains("# NOTE:") && snippet.contains("generations = [...]"),
            "inspect snippet must include multi-gen merge warning: {snippet}"
        );
        let full_toml = format!(
            "[files]\ndefault_store = \"local_enc\"\n\n[files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-inspect-snippet-test\"\n\n{snippet}"
        );
        let files = Config::from_toml_files_only(&full_toml)?;
        let enc_name = StoreName::parse_strict("local_enc")?;
        let enc = files
            .encrypted_store(&enc_name)
            .context("expected local_enc in parsed snippet config")?;
        assert_eq!(enc.require_active_gen()?, 2);
        assert_eq!(enc.min_next_gen, Some(3));
        Ok(())
    }

    #[test]
    fn keys_update_hint_names_the_new_generation() -> Result<()> {
        let out = KeysInitOutcome {
            store_name: StoreName::parse_strict("myb2")?,
            store_id: StoreId::now_v7(),
            gen_id: 5,
            min_next_gen: 6,
            commitment: GenerationCommitment::try_new("c".repeat(64))?,
            object_key: "prod/keys/gen-5.age".to_string(),
            etag: "etag".to_string(),
            envelope_bytes: 1,
            recipient_count: 1,
            roundtrip_verified: true,
        };
        let hint = render_keys_update_hint(&out);
        assert!(hint.contains("active_gen = 5"));
        assert!(hint.contains("min_next_gen = 6"));
        assert!(hint.contains(out.commitment.as_str()));
        Ok(())
    }
}
