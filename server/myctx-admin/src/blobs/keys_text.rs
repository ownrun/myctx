//! What `myctx keys` prints for `config.toml`.

use myctx_blobs::maintenance::{KeysInitOutcome, KeysInspectOutcome, KeysRecoverExistingOutcome};
use myctx_config::{RecipientPolicy, StoreEncryptionConfig};
use myctx_types::{GenerationCommitment, StoreId, StoreName};

/// Render the exact copy-paste TOML snippet for `[files.stores.<name>.encryption]`.
fn render_encryption_toml_snippet(
    store_name: &StoreName,
    store_id: StoreId,
    gen_id: u32,
    min_next_gen: u32,
    commitment: &GenerationCommitment,
    encryption: &StoreEncryptionConfig,
) -> String {
    let policy = match encryption.recipient_policy {
        RecipientPolicy::PqRequired => "pq-required",
        RecipientPolicy::LegacyReadOnly => "legacy-read-only",
    };
    let mut out = String::new();
    out.push_str(&format!("[files.stores.{store_name}.encryption]\n"));
    out.push_str("mode = \"encrypted\"\n");
    out.push_str(&format!("store_id = \"{store_id}\"\n"));
    out.push_str(&format!("recipient_policy = \"{policy}\"\n"));
    out.push_str(&format!("active_gen = {gen_id}\n"));
    out.push_str(&format!("min_next_gen = {min_next_gen}\n"));
    out.push_str("generations = [\n");
    out.push_str(&format!(
        "  {{ id = {gen_id}, commitment = \"{commitment}\" }},\n"
    ));
    out.push_str("]\n");
    out.push_str("recipients = [\n");
    encryption.recipients.iter().for_each(|r| {
        out.push_str(&format!("  \"{}\",\n", r.as_str()));
    });
    out.push_str("]\n");
    out
}

/// Render the exact copy-paste TOML snippet for `[files.stores.<name>.encryption]`.
pub fn render_keys_init_snippet(
    outcome: &KeysInitOutcome,
    encryption: &StoreEncryptionConfig,
) -> String {
    render_encryption_toml_snippet(
        &outcome.store_name,
        outcome.store_id,
        outcome.gen_id,
        outcome.min_next_gen,
        &outcome.commitment,
        encryption,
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
    encryption: &StoreEncryptionConfig,
) -> String {
    render_encryption_toml_snippet(
        &outcome.store_name,
        outcome.store_id,
        outcome.gen_id,
        outcome.min_next_gen,
        &outcome.commitment,
        encryption,
    )
}

/// Render the trust-on-first-use TOML snippet for `[files.stores.<name>.encryption]`.
pub fn render_keys_inspect_snippet(
    outcome: &KeysInspectOutcome,
    encryption: &StoreEncryptionConfig,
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
            encryption,
        )
    )
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};
    use myctx_age_keys::{AgeRecipient, new_identity};
    use myctx_config::{Config, EncryptionMode};

    use super::*;

    fn encryption(
        recipient_policy: RecipientPolicy,
        recipient: AgeRecipient,
    ) -> StoreEncryptionConfig {
        StoreEncryptionConfig {
            mode: EncryptionMode::Encrypted,
            store_id: None,
            recipient_policy,
            active_gen: None,
            min_next_gen: None,
            generations: Vec::new(),
            recipients: vec![recipient],
        }
    }

    #[test]
    fn keys_inspect_snippet_includes_multigen_merge_note_and_parses_as_toml() -> Result<()> {
        let (_private, recipient) = new_identity()?;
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
        let snippet = render_keys_inspect_snippet(
            &outcome,
            &encryption(RecipientPolicy::PqRequired, recipient),
        );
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
    fn printed_settings_keep_the_policy_of_the_store() -> Result<()> {
        let old_key = "age1pyhcel9ehjhzuztkfgh0aepk8ld627m2403x2qfts9s3dad5gqjscvjkxu";
        let name = StoreName::parse_strict("old")?;
        let outcome = KeysInspectOutcome {
            store_name: name.clone(),
            store_id: StoreId::now_v7(),
            gen_id: 1,
            min_next_gen: 2,
            commitment: GenerationCommitment::try_new("b".repeat(64))?,
            envelope_location: "/srv/old/keys/gen-1.age".to_owned(),
            marker_present: false,
            marker_initial_store_name: None,
        };
        [
            (RecipientPolicy::PqRequired, new_identity()?.1),
            (
                RecipientPolicy::LegacyReadOnly,
                AgeRecipient::try_new(old_key)?,
            ),
        ]
        .into_iter()
        .try_for_each(|(policy, recipient)| {
            let printed = render_keys_inspect_snippet(&outcome, &encryption(policy, recipient));
            let files = Config::from_toml_files_only(&format!(
                "[files]\ndefault_store = \"new\"\n\n[files.stores.new]\ntype = \"local\"\nblob_dir = \"/srv/new\"\n\n[files.stores.old]\ntype = \"local\"\nblob_dir = \"/srv/old\"\n\n{printed}"
            ))?;
            let store = files.encrypted_store(&name).context("the old store")?;
            assert_eq!(store.recipient_policy, policy);
            anyhow::Ok(())
        })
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
