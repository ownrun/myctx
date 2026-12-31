use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;

use anyhow::{Context as _, Result};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys};
use myctx_test_basics::TestTempDir;
use myctx_types::{StoreId, StoreName};
use secrecy::ExposeSecret as _;
use sha2::{Digest as _, Sha256};

use super::*;
use crate::crypto::{GenKekEnvelope, encrypt_gen_kek_envelope};
use crate::encrypted_store::{
    EnvelopeVersion, KeyEnvelopeBackend as _, KeyStoreError, ListedGenerations,
};
use crate::options::RecipientPolicy;

/// The key file of generation 1 for a new store, and who can open it.
fn new_key() -> Result<(AgeIdentities, StoreId, Vec<u8>)> {
    let identity = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new_pq(identity.to_public().to_string())?;
    let identities = AgeIdentities::parse(
        &identity.to_string().expose_secret().into(),
        ClassicalKeys::Refused,
    )?;
    let store_id = StoreId::now_v7();
    let (envelope, _key, _commitment) = GenKekEnvelope::generate(store_id, 1)?;
    let file = encrypt_gen_kek_envelope(&envelope, &[recipient], RecipientPolicy::PqRequired)?;
    Ok((identities, store_id, file))
}

#[tokio::test]
async fn the_list_of_keys_has_only_regular_files_with_exact_names() -> Result<()> {
    let root = TestTempDir::uncreated("local-enc-list-keys");
    let store_name = StoreName::try_new("local_enc")?;
    let (_identities, store_id, file) = new_key()?;
    init_local_encrypted_store(root.path(), &store_name, store_id, &file, &[]).await?;
    let backend =
        open_local_key_envelope_backend_for_maintenance(root.path(), &store_name, store_id)?;
    backend.create_envelope_exclusive(2, &file).await?;
    fs::write(root.join("keys/gen-07.age"), "")?;
    fs::create_dir(root.join("keys/gen-9.age"))?;
    symlink("/nonexistent/gen-12.age", root.join("keys/gen-12.age"))?;
    assert_eq!(
        backend.list_generations().await?,
        ListedGenerations {
            canonical: vec![1, 2],
            non_canonical: vec![
                "gen-07.age".to_string(),
                "gen-12.age (non-regular)".to_string(),
                "gen-9.age (non-regular)".to_string(),
            ],
        }
    );
    Ok(())
}

#[tokio::test]
async fn only_one_command_replaces_a_key() -> Result<()> {
    let root = TestTempDir::uncreated("local-enc-two-rewraps");
    let store_name = StoreName::try_new("local_enc")?;
    let (_identities, store_id, file) = new_key()?;
    init_local_encrypted_store(root.path(), &store_name, store_id, &file, &[]).await?;
    let backend =
        open_local_key_envelope_backend_for_maintenance(root.path(), &store_name, store_id)?;
    let first = backend.read_envelope(1).await?;
    let other_version = EnvelopeVersion::LocalSha256("0".repeat(64));
    assert!(matches!(
        backend
            .replace_envelope_cas(1, &other_version, &first.bytes)
            .await,
        Err(KeyStoreError::Changed(_))
    ));
    assert!(matches!(
        backend.create_envelope_exclusive(1, &first.bytes).await,
        Err(KeyStoreError::Exists(_))
    ));
    assert!(matches!(
        backend.read_envelope(2).await,
        Err(KeyStoreError::Missing(_))
    ));

    // They all have read the same key.
    let keys: Vec<Vec<u8>> = (0..16).map(|n| vec![n; 4096]).collect();
    let results = futures_util::future::join_all(
        keys.iter()
            .map(|key| backend.replace_envelope_cas(1, &first.version, key)),
    )
    .await;
    let replaced: Vec<_> = results.iter().flatten().collect();
    let current = backend.read_envelope(1).await?;
    assert_eq!(replaced, [&current.version]);
    assert!(
        results
            .iter()
            .flat_map(|result| result.as_ref().err())
            .all(|err| { matches!(err, KeyStoreError::Busy { .. } | KeyStoreError::Changed(_)) })
    );

    // A command was stopped halfway.
    let left = root.join("keys/.gen-1.age.rewrap");
    fs::write(&left, "half a key")?;
    let refused = backend
        .replace_envelope_cas(1, &current.version, &first.bytes)
        .await
        .err()
        .context("replaced a key that another command is replacing")?;
    assert!(matches!(
        &refused,
        KeyStoreError::Busy { gen_id: 1, lock } if *lock == left
    ));
    assert!(refused.to_string().contains(".gen-1.age.rewrap"));
    assert!(left.exists());
    assert_eq!(backend.read_envelope(1).await?.version, current.version);
    fs::remove_file(left)?;
    backend
        .replace_envelope_cas(1, &current.version, &first.bytes)
        .await?;
    Ok(())
}

#[tokio::test]
async fn init_and_recover_enforce_post_open_stage2_overlap_checks() -> Result<()> {
    let base = TestTempDir::new("local-enc-post-open-init-recover")?;
    let sibling_root = base.join("sibling_cas");
    fs::create_dir_all(&sibling_root)?;
    fs::set_permissions(&sibling_root, fs::Permissions::from_mode(0o755))?;

    let (parsed_ids, store_id, env_ct) = new_key()?;
    let enc_name = StoreName::try_new("local_enc")?;
    let sib_name = StoreName::try_new("local")?;

    // 1. Newly created target nested inside a sibling store fails post-open validation
    //    without creating keys/, blobs/, .tmp/, or .myctx-store.
    let nested_new = sibling_root.join("nested_new");
    let err_new = init_local_encrypted_store(
        &nested_new,
        &enc_name,
        store_id,
        &env_ct,
        &[(sib_name.clone(), sibling_root.clone())],
    )
    .await
    .err()
    .context("nested newly created target must fail post-open overlap check")?;
    assert!(
        format!("{err_new:#}").contains("post-open overlap check failed"),
        "unexpected error: {err_new:#}"
    );
    assert!(
        !nested_new.exists(),
        "failed post-open check must remove newly created empty leaf dir"
    );

    // 2. Existing non-0700 target aliasing a sibling store fails post-open validation
    //    BEFORE chmodding or creating store artifacts.
    let err_existing = init_local_encrypted_store(
        &sibling_root,
        &enc_name,
        store_id,
        &env_ct,
        &[(sib_name.clone(), sibling_root.clone())],
    )
    .await
    .err()
    .context("existing overlapping target must fail post-open overlap check")?;
    assert!(
        format!("{err_existing:#}").contains("post-open overlap check failed"),
        "unexpected error: {err_existing:#}"
    );
    assert_eq!(
        fs::metadata(&sibling_root)?.permissions().mode() & 0o777,
        0o755,
        "overlapping sibling directory permissions must not be mutated"
    );
    assert!(!sibling_root.join("keys").exists());
    assert!(!sibling_root.join(".myctx-store").exists());

    // 3. Disjoint newly created and existing targets succeed with sibling roots passed.
    let disjoint_new = base.join("disjoint_new");
    let (location, version) = init_local_encrypted_store(
        &disjoint_new,
        &enc_name,
        store_id,
        &env_ct,
        &[(sib_name.clone(), sibling_root.clone())],
    )
    .await?;
    assert_eq!(fs::read(&location)?, env_ct);
    assert_eq!(
        version,
        EnvelopeVersion::LocalSha256(hex::encode(Sha256::digest(&env_ct)))
    );
    assert!(Path::new(&location).starts_with(&disjoint_new));

    let disjoint_existing = base.join("disjoint_existing");
    fs::create_dir_all(&disjoint_existing)?;
    fs::set_permissions(&disjoint_existing, fs::Permissions::from_mode(0o755))?;
    let (location, _) = init_local_encrypted_store(
        &disjoint_existing,
        &enc_name,
        store_id,
        &env_ct,
        &[(sib_name.clone(), sibling_root.clone())],
    )
    .await?;
    assert!(Path::new(&location).starts_with(&disjoint_existing));
    assert_eq!(
        fs::metadata(&disjoint_existing)?.permissions().mode() & 0o777,
        0o700
    );

    // 4. `recover_existing_local_encrypted_store` rejects an envelope-only
    //    root that overlaps a sibling (including via symlinked parent) BEFORE creating
    //    blobs/, .tmp/, or .myctx-store.
    let env_only = base.join("env_only");
    fs::create_dir_all(env_only.join("keys"))?;
    fs::set_permissions(&env_only, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(env_only.join("keys"), fs::Permissions::from_mode(0o700))?;
    fs::write(env_only.join("keys/gen-1.age"), &env_ct)?;
    fs::set_permissions(
        env_only.join("keys/gen-1.age"),
        fs::Permissions::from_mode(0o600),
    )?;
    let parent_alias = base.join("parent_alias");
    symlink(base.path(), &parent_alias)?;

    let err_recover = recover_existing_local_encrypted_store(
        &parent_alias.join("env_only"),
        &enc_name,
        &parsed_ids,
        &[(sib_name.clone(), env_only.clone())],
    )
    .await
    .err()
    .context("overlapping recover target must fail post-open overlap check")?;
    assert!(
        format!("{err_recover:#}").contains("post-open overlap check failed"),
        "unexpected recover error: {err_recover:#}"
    );
    assert!(!env_only.join(".myctx-store").exists());
    assert!(!env_only.join("blobs").exists());
    assert!(!env_only.join(".tmp").exists());

    // 5. Recovery succeeds when sibling roots are disjoint.
    let rec_ok = recover_existing_local_encrypted_store(
        &env_only,
        &enc_name,
        &parsed_ids,
        &[(sib_name, sibling_root)],
    )
    .await?;
    assert!(rec_ok.marker_created);
    assert_eq!(rec_ok.envelope.store_id, store_id);
    assert!(env_only.join(".myctx-store").exists());

    Ok(())
}
