use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use age::secrecy::ExposeSecret as _;
use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use myctx_admin::blobs::{
    GcBlobsOptions, MigrateBlobsOptions, RotateGenReencryptOptions, VerifyBlobsOptions,
    render_keys_update_hint, run_gc_blobs_with_options, run_keys_drain_uploads,
    run_keys_rotate_gen_reencrypt_encrypted, run_migrate_blobs, run_verify_blobs_encrypted,
};
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_blobs::maintenance::qualify_s3_store;
use myctx_blobs::maintenance::{
    RecoverBlobFromStoreOptions, add_generation, init_keys, recover_blob_from_store,
};
use myctx_blobs::multipart_uploads::MultipartUploadStore;
use myctx_blobs::options::file_bytes_per_part;
use myctx_blobs::{
    BlobListEntry, BlobStore as _, BlobStoreGc as _, EncryptedStore, S3EncryptedBlobStore,
};
use myctx_config::stores;
use myctx_config::{Config, RuntimeSecrets};
use myctx_database::maintenance::{Maintenance, Operation};
use myctx_test_basics::TestTempDir;
use myctx_test_server::fixtures::{
    StoredBlob, TEST_OIDC_ISSUER, TestServer, attach_stored_file, encryption_toml_block, sha256_hex,
};
use myctx_test_stores::MockS3Server;
use myctx_types::{
    BlobId, BlobRef, GenerationCommitment, GenerationId, Sha256Hex, StoreId, StoreName,
};
use serde_json::json;
use sqlx::Row as _;
use sqlx::postgres::PgPoolOptions;
use tokio::io::AsyncReadExt as _;
use uuid::Uuid;

struct UploadRow<'a> {
    file_id: Uuid,
    user_id: Uuid,
    document_id: Uuid,
    store_name: &'a StoreName,
    store_id: StoreId,
    blob_id: BlobId,
    s3_key: &'a str,
    s3_upload_id: &'a str,
    gen_id: GenerationId,
    gen_commitment: &'a GenerationCommitment,
    total_size_bytes: u64,
    status: &'a str,
    computed_sha256: Option<&'a str>,
}

/// Insert a non-terminal upload obeying the database constraints.
async fn insert_blob_upload_row(pool: &sqlx::PgPool, row: UploadRow<'_>) -> Result<Uuid> {
    let UploadRow {
        file_id,
        user_id,
        document_id,
        store_name,
        store_id,
        blob_id,
        s3_key,
        s3_upload_id,
        gen_id,
        gen_commitment,
        total_size_bytes,
        status,
        computed_sha256,
    } = row;
    let upload_id = Uuid::now_v7();
    let part_size_bytes: i64 = 5 * 1024 * 1024;
    let total_parts: i32 = i32::try_from(((total_size_bytes - 1) / (part_size_bytes as u64)) + 1)?;
    let (s3_upload_id_opt, next_part_number, resolved_mime, comp_sha) = match status {
        "initializing" => (None, 1i32, None, None),
        "open" | "abort_requested" => (Some(s3_upload_id), 1i32, None, None),
        "completing" | "object_committed" => (
            Some(s3_upload_id),
            total_parts + 1,
            Some("application/pdf"),
            Some(computed_sha256.context("completing/object_committed requires computed_sha256")?),
        ),
        other => anyhow::bail!("unsupported test upload status {other:?}"),
    };

    sqlx::query(
        "INSERT INTO mcp.blob_uploads (
           id, file_id, user_id, actor, document_id, space,
           store_name, store_id, blob_id, s3_key, s3_upload_id,
           chunks_per_part,
           gen_id, gen_commitment, encrypted_dek,
           filename, description, declared_mime_type, resolved_mime_type, reason,
           total_size_bytes, part_size_bytes, total_parts,
           next_part_number, computed_sha256, status, expires_at
         ) VALUES (
           $1, $2, $3, 'e2e-phase3', $4, (SELECT space FROM context.records WHERE id = $4),
           $5, $6, $7, $8, $9,
           5,
           $10, $11, $12,
           'multipart-test.pdf', 'phase3 upload', 'application/pdf', $13, 'phase3 e2e',
           $14, $15, $16,
           $17, $18, $19, now() + interval '1 hour'
         )",
    )
    .bind(upload_id)
    .bind(file_id)
    .bind(user_id)
    .bind(document_id)
    .bind(store_name.as_str())
    .bind(store_id.as_uuid())
    .bind(blob_id.as_uuid())
    .bind(s3_key)
    .bind(s3_upload_id_opt)
    .bind(i64::from(gen_id.get()))
    .bind(gen_commitment.as_hex())
    .bind(vec![0x5Au8; 72]) // The commands only delete the wrapped key.
    .bind(resolved_mime)
    .bind(i64::try_from(total_size_bytes)?)
    .bind(part_size_bytes)
    .bind(total_parts)
    .bind(next_part_number)
    .bind(comp_sha)
    .bind(status)
    .execute(pool)
    .await?;

    Ok(upload_id)
}

struct TestStore<'a> {
    name: &'a str,
    mock: &'a MockS3Server,
    prefix: &'a str,
    id: StoreId,
    /// The ID and the secret of its S3 key.
    login: (&'a str, &'a str),
}

impl TestStore<'_> {
    fn toml(
        &self,
        active_gen: u32,
        min_next_gen: u32,
        generations: &[(u32, String)],
        recipients: &[&str],
    ) -> String {
        let Self {
            name: store_name,
            mock,
            prefix,
            id: store_id,
            login: (access_key, secret_key),
        } = *self;
        let gens_ref: Vec<(u32, &str)> = generations
            .iter()
            .map(|(id, c)| (*id, c.as_str()))
            .collect();
        format!(
            "\n[files.stores.{store_name}]\n\
         type = \"s3\"\n\
         access_key_id = \"{access_key}\"\n\
         secret_access_key = \"{secret_key}\"\n\
         endpoint = \"{ep}\"\n\
         region = \"us-east-1\"\n\
         bucket = \"{bkt}\"\n\
         prefix = \"{prefix}\"\n\
         path_style = true\n\
         allow_insecure_http = true\n\n{}",
            encryption_toml_block(
                store_name,
                store_id,
                active_gen,
                min_next_gen,
                &gens_ref,
                recipients
            ),
            ep = mock.endpoint(),
            bkt = mock.bucket(),
        )
    }
}

fn build_full_config(
    env: &TestServer,
    default_store: &str,
    include_local: bool,
    extra_stores_toml: &str,
    store_identities: HashMap<StoreName, AgeIdentities>,
) -> Result<Config> {
    let local_block = if include_local {
        format!(
            r#"
[files.stores.local]
type = "local"
blob_dir = "{}"
"#,
            env.blob_dir.display()
        )
    } else {
        String::new()
    };

    let toml = format!(
        r#"
[server]
bind_addr = "127.0.0.1:0"
public_base_url = "http://127.0.0.1:18099"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "{TEST_OIDC_ISSUER}"
internal_url = "http://{rauthy}"
forward_public_host = true
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "sharing:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

[files]
default_store = "{default_store}"
upload_cutoff_bytes = 2097152
multipart_chunks_per_part = 5
max_proxied_chunks_per_part = 16
{local_block}
{extra_stores_toml}
"#,
        rauthy = env.rauthy.addr,
    );

    let secrets = RuntimeSecrets { store_identities };

    Config::from_toml_and_secrets(&toml, secrets)
}

/// Live PostgreSQL 18.7 + `MockS3Server` E2E test suite for S3 stores:
/// 1. Playbook B full lifecycle (`rotate-gen --init-only`, Barrier Step 1 & Step 2 guards,
///    `drain-uploads` reconciling `object_committed` vs aborting `open`, `rotate-gen --from 1 --to 3`
///    moving active + soft-archived gen-1 rows while leaving healthy gen-2 untouched, idempotent
///    re-run, selective gen-1 removal, and `verify-blobs --forbid-gen 1` across gen 2 & gen 3).
/// 2. `migrate-blobs` all 3 directions (`local -> myb2`, `myb2 -> my_r2`, `myb2 -> local`)
///    including distinct S3 `blob_id`s for identical plaintext and BOTH `uq_vault_files_document_uri`
///    preflight failure cases on `--to local`.
/// 3. S3 `gc-blobs` (active, soft-archived, non-terminal `open` & `object_committed` uploads,
///    fresh vs expired orphan, `keys/gen-*.age` preservation, `dry_run`, and `myctx_runtime`
///    fail-closed guard).
/// 4. `s3-qualify`, `verify-blobs --all-stores`, and `recover-blob --store` (zero Postgres, `0600`
///    atomic write, no-clobber, override `--identity`).
pub async fn s3_operations(env: &TestServer) -> Result<()> {
    let context_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(env.context_url.as_ref().expose())
        .await
        .context("failed connecting as DB owner `myctx_owner`")?;

    let myb2_name = StoreName::parse_strict("myb2")?;
    let myr2_name = StoreName::parse_strict("my_r2")?;
    let local_name = StoreName::parse_strict("local")?;

    let mock_b2 = MockS3Server::start("myctx-p3-b2").await?;
    let mock_r2 = MockS3Server::start("myctx-p3-r2").await?;

    let id_srv = age::pq::Identity::generate();
    let id_rec = age::pq::Identity::generate();
    let pub_srv = id_srv.to_public().to_string();
    let pub_rec = id_rec.to_public().to_string();
    let id_srv_str = id_srv.to_string().expose_secret().to_string();
    let id_rec_str = id_rec.to_string().expose_secret().to_string();
    let parsed_srv = AgeIdentities::parse(&id_srv_str.as_str().into(), ClassicalKeys::Refused)?;

    let b2_ak = "AKIAP3B2KEY";
    let b2_sk = "p3-b2-secret-key";
    let r2_ak = "AKIAP3R2KEY";
    let r2_sk = "p3-r2-secret-key";

    // Create base test documents owned by Alice via MCP tool so audit/ACL/space invariants are genuine.
    let alice_jwt = env.alice_jwt()?;
    let create_document = |title: &'static str| {
        let jwt = alice_jwt.clone();
        async move {
            let (is_err, document, _) = env
                .call_tool(
                    &jwt,
                    "save_record",
                    json!({
                        "space": env.alice_space,
                        "title": title,
                        "text": "Phase 3 E2E test document",
                        "tags": ["phase3"],
                        "reason": "e2e phase3 setup"
                    }),
                )
                .await?;
            assert!(!is_err, "save_record failed: {document}");
            let id = Uuid::parse_str(document["id"].as_str().context("missing document id")?)?;
            Ok::<Uuid, anyhow::Error>(id)
        }
    };
    let document_playbook_b = create_document("Phase 3 Playbook B Dossier").await?;
    let document_migrate_1 = create_document("Phase 3 Migrate Document 1").await?;
    let document_migrate_2 = create_document("Phase 3 Migrate Document 2").await?;
    let document_gc = create_document("Phase 3 GC Document").await?;

    // ========================================================================
    // Scenario 4a: `s3-qualify` BEFORE `keys init` (proves bucket readiness & zero leftover keys)
    // ========================================================================
    let recipients = [pub_srv.as_str(), pub_rec.as_str()];
    let (b2_gen1, r2_gen1, b2_gen2, b2_store) = Box::pin(async {
        let b2_boot_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
access_key_id = "{b2_ak}"
secret_access_key = "{b2_sk}"
endpoint = "{ep}"
region = "us-east-1"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub_srv}", "{pub_rec}"]
"#,
            ep = mock_b2.endpoint(),
            bkt = mock_b2.bucket(),
        );
        let b2_boot = Config::from_toml_for_encrypted_keys_init(&b2_boot_toml, &myb2_name)?;
        let b2_boot_store = b2_boot.target.clone().into_s3(&myb2_name)?;
        let probe_prefix = b2_boot_store.prefix.join_key("_qualify");
        qualify_s3_store(
            &stores::s3_location(&b2_boot_store).connection,
            &b2_boot_store.credentials,
            &probe_prefix,
        )
        .await?;
        assert!(
            mock_b2.list_keys().is_empty(),
            "s3-qualify must leave zero probe keys behind"
        );

        // Initialize gen 1 on myb2 and gen 1 on my_r2.
        let b2_gen1 = init_keys(&stores::key_setup(&b2_boot), Some(&parsed_srv)).await?;
        assert_eq!(b2_gen1.gen_id.get(), 1);

        let r2_boot_toml = format!(
            r#"
[files]
default_store = "my_r2"

[files.stores.my_r2]
type = "s3"
access_key_id = "{r2_ak}"
secret_access_key = "{r2_sk}"
endpoint = "{ep}"
region = "auto"
bucket = "{bkt}"
prefix = "archive"
path_style = true
allow_insecure_http = true

[files.stores.my_r2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub_srv}", "{pub_rec}"]
"#,
            ep = mock_r2.endpoint(),
            bkt = mock_r2.bucket(),
        );
        let r2_boot = Config::from_toml_for_encrypted_keys_init(&r2_boot_toml, &myr2_name)?;
        let r2_gen1 = init_keys(&stores::key_setup(&r2_boot), Some(&parsed_srv)).await?;
        assert_eq!(r2_gen1.gen_id.get(), 1);

        // Mint healthy gen 2 on myb2 right away so we have an unrelated healthy gen 2 during Playbook B!
        let b2_store = TestStore {
            name: "myb2",
            mock: &mock_b2,
            prefix: "prod",
            id: b2_gen1.store_id,
            login: (b2_ak, b2_sk),
        };
        let b2_toml_g1 = format!(
            "[files]\ndefault_store = \"myb2\"\n{}",
            b2_store.toml(1, 2, &[(1, b2_gen1.commitment.to_string())], &recipients)
        );
        let b2_cli_g1 = Config::from_toml_for_encrypted_cli(&b2_toml_g1, &myb2_name, false)?;
        let b2_gen2 = add_generation(&stores::maintenance(&b2_cli_g1)?, Some(&parsed_srv)).await?;
        assert_eq!(b2_gen2.gen_id.get(), 2);
        Ok::<_, anyhow::Error>((b2_gen1, r2_gen1, b2_gen2, b2_store))
    })
    .await?;

    // ========================================================================
    // Scenario 1: Playbook B full lifecycle (gen 1 compromised, gen 2 healthy -> mint gen 3)
    // ========================================================================
    let (b2_gen3, s3_b2_g23) = Box::pin(async {
        let b2_toml_g12 = format!(
            "[files]\ndefault_store = \"myb2\"\n{}",
            b2_store.toml(
                1,
                3,
                &[
                    (1, b2_gen1.commitment.to_string()),
                    (2, b2_gen2.commitment.to_string()),
                ],
                &recipients
            )
        );
        let b2_cli_g12_enc = Config::from_toml_for_encrypted_cli(
            &b2_toml_g12,
            &myb2_name,
            false,
        )?;
        let b2_g12_store_cfg = b2_cli_g12_enc.target.clone().into_s3(&myb2_name)?;
        let b2_location = stores::s3_location(&b2_g12_store_cfg);
        let s3_b2_g12 = S3EncryptedBlobStore::open(
            myb2_name.clone(),
            stores::s3_store(&b2_g12_store_cfg, &b2_cli_g12_enc.files)?,
            &b2_g12_store_cfg.credentials,
            &parsed_srv,
        )
        .await?;

        let mut options = s3_b2_g12.options().clone();
        options.encryption.active_gen = b2_gen2.gen_id;
        let with_gen2 =
            S3EncryptedBlobStore::open(myb2_name.clone(), options, &b2_g12_store_cfg.credentials, &parsed_srv)
                .await?;

        // Seed:
        // - active gen-1 file
        // - soft-archived gen-1 file
        // - unrelated healthy active gen-2 file
        let g1_active_pt = b"%PDF-1.7\nPlaybook B active gen-1 file payload\n%%EOF".to_vec();
        let g1_arch_pt = b"%PDF-1.7\nPlaybook B soft-archived gen-1 file payload\n%%EOF".to_vec();
        let g2_healthy_pt = b"%PDF-1.7\nPlaybook B healthy gen-2 file payload\n%%EOF".to_vec();
        let g1_pub_upload_pt =
            b"%PDF-1.7\nPlaybook B object_committed published gen-1 file\n%%EOF".to_vec();

        let put_g1_active = s3_b2_g12
            .put(Box::pin(Cursor::new(g1_active_pt.clone())), 1024 * 1024)
            .await?;
        let put_g1_arch = s3_b2_g12
            .put(Box::pin(Cursor::new(g1_arch_pt.clone())), 1024 * 1024)
            .await?;
        let put_g2_healthy = with_gen2
            .put(Box::pin(Cursor::new(g2_healthy_pt.clone())), 1024 * 1024)
            .await?;
        let put_g1_pub_up = s3_b2_g12
            .put(Box::pin(Cursor::new(g1_pub_upload_pt.clone())), 1024 * 1024)
            .await?;

        let f_g1_active = Uuid::now_v7();
        let f_g1_arch = Uuid::now_v7();
        let f_g2_healthy = Uuid::now_v7();
        let f_g1_pub_up = Uuid::now_v7();
        attach_stored_file(
            &context_pool,
            f_g1_active,
            document_playbook_b,
            "g1-active.pdf",
            "application/pdf",
            StoredBlob::from(&put_g1_active),
            false,
        )
        .await?;
        attach_stored_file(
            &context_pool,
            f_g1_arch,
            document_playbook_b,
            "g1-archived.pdf",
            "application/pdf",
            StoredBlob::from(&put_g1_arch),
            true,
        )
        .await?;
        attach_stored_file(
            &context_pool,
            f_g2_healthy,
            document_playbook_b,
            "g2-healthy.pdf",
            "application/pdf",
            StoredBlob::from(&put_g2_healthy),
            false,
        )
        .await?;
        attach_stored_file(
            &context_pool,
            f_g1_pub_up,
            document_playbook_b,
            "g1-published-upload.pdf",
            "application/pdf",
            StoredBlob::from(&put_g1_pub_up),
            false,
        )
        .await?;

        // Mint gen 3 via `rotate-gen --init-only` (honoring `min_next_gen = 3` and `If-None-Match: *`).
        let b2_gen3 =
            add_generation(&stores::maintenance(&b2_cli_g12_enc)?, Some(&parsed_srv)).await?;
        assert_eq!(b2_gen3.gen_id.get(), 3);
        assert_eq!(
            b2_gen3.location,
            format!("s3://{}/prod/keys/gen-3.age", mock_b2.bucket())
        );
        let hint = render_keys_update_hint(&b2_gen3);
        assert!(hint.contains("active_gen = 3"));
        assert!(hint.contains("min_next_gen = 4"));
        assert!(hint.contains(b2_gen3.commitment.as_str()));

        // Create two non-terminal gen-1 `mcp.blob_uploads` rows:
        // (a) `open` with a live S3 multipart upload on `mock_b2`
        let open_size = 6 * 1024 * 1024;
        let uploads = MultipartUploadStore::new(Arc::new(s3_b2_g12.clone()));
        let plan = uploads.plan(open_size, file_bytes_per_part(s3_b2_g12.options().chunks_per_part))?;
        let open_upload = uploads.new_upload(&plan)?;
        let open_mpu_id = uploads.start_upload(&open_upload).await?;
        assert_eq!(mock_b2.active_multipart_uploads(), 1);
        let open_upload_id = insert_blob_upload_row(
            &context_pool,
            UploadRow {
                file_id: Uuid::now_v7(),
                user_id: env.alice_id.as_uuid(),
                document_id: document_playbook_b,
                store_name: &myb2_name,
                store_id: b2_gen1.store_id,
                blob_id: open_upload.blob_id,
                s3_key: &open_upload.s3_key,
                s3_upload_id: &open_mpu_id,
                gen_id: GenerationId::FIRST,
                gen_commitment: &b2_gen1.commitment,
                total_size_bytes: open_size,
                status: "open",
                computed_sha256: None,
            },
        )
        .await?;

        // (b) `object_committed` whose `context.record_versions` row (`f_g1_pub_up`) IS already published!
        let BlobRef::StoreV1 {
            blob_id: pub_up_blob_id,
            ..
        } = put_g1_pub_up.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let pub_up_key = b2_location.blob_object_key(pub_up_blob_id);
        let committed_upload_id = insert_blob_upload_row(
            &context_pool,
            UploadRow {
                file_id: f_g1_pub_up,
                user_id: env.alice_id.as_uuid(),
                document_id: document_playbook_b,
                store_name: &myb2_name,
                store_id: b2_gen1.store_id,
                blob_id: pub_up_blob_id,
                s3_key: &pub_up_key,
                s3_upload_id: "mpu-already-completed",
                gen_id: GenerationId::FIRST,
                gen_commitment: &b2_gen1.commitment,
                total_size_bytes: put_g1_pub_up.size_bytes,
                status: "object_committed",
                computed_sha256: Some(&put_g1_pub_up.sha256_hex),
            },
        )
        .await?;

        // (c) `object_committed` with NO `context.record_versions` row (unpublished) -> drain MUST abort & delete S3 object!
        let put_g1_unpub_up = s3_b2_g12
            .put(
                Box::pin(Cursor::new(
                    b"%PDF-1.7\nUnpublished object_committed\n%%EOF".to_vec(),
                )),
                1024 * 1024,
            )
            .await?;
        let BlobRef::StoreV1 {
            blob_id: unpub_up_blob_id,
            ..
        } = put_g1_unpub_up.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let unpub_up_key = b2_location.blob_object_key(unpub_up_blob_id);
        let unpub_committed_upload_id = insert_blob_upload_row(
            &context_pool,
            UploadRow {
                file_id: Uuid::now_v7(),
                user_id: env.alice_id.as_uuid(),
                document_id: document_playbook_b,
                store_name: &myb2_name,
                store_id: b2_gen1.store_id,
                blob_id: unpub_up_blob_id,
                s3_key: &unpub_up_key,
                s3_upload_id: "mpu-unpublished-committed",
                gen_id: GenerationId::FIRST,
                gen_commitment: &b2_gen1.commitment,
                total_size_bytes: put_g1_unpub_up.size_bytes,
                status: "object_committed",
                computed_sha256: Some(&put_g1_unpub_up.sha256_hex),
            },
        )
        .await?;

        // (d) `completing` whose `context.record_versions` row IS already published -> drain MUST reconcile to `published`!
        let put_g1_comp_pub = s3_b2_g12
            .put(
                Box::pin(Cursor::new(
                    b"%PDF-1.7\nPublished completing upload\n%%EOF".to_vec(),
                )),
                1024 * 1024,
            )
            .await?;
        let f_g1_comp_pub = Uuid::now_v7();
        attach_stored_file(
            &context_pool,
            f_g1_comp_pub,
            document_playbook_b,
            "g1-completing-published.pdf",
            "application/pdf",
            StoredBlob::from(&put_g1_comp_pub),
            false,
        )
        .await?;
        let BlobRef::StoreV1 {
            blob_id: comp_pub_blob_id,
            ..
        } = put_g1_comp_pub.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let comp_pub_key = b2_location.blob_object_key(comp_pub_blob_id);
        let comp_pub_upload_id = insert_blob_upload_row(
            &context_pool,
            UploadRow {
                file_id: f_g1_comp_pub,
                user_id: env.alice_id.as_uuid(),
                document_id: document_playbook_b,
                store_name: &myb2_name,
                store_id: b2_gen1.store_id,
                blob_id: comp_pub_blob_id,
                s3_key: &comp_pub_key,
                s3_upload_id: "mpu-completing-published",
                gen_id: GenerationId::FIRST,
                gen_commitment: &b2_gen1.commitment,
                total_size_bytes: put_g1_comp_pub.size_bytes,
                status: "completing",
                computed_sha256: Some(&put_g1_comp_pub.sha256_hex),
            },
        )
        .await?;

        // Open store with gens `[1, 2, 3]` and `active_gen = 3`, `min_next_gen = 4`.
        let b2_toml_g123 = format!(
            "[files]\ndefault_store = \"myb2\"\n{}",
            b2_store.toml(
                3,
                4,
                &[
                    (1, b2_gen1.commitment.to_string()),
                    (2, b2_gen2.commitment.to_string()),
                    (3, b2_gen3.commitment.to_string()),
                ],
                &recipients
            )
        );
        let b2_cli_g123 = Config::from_toml_for_encrypted_cli(
            &b2_toml_g123,
            &myb2_name,
            false,
        )?;
        let b2_settings = b2_cli_g123.target.into_s3(&myb2_name)?;
        let s3_b2_g123 = S3EncryptedBlobStore::open(
            myb2_name.clone(),
            stores::s3_store(&b2_settings, &b2_cli_g123.files)?,
            &b2_settings.credentials,
            &parsed_srv,
        )
        .await?;

        let enc_b2_g12 = EncryptedStore::S3(Arc::new(s3_b2_g12));
        let enc_b2_g123 = EncryptedStore::S3(Arc::new(s3_b2_g123));

        // Barrier Step 1 guard: `s3_b2_g12` (where `active_gen == 1`) MUST refuse `rotate-gen --from 1 --to 2`.
        let b1_err = run_keys_rotate_gen_reencrypt_encrypted(
            &enc_b2_g12,
            &context_pool,
            RotateGenReencryptOptions {
                from_gen: GenerationId::FIRST,
                to_gen: GenerationId::try_from(2)?,
                concurrency: 4,
                dry_run: false,
            },
        )
        .await
        .err()
        .context("Barrier Step 1 must reject rotate-gen while active_gen == from_gen")?;
        assert!(b1_err.to_string().contains("Barrier Step 1"));

        // Barrier Step 1 guard: `to_gen` MUST equal `active_gen` (refusing `--from 1 --to 2` when `active_gen == 3`).
        let non_active_to_err = run_keys_rotate_gen_reencrypt_encrypted(
            &enc_b2_g123,
            &context_pool,
            RotateGenReencryptOptions {
                from_gen: GenerationId::FIRST,
                to_gen: GenerationId::try_from(2)?,
                concurrency: 4,
                dry_run: false,
            },
        )
        .await
        .err()
        .context("rotate-gen must reject to_gen != active_gen")?;
        assert!(non_active_to_err.to_string().contains("active_gen"));

        // Barrier Step 2 guard: `s3_b2_g123` MUST fail closed BEFORE `drain-uploads`!
        let b2_err = run_keys_rotate_gen_reencrypt_encrypted(
            &enc_b2_g123,
            &context_pool,
            RotateGenReencryptOptions {
                from_gen: GenerationId::FIRST,
                to_gen: GenerationId::try_from(3)?,
                concurrency: 4,
                dry_run: false,
            },
        )
        .await
        .err()
        .context("Barrier Step 2 must reject rotate-gen before drain-uploads")?;
        assert!(b2_err.to_string().contains("drain-uploads"));

        // Run `drain-uploads --gen 1`:
        // - `object_committed` (published) -> reconciled to `published`, S3 object preserved
        // - `completing` (published) -> reconciled to `published`, S3 object preserved
        // - `object_committed` (unpublished) -> `aborted`, S3 object deleted
        // - `open` -> `aborted`, S3 multipart upload aborted
        let drain_rep = run_keys_drain_uploads(&myb2_name, &b2_settings, &context_pool, Some(GenerationId::FIRST)).await?;
        assert_eq!(drain_rep.inspected, 4);
        assert_eq!(drain_rep.reconciled_published, 2);
        assert_eq!(drain_rep.aborted, 2);
        assert_eq!(drain_rep.s3_aborted_mpus, 1);
        assert_eq!(drain_rep.s3_deleted_objects, 1);
        assert_eq!(drain_rep.remaining_non_terminal, 0);
        assert_eq!(mock_b2.active_multipart_uploads(), 0);

        // Verify DB states after drain:
        for (uid, key, label) in [
            (committed_upload_id, &pub_up_key, "object_committed"),
            (comp_pub_upload_id, &comp_pub_key, "completing"),
        ] {
            let row = sqlx::query(
            "SELECT status, encrypted_dek IS NULL AS dek_null FROM mcp.blob_uploads WHERE id = $1",
        )
        .bind(uid)
        .fetch_one(&context_pool)
        .await?;
            assert_eq!(row.get::<String, _>("status"), "published");
            assert!(row.get::<bool, _>("dek_null"));
            assert!(
                mock_b2.get_raw_object(key).is_some(),
                "published {label} S3 object must NEVER be deleted by drain-uploads"
            );
        }

        let unpub_row = sqlx::query(
            "SELECT status, encrypted_dek IS NULL AS dek_null FROM mcp.blob_uploads WHERE id = $1",
        )
        .bind(unpub_committed_upload_id)
        .fetch_one(&context_pool)
        .await?;
        assert_eq!(unpub_row.get::<String, _>("status"), "aborted");
        assert!(unpub_row.get::<bool, _>("dek_null"));
        assert!(
            mock_b2.get_raw_object(&unpub_up_key).is_none(),
            "unpublished object_committed S3 object MUST be deleted by drain-uploads"
        );

        let ab_row = sqlx::query(
            "SELECT status, encrypted_dek IS NULL AS dek_null FROM mcp.blob_uploads WHERE id = $1",
        )
        .bind(open_upload_id)
        .fetch_one(&context_pool)
        .await?;
        assert_eq!(ab_row.get::<String, _>("status"), "aborted");
        assert!(ab_row.get::<bool, _>("dek_null"));

        // Dry-run `rotate-gen --from 1 --to 3`: matches all 4 gen-1 rows without mutating DB!
        let dry_rot = run_keys_rotate_gen_reencrypt_encrypted(
            &enc_b2_g123,
            &context_pool,
            RotateGenReencryptOptions {
                from_gen: GenerationId::FIRST,
                to_gen: GenerationId::try_from(3)?,
                concurrency: 4,
                dry_run: true,
            },
        )
        .await?;
        assert_eq!(dry_rot.scanned, 5);
        assert_eq!(dry_rot.matched_from_gen, 4);
        assert_eq!(dry_rot.reencrypted, 0);
        assert_eq!(dry_rot.skipped_other_gen, 1);
        assert_eq!(dry_rot.failed, 0);

        // With damaged contents, a file still says that it matches. With a damaged end, nobody knows its generation.
        for (damage_end, matched, failed) in [(false, 4, 4), (true, 0, 5)] {
            let flip = || {
                mock_b2.list_keys().iter().for_each(|key| {
                    mock_b2.mutate_object_bytes(key, false, |bytes| {
                        let byte = if damage_end {
                            bytes.last_mut()
                        } else {
                            bytes.first_mut()
                        };
                        if let Some(byte) = byte {
                            *byte ^= 1;
                        }
                    });
                });
            };
            flip();
            let damaged = run_keys_rotate_gen_reencrypt_encrypted(
                &enc_b2_g123,
                &context_pool,
                RotateGenReencryptOptions {
                    from_gen: GenerationId::FIRST,
                    to_gen: GenerationId::try_from(3)?,
                    concurrency: 4,
                    dry_run: false,
                },
            )
            .await?;
            flip();
            assert_eq!(damaged.matched_from_gen, matched);
            assert_eq!(damaged.failed, failed);
            assert_eq!(damaged.reencrypted, 0);
            assert_eq!(damaged.skipped_other_gen, 5 - failed);
        }

        // Real `rotate-gen --from 1 --to 3`: re-encrypts active + soft-archived gen-1 rows to fresh
        // `blob_id`s under gen 3, leaves healthy gen-2 row untouched, and preserves old gen-1 S3 objects!
        let rot_rep = run_keys_rotate_gen_reencrypt_encrypted(
            &enc_b2_g123,
            &context_pool,
            RotateGenReencryptOptions {
                from_gen: GenerationId::FIRST,
                to_gen: GenerationId::try_from(3)?,
                concurrency: 4,
                dry_run: false,
            },
        )
        .await?;
        assert_eq!(rot_rep.scanned, 5);
        assert_eq!(rot_rep.matched_from_gen, 4);
        assert_eq!(rot_rep.reencrypted, 4);
        assert_eq!(rot_rep.skipped_other_gen, 1);
        assert_eq!(rot_rep.failed, 0);

        // Verify URIs changed for gen-1 rows (active + archived) and stayed identical for gen-2 row!
        let uri_g1_active_after: String =
            sqlx::query_scalar("SELECT b.uri FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum WHERE f.id = $1")
                .bind(f_g1_active)
                .fetch_one(&context_pool)
                .await?;
        let uri_g1_arch_after: String =
            sqlx::query_scalar("SELECT b.uri FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum WHERE f.id = $1")
                .bind(f_g1_arch)
                .fetch_one(&context_pool)
                .await?;
        let uri_g2_after: String =
            sqlx::query_scalar("SELECT b.uri FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum WHERE f.id = $1")
                .bind(f_g2_healthy)
                .fetch_one(&context_pool)
                .await?;
        assert_ne!(uri_g1_active_after, put_g1_active.blob_ref.to_uri());
        assert_ne!(uri_g1_arch_after, put_g1_arch.blob_ref.to_uri());
        assert_eq!(
            uri_g2_after,
            put_g2_healthy.blob_ref.to_uri(),
            "unrelated healthy gen-2 row MUST remain untouched"
        );

        // Verify old gen-1 S3 object was NOT deleted during rotate-gen.
        let BlobRef::StoreV1 {
            blob_id: old_g1_active_id,
            ..
        } = put_g1_active.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        assert!(
            mock_b2
                .get_raw_object(&b2_location.blob_object_key(old_g1_active_id))
                .is_some(),
            "rotate-gen must never delete superseded gen-1 S3 objects"
        );

        // Re-run `rotate-gen --from 1 --to 3` idempotently -> 0 matched, 4 skipped_other_gen!
        let rot_idem = run_keys_rotate_gen_reencrypt_encrypted(
            &enc_b2_g123,
            &context_pool,
            RotateGenReencryptOptions {
                from_gen: GenerationId::FIRST,
                to_gen: GenerationId::try_from(3)?,
                concurrency: 4,
                dry_run: false,
            },
        )
        .await?;
        assert_eq!(rot_idem.matched_from_gen, 0);
        assert_eq!(rot_idem.reencrypted, 0);
        assert_eq!(rot_idem.skipped_other_gen, 5);
        assert_eq!(rot_idem.failed, 0);

        // Barrier Step 4: selectively remove ONLY gen 1 from allowlist (`generations = [2, 3]`),
        // re-open store, and verify `--forbid-gen 1` passes across BOTH gen 2 AND gen 3!
        let b2_toml_g23 = format!(
            "[files]\ndefault_store = \"myb2\"\n{}",
            b2_store.toml(
                3,
                4,
                &[
                    (2, b2_gen2.commitment.to_string()),
                    (3, b2_gen3.commitment.to_string()),
                ],
                &recipients
            )
        );
        let b2_cli_g23 = Config::from_toml_for_encrypted_cli(
            &b2_toml_g23,
            &myb2_name,
            false,
        )?;
        let b2_g23_store_cfg = b2_cli_g23.target.clone().into_s3(&myb2_name)?;
        let s3_b2_g23 = S3EncryptedBlobStore::open(
            myb2_name.clone(),
            stores::s3_store(&b2_g23_store_cfg, &b2_cli_g23.files)?,
            &b2_g23_store_cfg.credentials,
            &parsed_srv,
        )
        .await?;
        let enc_b2_g23 = EncryptedStore::S3(Arc::new(s3_b2_g23.clone()));
        let verify_post_b = run_verify_blobs_encrypted(
            &enc_b2_g23,
            &context_pool,
            VerifyBlobsOptions {
                sample: None,
                headers_only: false,
                forbid_gen: Some(GenerationId::FIRST),
            },
        )
        .await?;
        assert_eq!(verify_post_b.checked, 5);
        assert_eq!(verify_post_b.verified, 5);
        assert_eq!(verify_post_b.failed, 0);

        // ========================================================================
        // Scenario 4c: `recover-blob --store` (direct S3 streaming, zero Postgres, 0600, no-clobber)
        // ========================================================================
        let BlobRef::StoreV1 {
            blob_id: g3_active_blob_id,
            ..
        } = BlobRef::parse_uri(&uri_g1_active_after).context("invalid rotated URI")?
        else {
            anyhow::bail!("expected StoreV1");
        };
        let rec_dir = TestTempDir::new("p3-e2e-recover")?;
        let rec_out = rec_dir.join("recovered-g3.pdf");
        let recovery = stores::maintenance(&b2_cli_g23)?;
        let restore_key = AgeIdentities::parse(&id_rec_str.as_str().into(), ClassicalKeys::Refused)?;
        let rec_info = recover_blob_from_store(
            &recovery,
            restore_key.clone(),
            &RecoverBlobFromStoreOptions {
                blob_id: g3_active_blob_id,
                output_path: rec_out.clone(),
            },
        )
        .await?;
        assert_eq!(rec_info.store_id, b2_gen1.store_id);
        assert_eq!(rec_info.gen_id.get(), 3);
        assert_eq!(fs::read(&rec_out)?, g1_active_pt);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&rec_out)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "recover-blob --store output must be 0600");
        }
        // Refuses to overwrite existing output file!
        assert!(
            recover_blob_from_store(
                &recovery,
                restore_key,
                &RecoverBlobFromStoreOptions {
                    blob_id: g3_active_blob_id,
                    output_path: rec_out.clone(),
                },
            )
            .await
            .is_err()
        );
        drop(rec_dir);
        Ok::<_, anyhow::Error>((b2_gen3, s3_b2_g23))
    })
    .await?;

    // ========================================================================
    // Scenario 2: `migrate-blobs` all 3 directions (`local -> myb2`, `myb2 -> my_r2`, `myb2 -> local`)
    // ========================================================================
    let stores_toml = Box::pin(async {
        // Seed 3 local blobs via MCP `upload_file` (on `env`'s default local store):
    // - active local file on document_migrate_1 (shared plaintext)
    // - active local file on document_migrate_2 (IDENTICAL plaintext -> proves distinct S3 blob_ids!)
    // - soft-archived local file on document_migrate_1
    let shared_pt = b"%PDF-1.7\nShared identical plaintext across two documents for dedup check\n%%EOF";
    let arch_local_pt = b"%PDF-1.7\nSoft-archived local blob for migration\n%%EOF";

    let (is_err, up_m1, _) = env
        .call_tool(
            &alice_jwt,
            "upload_file",
            json!({
                "document_id": document_migrate_1.to_string(),
                "filename": "shared-1.pdf",
                "text": "Shared payload 1",
                "mime_type": "application/pdf",
                "content_base64": B64_STD.encode(shared_pt),
                "reason": "e2e migrate seed 1"
            }),
        )
        .await?;
    assert!(!is_err, "local upload 1 failed: {up_m1}");
    let f_loc_1 = Uuid::parse_str(up_m1["id"].as_str().context("missing id")?)?;

    let (is_err, up_m2, _) = env
        .call_tool(
            &alice_jwt,
            "upload_file",
            json!({
                "document_id": document_migrate_2.to_string(),
                "filename": "shared-2.pdf",
                "text": "Shared payload 2 (identical plaintext)",
                "mime_type": "application/pdf",
                "content_base64": B64_STD.encode(shared_pt),
                "reason": "e2e migrate seed 2"
            }),
        )
        .await?;
    assert!(!is_err, "local upload 2 failed: {up_m2}");
    let f_loc_2 = Uuid::parse_str(up_m2["id"].as_str().context("missing id")?)?;

    let (is_err, up_m_arch, _) = env
        .call_tool(
            &alice_jwt,
            "upload_file",
            json!({
                "document_id": document_migrate_1.to_string(),
                "filename": "archived-local.pdf",
                "text": "Archived local payload",
                "mime_type": "application/pdf",
                "content_base64": B64_STD.encode(arch_local_pt),
                "reason": "e2e migrate seed 3"
            }),
        )
        .await?;
    assert!(!is_err, "local upload 3 failed: {up_m_arch}");
    let f_loc_arch = Uuid::parse_str(up_m_arch["id"].as_str().context("missing id")?)?;
    sqlx::query("UPDATE context.records SET archived_at = now() WHERE id = $1")
        .bind(f_loc_arch)
        .execute(&context_pool)
        .await?;

    // Build full 3-store config (`local`, `myb2`, `my_r2`) and open `StoreRegistry`.
    let r2_store = TestStore {
        name: "my_r2",
        mock: &mock_r2,
        prefix: "archive",
        id: r2_gen1.store_id,
        login: (r2_ak, r2_sk),
    };
    let stores_toml = format!(
        "{}\n{}",
        b2_store.toml(
            3,
            4,
            &[
                (2, b2_gen2.commitment.to_string()),
                (3, b2_gen3.commitment.to_string()),
            ],
            &recipients,
        ),
        r2_store.toml(1, 2, &[(1, r2_gen1.commitment.to_string())], &recipients),
    );
    let mut store_identities = HashMap::new();
    store_identities.insert(
        myb2_name.clone(),
        parsed_srv.clone(),
    );
    store_identities.insert(
        myr2_name.clone(),
        parsed_srv.clone(),
    );
    let full_cfg = build_full_config(env, "myb2", true, &stores_toml, store_identities.clone())?;
    let registry = Arc::new(stores::open_registry(&full_cfg).await?);

    // 2a. `local -> myb2`: dry-run first, then real with `--verify`.
    let dry_l2s = run_migrate_blobs(
        &registry,
        &full_cfg,
        &context_pool,
        MigrateBlobsOptions {
            from_store: local_name.clone(),
            to_store: myb2_name.clone(),
            dry_run: true,
            verify: Some(true),
            concurrency: 4,
        },
    )
    .await?;
    assert_eq!(dry_l2s.total_candidates, 2);
    assert_eq!(dry_l2s.migrated, 0);

    // A copy that cannot be read back is not used: the next run still finds both files in `local`.
    mock_b2.set_damage_saved_objects(true);
    let unreadable = run_migrate_blobs(
        &registry,
        &full_cfg,
        &context_pool,
        MigrateBlobsOptions {
            from_store: local_name.clone(),
            to_store: myb2_name.clone(),
            dry_run: false,
            verify: Some(true),
            concurrency: 4,
        },
    )
    .await?;
    mock_b2.set_damage_saved_objects(false);
    assert_eq!((unreadable.migrated, unreadable.failed), (0, 2));
    assert!(
        unreadable
            .failures
            .iter()
            .all(|failure| failure.error.starts_with("cannot read back the new copy")),
        "{:?}",
        unreadable.failures
    );

    let rep_l2s = run_migrate_blobs(
        &registry,
        &full_cfg,
        &context_pool,
        MigrateBlobsOptions {
            from_store: local_name.clone(),
            to_store: myb2_name.clone(),
            dry_run: false,
            verify: Some(true),
            concurrency: 4,
        },
    )
    .await?;
    assert_eq!(rep_l2s.total_candidates, 2);
    assert_eq!(rep_l2s.migrated, 2);
    assert_eq!(rep_l2s.failed, 0);

    // Two files with the same contents share one copy.
    let uri_m1_b2: String =
        sqlx::query_scalar("SELECT b.uri FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum WHERE f.record_id = $1")
            .bind(f_loc_1)
            .fetch_one(&context_pool)
            .await?;
    let uri_m2_b2: String =
        sqlx::query_scalar("SELECT b.uri FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum WHERE f.record_id = $1")
            .bind(f_loc_2)
            .fetch_one(&context_pool)
            .await?;
    let uri_arch_b2: String =
        sqlx::query_scalar("SELECT b.uri FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum WHERE f.record_id = $1")
            .bind(f_loc_arch)
            .fetch_one(&context_pool)
            .await?;
    assert!(uri_m1_b2.starts_with("store:myb2/v1/"));
    assert!(uri_m2_b2.starts_with("store:myb2/v1/"));
    assert!(uri_arch_b2.starts_with("store:myb2/v1/"));
    assert_eq!(uri_m1_b2, uri_m2_b2);
    assert_ne!(uri_m1_b2, uri_arch_b2);

    // 2b. `myb2 -> my_r2` (multi-S3 migration with `--verify`, source untouched).
    let rep_s2s = run_migrate_blobs(
        &registry,
        &full_cfg,
        &context_pool,
        MigrateBlobsOptions {
            from_store: myb2_name.clone(),
            to_store: myr2_name.clone(),
            dry_run: false,
            verify: Some(true),
            concurrency: 4,
        },
    )
    .await?;
    assert_eq!(rep_s2s.total_candidates, 7); // 5 from Playbook B + 2 from local -> myb2
    assert_eq!(rep_s2s.migrated, 7);
    assert_eq!(rep_s2s.failed, 0);

    // Source `myb2` object still intact after `myb2 -> my_r2`!
    let BlobRef::StoreV1 {
        blob_id: m1_b2_id, ..
    } = BlobRef::parse_uri(&uri_m1_b2).context("parse b2 uri")?
    else {
        anyhow::bail!("expected StoreV1");
    };
    assert!(
        mock_b2
            .get_raw_object(&s3_b2_g23.options().location.blob_object_key(m1_b2_id))
            .is_some(),
        "migrate-blobs must never delete source blobs"
    );

    // ========================================================================
    // Scenario 4b: `verify-blobs --all-stores` across BOTH `myb2` and `my_r2`
    // ========================================================================
    // Seed 1 fresh blob on `myb2` so BOTH `myb2` and `my_r2` have live referenced rows.
    let b2_extra_pt =
        b"%PDF-1.7\nExtra myb2 file for multi-store verify & local preflight\n%%EOF".to_vec();
    let put_b2_extra = s3_b2_g23
        .put(Box::pin(Cursor::new(b2_extra_pt.clone())), 1024 * 1024)
        .await?;
    let f_b2_extra = Uuid::now_v7();
    attach_stored_file(
        &context_pool,
        f_b2_extra,
        document_migrate_1,
        "b2-extra-1.pdf",
        "application/pdf",
        StoredBlob::from(&put_b2_extra),
        false,
    )
    .await?;

    let mut all_store_reports = Vec::new();
    for (sname, enc_store) in stores::open_encrypted_stores(&full_cfg).await? {
        let rep = run_verify_blobs_encrypted(
            &enc_store,
            &context_pool,
            VerifyBlobsOptions {
                sample: None,
                headers_only: false,
                forbid_gen: None,
            },
        )
        .await?;
        assert_eq!(rep.failed, 0, "verify-blobs failed on store {sname}");
        all_store_reports.push(rep);
    }
    assert_eq!(all_store_reports.len(), 2);
    assert_eq!(all_store_reports[0].store_name, "my_r2");
    assert_eq!(all_store_reports[0].verified, 7);
    assert_eq!(all_store_reports[1].store_name, "myb2");
    assert_eq!(all_store_reports[1].verified, 1);

    // A damaged file is in the report with the reason.
    let BlobRef::StoreV1 {
        blob_id: damaged, ..
    } = &put_b2_extra.blob_ref
    else {
        anyhow::bail!("expected StoreV1");
    };
    let damaged_key = s3_b2_g23.options().location.blob_object_key(*damaged);
    let flip_last = |bytes: &mut Vec<u8>| {
        if let Some(last) = bytes.last_mut() {
            *last ^= 1;
        }
    };
    assert!(mock_b2.mutate_object_bytes(&damaged_key, true, flip_last));
    let rep = run_verify_blobs_encrypted(
        &EncryptedStore::S3(Arc::new(s3_b2_g23.clone())),
        &context_pool,
        VerifyBlobsOptions::default(),
    )
    .await?;
    assert!(
        matches!(&rep.failures[..], [failure] if failure.error.contains("invalid LCB2 footer magic")),
        "{:?}",
        rep.failures
    );
    assert!(mock_b2.mutate_object_bytes(&damaged_key, true, flip_last));

    // 2c. `myb2 -> local` with contents that a document has twice, and with a local copy that
    // the newest upload has already replaced.
    let put_b2_dup = s3_b2_g23
        .put(Box::pin(Cursor::new(b2_extra_pt.clone())), 1024 * 1024)
        .await?;
    let f_b2_dup = Uuid::now_v7();
    attach_stored_file(
        &context_pool,
        f_b2_dup,
        document_migrate_1,
        "b2-extra-dup.pdf",
        "application/pdf",
        StoredBlob::from(&put_b2_dup),
        false,
    )
    .await?;

    let collide_pt = b"%PDF-1.7\nExisting active local collision payload\n%%EOF".to_vec();
    let local_store = registry
        .store(&StoreName::try_new("local")?)
        .context("missing local store")?;
    let local_existing_put = local_store
        .put(Box::pin(Cursor::new(collide_pt.clone())), 1024 * 1024)
        .await?;
    let f_existing_local = Uuid::now_v7();
    attach_stored_file(
        &context_pool,
        f_existing_local,
        document_migrate_2,
        "existing-local.pdf",
        "application/pdf",
        StoredBlob::from(&local_existing_put),
        false,
    )
    .await?;

    let put_b2_collide = s3_b2_g23
        .put(Box::pin(Cursor::new(collide_pt.clone())), 1024 * 1024)
        .await?;
    let f_b2_collide = Uuid::now_v7();
    attach_stored_file(
        &context_pool,
        f_b2_collide,
        document_migrate_2,
        "b2-colliding.pdf",
        "application/pdf",
        StoredBlob::from(&put_b2_collide),
        false,
    )
    .await?;

    let rep_s2l = run_migrate_blobs(
        &registry,
        &full_cfg,
        &context_pool,
        MigrateBlobsOptions {
            from_store: myb2_name.clone(),
            to_store: local_name.clone(),
            dry_run: false,
            verify: Some(true),
            concurrency: 4,
        },
    )
    .await?;
    assert_eq!(rep_s2l.total_candidates, 2);
    assert_eq!(rep_s2l.migrated, 2);
    assert_eq!(rep_s2l.failed, 0);

    // Read migrated `f_b2_extra` back cleanly from `LocalPlaintextBlobStore` via `StoreRegistry`!
    let migrated_local_uri: String =
        sqlx::query_scalar("SELECT b.uri FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum WHERE f.id = $1")
            .bind(f_b2_extra)
            .fetch_one(&context_pool)
            .await?;
    let expected_local_uri = format!("blob:sha256/{}", sha256_hex(&b2_extra_pt));
    assert_eq!(migrated_local_uri, expected_local_uri);
    let mut readback = registry
        .open_range(
            &BlobRef::parse_uri(&migrated_local_uri).context("parse local uri")?,
            0,
            None,
            Some(b2_extra_pt.len() as u64),
            &Sha256Hex::try_new(sha256_hex(&b2_extra_pt))?,
        )
        .await?;
    let mut got_pt = Vec::new();
    readback.reader.read_to_end(&mut got_pt).await?;
    assert_eq!(got_pt, b2_extra_pt);
    Ok::<_, anyhow::Error>(stores_toml)
    })
    .await?;

    // ========================================================================
    // Scenario 3: S3 `gc-blobs` (active, soft-archived, non-terminal open & object_committed,
    //             fresh orphan, expired orphan, keys/ preservation, dry_run, proxy fail-closed)
    // ========================================================================
    Box::pin(async {
        // Use a dedicated fresh third S3 store `my_gc` so exact object counts are 100% deterministic.
        let mock_gc = MockS3Server::start("myctx-p3-gc").await?;
        let gc_name = StoreName::parse_strict("my_gc")?;
        let gc_ak = "AKIAP3GCKEY";
        let gc_sk = "p3-gc-secret-key";

        let gc_boot_toml = format!(
            r#"
[files]
default_store = "my_gc"

[files.stores.my_gc]
type = "s3"
access_key_id = "{gc_ak}"
secret_access_key = "{gc_sk}"
endpoint = "{ep}"
region = "us-east-1"
bucket = "{bkt}"
prefix = "gcprod"
path_style = true
allow_insecure_http = true

[files.stores.my_gc.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub_srv}"]
"#,
            ep = mock_gc.endpoint(),
            bkt = mock_gc.bucket(),
        );
        let gc_boot = Config::from_toml_for_encrypted_keys_init(&gc_boot_toml, &gc_name)?;
        let gc_gen1 = init_keys(&stores::key_setup(&gc_boot), Some(&parsed_srv)).await?;
        let gc_store_block = TestStore {
            name: "my_gc",
            mock: &mock_gc,
            prefix: "gcprod",
            id: gc_gen1.store_id,
            login: (gc_ak, gc_sk),
        }
        .toml(1, 2, &[(1, gc_gen1.commitment.to_string())], &[&pub_srv]);
        let mut gc_secrets_with_id = HashMap::new();
        gc_secrets_with_id.insert(
            gc_name.clone(),
            parsed_srv.clone(),
        );
        let gc_cfg_writer =
            build_full_config(env, "my_gc", false, &gc_store_block, gc_secrets_with_id)?;
        let gc_stores = stores::open_encrypted_stores(&gc_cfg_writer).await?;
        let [(_, EncryptedStore::S3(gc_s3))] = gc_stores.as_slice() else {
            anyhow::bail!("expected only the store my_gc");
        };

        // Upload 6 distinct blobs to `my_gc`:
        // 1. Active `context.record_versions` row
        let put_gc_active = gc_s3
            .put(
                Box::pin(Cursor::new(b"gc-active-file".to_vec())),
                1024 * 1024,
            )
            .await?;
        attach_stored_file(
            &context_pool,
            Uuid::now_v7(),
            document_gc,
            "gc-active.bin",
            "application/octet-stream",
            StoredBlob::from(&put_gc_active),
            false,
        )
        .await?;

        // 2. Soft-archived `context.record_versions` row
        let put_gc_arch = gc_s3
            .put(
                Box::pin(Cursor::new(b"gc-archived-file".to_vec())),
                1024 * 1024,
            )
            .await?;
        attach_stored_file(
            &context_pool,
            Uuid::now_v7(),
            document_gc,
            "gc-archived.bin",
            "application/octet-stream",
            StoredBlob::from(&put_gc_arch),
            true,
        )
        .await?;

        // 3. Non-terminal `mcp.blob_uploads` (`open`)
        let put_gc_open = gc_s3
            .put(
                Box::pin(Cursor::new(b"gc-open-upload".to_vec())),
                1024 * 1024,
            )
            .await?;
        let BlobRef::StoreV1 {
            blob_id: gc_open_blob_id,
            ..
        } = put_gc_open.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let gc_open_key = gc_s3.options().location.blob_object_key(gc_open_blob_id);
        insert_blob_upload_row(
            &context_pool,
            UploadRow {
                file_id: Uuid::now_v7(),
                user_id: env.alice_id.as_uuid(),
                document_id: document_gc,
                store_name: &gc_name,
                store_id: gc_gen1.store_id,
                blob_id: gc_open_blob_id,
                s3_key: &gc_open_key,
                s3_upload_id: "mpu-gc-open",
                gen_id: GenerationId::FIRST,
                gen_commitment: &gc_gen1.commitment,
                total_size_bytes: 6 * 1024 * 1024,
                status: "open",
                computed_sha256: None,
            },
        )
        .await?;

        // 4. Non-terminal `mcp.blob_uploads` (`object_committed`)
        let put_gc_committed = gc_s3
            .put(
                Box::pin(Cursor::new(b"gc-object-committed-upload".to_vec())),
                1024 * 1024,
            )
            .await?;
        let BlobRef::StoreV1 {
            blob_id: gc_comm_blob_id,
            ..
        } = put_gc_committed.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let gc_comm_key = gc_s3.options().location.blob_object_key(gc_comm_blob_id);
        insert_blob_upload_row(
            &context_pool,
            UploadRow {
                file_id: Uuid::now_v7(),
                user_id: env.alice_id.as_uuid(),
                document_id: document_gc,
                store_name: &gc_name,
                store_id: gc_gen1.store_id,
                blob_id: gc_comm_blob_id,
                s3_key: &gc_comm_key,
                s3_upload_id: "mpu-gc-committed",
                gen_id: GenerationId::FIRST,
                gen_commitment: &gc_gen1.commitment,
                total_size_bytes: put_gc_committed.size_bytes,
                status: "object_committed",
                computed_sha256: Some(&put_gc_committed.sha256_hex),
            },
        )
        .await?;

        // 5. Additional non-terminal `mcp.blob_uploads` statuses: `initializing`, `completing`, `abort_requested`
        let mut extra_upload_keys = Vec::new();
        for (label, status) in [
            ("gc-init-upload", "initializing"),
            ("gc-completing-upload", "completing"),
            ("gc-abort-req-upload", "abort_requested"),
        ] {
            let put_u = gc_s3
                .put(
                    Box::pin(Cursor::new(label.as_bytes().to_vec())),
                    1024 * 1024,
                )
                .await?;
            let BlobRef::StoreV1 {
                blob_id: u_blob_id, ..
            } = put_u.blob_ref
            else {
                anyhow::bail!("expected StoreV1");
            };
            let u_key = gc_s3.options().location.blob_object_key(u_blob_id);
            insert_blob_upload_row(
                &context_pool,
                UploadRow {
                    file_id: Uuid::now_v7(),
                    user_id: env.alice_id.as_uuid(),
                    document_id: document_gc,
                    store_name: &gc_name,
                    store_id: gc_gen1.store_id,
                    blob_id: u_blob_id,
                    s3_key: &u_key,
                    s3_upload_id: &format!("mpu-{status}"),
                    gen_id: GenerationId::FIRST,
                    gen_commitment: &gc_gen1.commitment,
                    total_size_bytes: put_u.size_bytes,
                    status,
                    computed_sha256: Some(&put_u.sha256_hex),
                },
            )
            .await?;
            extra_upload_keys.push(u_key);
        }

        // 6. Fresh orphan (within 24h grace)
        let put_gc_fresh = gc_s3
            .put(
                Box::pin(Cursor::new(b"gc-fresh-orphan".to_vec())),
                1024 * 1024,
            )
            .await?;
        let BlobRef::StoreV1 {
            blob_id: gc_fresh_id,
            ..
        } = put_gc_fresh.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let gc_fresh_key = gc_s3.options().location.blob_object_key(gc_fresh_id);

        // 7. Expired orphan (backdated > 24h)
        let put_gc_expired = gc_s3
            .put(
                Box::pin(Cursor::new(b"gc-expired-orphan-to-reap".to_vec())),
                1024 * 1024,
            )
            .await?;
        let BlobRef::StoreV1 {
            blob_id: gc_expired_id,
            ..
        } = put_gc_expired.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let gc_expired_key = gc_s3.options().location.blob_object_key(gc_expired_id);
        let now = SystemTime::now();
        // Backdate every referenced object too to prove references (not mtime) protect them!
        [
            gc_s3
                .options()
                .location
                .blob_object_key(match put_gc_active.blob_ref {
                    BlobRef::StoreV1 { blob_id, .. } => blob_id,
                    BlobRef::LocalSha256(_) => anyhow::bail!("expected StoreV1"),
                }),
            gc_s3
                .options()
                .location
                .blob_object_key(match put_gc_arch.blob_ref {
                    BlobRef::StoreV1 { blob_id, .. } => blob_id,
                    BlobRef::LocalSha256(_) => anyhow::bail!("expected StoreV1"),
                }),
            gc_open_key.clone(),
            gc_comm_key.clone(),
            gc_expired_key.clone(),
        ]
        .into_iter()
        .chain(extra_upload_keys.iter().cloned())
        .for_each(|key| {
            assert!(mock_gc.set_object_last_modified(&key, now - Duration::from_secs(36 * 3600)));
        });
        assert!(mock_gc.set_object_last_modified(&gc_fresh_key, now - Duration::from_secs(300)));

        // 3a. Fail-closed on unconfigured store name in `context.record_versions`:
        //     `gc_only_toml` omits `my_r2` (which has live rows in `context.record_versions` from Scenario 2),
        //     so GC MUST refuse before deleting anything!
        let gc_only_toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:0"
public_base_url = "http://127.0.0.1:18099"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "{TEST_OIDC_ISSUER}"
internal_url = "http://{rauthy}"
client_id = "myctx-console"
client_auth = "none"

[auth.external_as]
provider = "rauthy"

[files]
default_store = "my_gc"
{gc_store_block}
"#,
            rauthy = env.rauthy.addr,
        );
        let gc_missing_store_cfg = Config::from_toml_for_blobs_cli(
            &gc_only_toml,
            false,
        )?;
        let uncfg_err = run_gc_blobs_with_options(
            &gc_missing_store_cfg,
            &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
            GcBlobsOptions {
                store: Some(gc_name.clone()),
                all_stores: false,
                grace_period: None,
                allow_short_grace: false,
                dry_run: false,
            },
        )
        .await
        .err()
        .context(
            "gc-blobs must fail closed when context.record_versions references an unconfigured S3 store",
        )?;
        assert!(
            uncfg_err.to_string().contains("not configured"),
            "expected unconfigured store error, got: {uncfg_err:#}"
        );
        assert!(mock_gc.get_raw_object(&gc_expired_key).is_some());

        // All stores are configured, but GC must not read their private keys.
        let gc_full_cli_toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:0"
public_base_url = "http://127.0.0.1:18099"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "{TEST_OIDC_ISSUER}"
internal_url = "http://{rauthy}"
client_id = "myctx-console"
client_auth = "none"

[auth.external_as]
provider = "rauthy"

[files]
default_store = "my_gc"
{stores_toml}
{gc_store_block}
[files.stores.local]
type = "local"
blob_dir = "{local}"
"#,
            local = env.blob_dir.display(),
            rauthy = env.rauthy.addr,
        );
        let gc_full_cli_toml = gc_full_cli_toml.replace(
            "mode = \"encrypted\"",
            "mode = \"encrypted\"\nstore_key = { file = '/nonexistent/unreadable-by-gc.key' }",
        );
        assert!(gc_full_cli_toml.contains("store_key"));
        let gc_identity_free_cfg = Config::from_toml_for_blobs_cli(&gc_full_cli_toml, false)?;
        assert!(
            gc_identity_free_cfg
                .secrets
                .store_identities(&gc_name)
                .is_none(),
            "GC config must operate with zero age private identities"
        );

        // 3c. Verify running GC as `myctx_owner` fails closed!
        let proxy_err = run_gc_blobs_with_options(
            &gc_identity_free_cfg,
            &env.context_url,
            GcBlobsOptions {
                store: Some(gc_name.clone()),
                all_stores: false,
                grace_period: None,
                allow_short_grace: false,
                dry_run: false,
            },
        )
        .await
        .err()
        .context("gc-blobs as myctx_owner MUST fail closed")?;
        assert!(proxy_err.to_string().contains("myctx_runtime"));

        // 3d. Verify short grace period without `allow_short_grace = true` fails closed!
        let short_grace_err = run_gc_blobs_with_options(
            &gc_identity_free_cfg,
            &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
            GcBlobsOptions {
                store: Some(gc_name.clone()),
                all_stores: false,
                grace_period: Some(Duration::ZERO),
                allow_short_grace: false,
                dry_run: false,
            },
        )
        .await
        .err()
        .context("gc-blobs must refuse short grace period without allow_short_grace")?;
        assert!(short_grace_err.to_string().contains("allow-short-grace"));

        // 3e. Verify mismatched `store_id` in `mcp.blob_uploads` fails closed!
        let bad_store_id_upload = insert_blob_upload_row(
            &context_pool,
            UploadRow {
                file_id: Uuid::now_v7(),
                user_id: env.alice_id.as_uuid(),
                document_id: document_gc,
                store_name: &gc_name,
                store_id: StoreId::now_v7(),
                blob_id: BlobId::now_v7(),
                s3_key: "gcprod/blobs/00/00/mismatched",
                s3_upload_id: "mpu-mismatched-store-id",
                gen_id: GenerationId::FIRST,
                gen_commitment: &gc_gen1.commitment,
                total_size_bytes: 6 * 1024 * 1024,
                status: "open",
                computed_sha256: None,
            },
        )
        .await?;
        let mismatch_err = run_gc_blobs_with_options(
            &gc_identity_free_cfg,
            &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
            GcBlobsOptions {
                store: Some(gc_name.clone()),
                all_stores: false,
                grace_period: None,
                allow_short_grace: false,
                dry_run: false,
            },
        )
        .await
        .err()
        .context("gc-blobs must fail closed on mismatched store_id in mcp.blob_uploads")?;
        assert!(
            mismatch_err
                .to_string()
                .contains("does not match configured store_id"),"{mismatch_err:#}"
        );
        assert!(mock_gc.get_raw_object(&gc_expired_key).is_some());
        sqlx::query("DELETE FROM mcp.blob_uploads WHERE id = $1")
            .bind(bad_store_id_upload)
            .execute(&context_pool)
            .await?;

        // 3f. Verify malformed `store:my_gc/v1/not-a-uuid` URI in `context.record_versions` fails closed!
        let bad_uri_file = Uuid::now_v7();
        attach_stored_file(
            &context_pool,
            bad_uri_file,
            document_gc,
            "malformed-uri.bin",
            "application/octet-stream",
            StoredBlob {
                uri: "store:my_gc/v1/not-a-uuid".into(),
                size_bytes: 10,
                checksum: &"f".repeat(64),
            },
            false,
        )
        .await?;
        let bad_uri_err = run_gc_blobs_with_options(
            &gc_identity_free_cfg,
            &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
            GcBlobsOptions {
                store: Some(gc_name.clone()),
                all_stores: false,
                grace_period: None,
                allow_short_grace: false,
                dry_run: false,
            },
        )
        .await
        .err()
        .context("gc-blobs must fail closed on malformed store:* URI in context.record_versions")?;
        assert!(bad_uri_err.to_string().contains("malformed"));
        assert!(mock_gc.get_raw_object(&gc_expired_key).is_some());
        sqlx::query("DELETE FROM context.record_versions WHERE id = $1")
            .bind(bad_uri_file)
            .execute(&context_pool)
            .await?;
        sqlx::query("DELETE FROM context.blobs WHERE size_bytes = 10")
            .execute(&context_pool)
            .await?;

        // Dry-run GC: deletes nothing and reports exact counts (9 total: 7 referenced, 1 fresh, 1 expired).
        let gc_dry = run_gc_blobs_with_options(
            &gc_identity_free_cfg,
            &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
            GcBlobsOptions {
                store: Some(gc_name.clone()),
                all_stores: false,
                grace_period: None,
                allow_short_grace: false,
                dry_run: true,
            },
        )
        .await?;
        assert!(gc_dry.dry_run);
        assert_eq!(gc_dry.totals.scanned, 9);
        assert_eq!(gc_dry.totals.referenced, 7);
        assert_eq!(gc_dry.totals.skipped_grace, 1);
        assert_eq!(gc_dry.totals.eligible, 1);
        assert_eq!(gc_dry.totals.would_delete, 1);
        assert_eq!(gc_dry.totals.deleted, 0);
        assert!(
            mock_gc.get_raw_object(&gc_expired_key).is_some(),
            "dry-run GC must delete nothing"
        );

        // Real GC: deletes ONLY the expired orphan, preserves active/archived + ALL 5 non-terminal upload
        // states (`initializing`, `open`, `completing`, `object_committed`, `abort_requested`) + fresh
        // orphan + `keys/gen-1.age`!
        let gc_real = run_gc_blobs_with_options(
            &gc_identity_free_cfg,
            &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
            GcBlobsOptions {
                store: Some(gc_name.clone()),
                all_stores: false,
                grace_period: None,
                allow_short_grace: false,
                dry_run: false,
            },
        )
        .await?;
        assert!(!gc_real.dry_run);
        assert_eq!(gc_real.totals.scanned, 9);
        assert_eq!(gc_real.totals.referenced, 7);
        assert_eq!(gc_real.totals.skipped_grace, 1);
        assert_eq!(gc_real.totals.eligible, 1);
        assert_eq!(gc_real.totals.deleted, 1);
        assert_eq!(gc_real.totals.failed, 0);
        assert!(
            mock_gc.get_raw_object(&gc_expired_key).is_none(),
            "expired orphan must be deleted"
        );
        assert!(
            mock_gc.get_raw_object(&gc_fresh_key).is_some(),
            "fresh orphan within grace period must be preserved"
        );
        [&gc_open_key, &gc_comm_key]
            .into_iter()
            .chain(extra_upload_keys.iter())
            .for_each(|protected_key| {
                assert!(
                    mock_gc.get_raw_object(protected_key).is_some(),
                    "non-terminal upload blob {protected_key} must be preserved by gc-blobs"
                );
            });
        assert!(
            mock_gc.get_raw_object("gcprod/keys/gen-1.age").is_some(),
            "keys/gen-1.age must NEVER be deleted by gc-blobs"
        );

        // Second pass with grace_period = 0 + `allow_short_grace = true` reaps the previously fresh
        // orphan while keeping all 7 referenced blobs + `keys/gen-1.age`!
        let gc_zero = run_gc_blobs_with_options(
            &gc_identity_free_cfg,
            &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
            GcBlobsOptions {
                store: Some(gc_name.clone()),
                all_stores: false,
                grace_period: Some(Duration::ZERO),
                allow_short_grace: true,
                dry_run: false,
            },
        )
        .await?;
        assert_eq!(gc_zero.totals.scanned, 8);
        assert_eq!(gc_zero.totals.referenced, 7);
        assert_eq!(gc_zero.totals.deleted, 1);
        assert!(mock_gc.get_raw_object(&gc_fresh_key).is_none());
        assert!(mock_gc.get_raw_object("gcprod/keys/gen-1.age").is_some());
        // A definite refusal must settle just that dispatch. A backup can run
        // immediately and retrying the deletion requires a new dispatch.
        let db = Maintenance::new(context_pool.clone());
        let cleanup = gc_s3.gc_store();
        let entry = BlobListEntry {
            blob_ref: BlobRef::StoreV1 { store: gc_name.clone(), blob_id: gc_fresh_id },
            stored_size_bytes: 1,
            modified_at: Some(now),
        };
        mock_gc.reset_request_count();
        db.run(Operation::Expiry, async {
            myctx_transfers::gc::recorded(&gc_name, Some(gc_gen1.store_id), None, async {
                mock_gc.inject_next_error(http::StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "later");
                assert!(cleanup.abort_upload(&gc_fresh_key, "upload").await.is_err());
                mock_gc.inject_next_error(http::StatusCode::TOO_MANY_REQUESTS, "", "later");
                assert!(cleanup.delete_uploaded_object(&gc_fresh_key).await.is_err());
                mock_gc.inject_next_error(http::StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "later");
                assert!(cleanup.delete_batch(&[entry]).await.is_err());
            }).await
        }).await?;
        assert_eq!(mock_gc.request_count(), 3);
        db.run(Operation::Backup, async { Ok(()) }).await?;

        // The provider deleted one object without returning its result, and refused a second.
        // Even though the first key is absent, no second request or backup may take over.
        mock_gc.put_raw_object(&gc_fresh_key,vec![1]);
        mock_gc.put_raw_object(&gc_expired_key,vec![2]);
        mock_gc.omit_next_delete_result(gc_fresh_key.clone());
        mock_gc.set_delete_error_keys([gc_expired_key.clone()]);
        let unknown=run_gc_blobs_with_options(
            &gc_identity_free_cfg,
            &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
            GcBlobsOptions {
                store: Some(gc_name),
                all_stores: false,
                grace_period: Some(Duration::ZERO),
                allow_short_grace: true,
                dry_run: false,
            },
        ).await.err().context("lost S3 reply")?;
        assert!(unknown.to_string().contains("maintenance status"),"{unknown:#}");
        let status=db.status().await?;
        let pending=status["targets"].as_object().context("unresolved targets")?;
        assert_eq!(pending.len(),1);
        assert!(pending.contains_key(&gc_fresh_key));
        assert!(mock_gc.get_raw_object(&gc_fresh_key).is_none());
        assert!(mock_gc.get_raw_object(&gc_expired_key).is_some());
        assert!(db.run(myctx_database::maintenance::Operation::Backup,async{Ok(())}).await.is_err());
        Ok::<_, anyhow::Error>(())
    })
    .await?;

    context_pool.close().await;
    Ok(())
}

/// These files were saved by an earlier version. Only the generation envelope should change.
#[tokio::test]
async fn a_new_store_key_opens_an_older_file_after_rewrap() -> Result<()> {
    use myctx_age_keys::new_identity;
    use myctx_blobs::maintenance::{NewKeyCheck, rewrap_keys};

    let mock = MockS3Server::start("saved").await?;
    let store = TestStore {
        name: "photos",
        mock: &mock,
        prefix: "archive",
        id: StoreId::parse("01950a1b-0000-7000-8000-000000000001")?,
        login: ("AKIAEXAMPLE", "SECRETEXAMPLE"),
    };
    let saved = include_str!("../../../myctx-blobs/tests/stores/saved/gen-7.age.base64");
    let old = include_str!("../../../myctx-blobs/tests/stores/saved/key.txt");
    let file = include_bytes!("../../../myctx-file-encryption/tests/saved/small.lcb2");
    let blob = "01950a1b-0000-7000-8000-00000000a1b2";
    let path = format!("archive/blobs/a1/b2/{blob}");
    let envelope = B64_STD.decode(saved.trim())?;
    let generation = "archive/keys/gen-7.age";
    mock.put_raw_object(generation, envelope.clone());
    mock.put_raw_object(&path, file.to_vec());

    let commitment = "abeee73af2e9a29be16b897758443d5409e664424bd9eed8b46280c7da5cca93";
    let (new, public) = new_identity()?;
    let new = new.as_ref().expose();
    let block = store.toml(7, 8, &[(7, commitment.to_owned())], &[public.as_str()]);
    let name = StoreName::try_new("photos")?;
    let load = |keys: &str| {
        let settings =
            format!("[files]\ndefault_store = 'photos'\n{block}\nstore_key = \"\"\"{keys}\"\"\"");
        Config::from_toml_for_encrypted_cli(&settings, &name, true)
    };
    let during = load(&format!("{old}\n{new}"))?;
    let options = stores::maintenance(&during)?;
    let keys = during.identities.as_ref().context("missing keys")?;
    let report = rewrap_keys(&options, None, keys, NewKeyCheck::SameIdentities).await?;
    assert_eq!(report.rewrapped.len(), 1);
    assert_ne!(
        mock.get_raw_object(generation).context("envelope")?,
        envelope
    );
    assert_eq!(mock.get_raw_object(&path).context("blob")?, file.as_slice());

    let before = load(old)?;
    let old_keys = before.identities.as_ref().context("old key")?;
    assert!(
        stores::open_encrypted_store(&before, old_keys)
            .await
            .is_err()
    );
    let after = load(new)?;
    let dir = TestTempDir::new("saved-rewrap")?;
    let output = dir.join("recovered");
    let recovery = RecoverBlobFromStoreOptions {
        blob_id: BlobId::parse(blob)?,
        output_path: output.clone(),
    };
    recover_blob_from_store(
        &stores::maintenance(&after)?,
        after.identities.context("new key")?,
        &recovery,
    )
    .await?;
    assert_eq!(fs::read(output)?, b"deterministic LCB2 vector payload");
    Ok(())
}
