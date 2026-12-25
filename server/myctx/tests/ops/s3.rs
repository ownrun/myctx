use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use age::secrecy::ExposeSecret as _;
use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use http::StatusCode;
use myctx::blobs_cli::{
    RecoverBlobFromStoreOptions, VerifyBlobsOptions, run_keys_init_encrypted,
    run_keys_rotate_gen_init_encrypted, run_recover_blob_from_store, run_verify_blobs_encrypted,
};
use myctx::config::{Config, RuntimeSecrets, StoreSecrets};
use myctx::files::{
    GcBlobsOptions, MigrateBlobsOptions, RotateGenReencryptOptions, run_gc_blobs_with_options,
    run_keys_drain_uploads, run_keys_rotate_gen_reencrypt_encrypted, run_migrate_blobs,
};
use myctx::types::BlobRef;
use myctx::validated::{BlobId, StoreId, StoreName};
use myctx_blobs::MockS3Server;
use myctx_blobs::test_helpers::{TestTempDir, test_s3_credentials};
use myctx_blobs::{
    BlobStore as _, EncryptedStore, ParsedIdentities, S3Client, S3EncryptedBlobStore,
    StoreRegistry, compute_gen_kek_commitment, run_s3_provider_qualification, wrap_session_dek,
};
use myctx_test_support::fixtures::{
    TEST_OIDC_ISSUER, TestServer, VaultBlob, encryption_toml_block, insert_vault_file_owner,
    sha256_hex,
};
use secrecy::SecretString;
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
    gen_id: u32,
    gen_kek: &'a [u8; 32],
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
        gen_kek,
        total_size_bytes,
        status,
        computed_sha256,
    } = row;
    let upload_id = Uuid::now_v7();
    let commitment = compute_gen_kek_commitment(store_id, gen_id, gen_kek)?;
    let dek = [0x42u8; 32];
    let wrapped_dek = wrap_session_dek(gen_kek, store_id, gen_id, blob_id, total_size_bytes, &dek)?;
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
           id, file_id, user_id, actor, document_id,
           store_name, store_id, blob_id, s3_key, s3_upload_id,
           upload_mode, encryption_mode, format_version, chunk_size_bytes, chunks_per_part,
           gen_id, gen_commitment, encrypted_dek,
           filename, description, declared_mime_type, resolved_mime_type, reason,
           total_size_bytes, part_size_bytes, total_parts,
           next_part_number, computed_sha256, status, expires_at
         ) VALUES (
           $1, $2, $3, 'e2e-phase3', $4,
           $5, $6, $7, $8, $9,
           'proxied', 'encrypted', 2, 1048576, 5,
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
    .bind(i64::from(gen_id))
    .bind(commitment.as_hex())
    .bind(&wrapped_dek[..])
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
        } = *self;
        let gens_ref: Vec<(u32, &str)> = generations
            .iter()
            .map(|(id, c)| (*id, c.as_str()))
            .collect();
        format!(
            "\n[files.stores.{store_name}]\n\
         type = \"s3\"\n\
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
    store_secrets: HashMap<StoreName, StoreSecrets>,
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
scopes_supported = ["context:read", "context:write", "sharing:write", "vault:read", "vault:write", "sources:read", "sources:write"]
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

    let mut secrets = RuntimeSecrets::empty_for_db_url(env.proxy_url.clone());
    secrets.store_secrets = store_secrets;

    Config::from_toml_and_secrets(&toml, secrets)
}

/// Live PostgreSQL 18.7 + `MockS3Server` E2E test suite for RFC 0006 Phase 3:
/// 1. Playbook B full lifecycle (`rotate-gen --init-only`, Barrier Step 1 & Step 2 guards,
///    `drain-uploads` reconciling `object_committed` vs aborting `open`, `rotate-gen --from 1 --to 3`
///    moving active + soft-archived gen-1 rows while leaving healthy gen-2 untouched, idempotent
///    re-run, selective gen-1 removal, and `verify-blobs --forbid-gen 1` across gen 2 & gen 3).
/// 2. `migrate-blobs` all 3 directions (`local -> myb2`, `myb2 -> my_r2`, `myb2 -> local`)
///    including distinct S3 `blob_id`s for identical plaintext and BOTH `uq_vault_files_document_uri`
///    preflight failure cases on `--to local`.
/// 3. S3 `gc-blobs` (active, soft-archived, non-terminal `open` & `object_committed` uploads,
///    fresh vs expired orphan, `keys/gen-*.age` preservation, `dry_run`, and `myctx_mcp`
///    fail-closed guard).
/// 4. `s3-qualify`, `verify-blobs --all-stores`, and `recover-blob --store` (zero Postgres, `0600`
///    atomic write, no-clobber, override `--identity`).
pub async fn s3_operations(env: &TestServer) -> Result<()> {
    let context_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&env.context_url)
        .await
        .context("failed connecting as DB owner `context`")?;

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
    let id_srv_secret = SecretString::from(id_srv_str.clone());
    let parsed_srv = ParsedIdentities::parse(&id_srv_str, false)?;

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
                    "save_document",
                    json!({
                        "space": env.alice_space,
                        "title": title,
                        "body": "Phase 3 E2E test document",
                        "tags": ["phase3"],
                        "reason": "e2e phase3 setup"
                    }),
                )
                .await?;
            assert!(!is_err, "save_document failed: {document}");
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
    let (b2_gen1, r2_gen1, b2_gen2, qualify_client, b2_store) = Box::pin(async {
        let b2_boot_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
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
        let b2_boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &b2_boot_toml,
            &myb2_name,
            |v| match v {
                "MYCTX_STORE_MYB2_ACCESS_KEY_ID" => Some(b2_ak.to_string()),
                "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY" => Some(b2_sk.to_string()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let (b2_boot_store, b2_boot_creds) = b2_boot.target.clone().into_s3(&myb2_name)?;
        let qualify_client = S3Client::new(&b2_boot_store, &b2_boot_creds)?;
        let probe_prefix = b2_boot_store.prefix.join_key("_qualify");
        run_s3_provider_qualification(&qualify_client, &probe_prefix).await?;
        let leftover_probes = qualify_client
            .list_objects_v2(&format!("{probe_prefix}/"), None, 100)
            .await?;
        assert!(
            leftover_probes.objects.is_empty(),
            "s3-qualify must leave zero probe keys behind"
        );

        // Initialize gen 1 on myb2 and gen 1 on my_r2.
        let b2_gen1 = run_keys_init_encrypted(&b2_boot, Some(&parsed_srv), false).await?;
        assert_eq!(b2_gen1.gen_id, 1);

        let r2_boot_toml = format!(
            r#"
[files]
default_store = "my_r2"

[files.stores.my_r2]
type = "s3"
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
        let r2_boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &r2_boot_toml,
            &myr2_name,
            |v| match v {
                "MYCTX_STORE_MY_R2_ACCESS_KEY_ID" => Some(r2_ak.to_string()),
                "MYCTX_STORE_MY_R2_SECRET_ACCESS_KEY" => Some(r2_sk.to_string()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let r2_gen1 = run_keys_init_encrypted(&r2_boot, Some(&parsed_srv), false).await?;
        assert_eq!(r2_gen1.gen_id, 1);

        // Mint healthy gen 2 on myb2 right away so we have an unrelated healthy gen 2 during Playbook B!
        let b2_store = TestStore {
            name: "myb2",
            mock: &mock_b2,
            prefix: "prod",
            id: b2_gen1.store_id,
        };
        let b2_toml_g1 = format!(
            "[files]\ndefault_store = \"myb2\"\n{}",
            b2_store.toml(1, 2, &[(1, b2_gen1.commitment.to_string())], &recipients)
        );
        let b2_cli_g1 = Config::from_toml_for_encrypted_cli_with_env(
            &b2_toml_g1,
            &myb2_name,
            true,
            |v| match v {
                "MYCTX_STORE_MYB2_ACCESS_KEY_ID" => Some(b2_ak.to_string()),
                "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY" => Some(b2_sk.to_string()),
                "MYCTX_STORE_MYB2_IDENTITIES" => Some(id_srv_str.clone()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let b2_gen2 = run_keys_rotate_gen_init_encrypted(&b2_cli_g1, Some(&parsed_srv)).await?;
        assert_eq!(b2_gen2.gen_id, 2);
        assert_eq!(b2_gen2.min_next_gen, 3);
        Ok::<_, anyhow::Error>((b2_gen1, r2_gen1, b2_gen2, qualify_client, b2_store))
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
        let b2_cli_g12_enc = Config::from_toml_for_encrypted_cli_with_env(
            &b2_toml_g12,
            &myb2_name,
            true,
            |v| match v {
                "MYCTX_STORE_MYB2_ACCESS_KEY_ID" => Some(b2_ak.to_string()),
                "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY" => Some(b2_sk.to_string()),
                "MYCTX_STORE_MYB2_IDENTITIES" => Some(id_srv_str.clone()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let (b2_g12_store_cfg, b2_g12_creds) = b2_cli_g12_enc.target.clone().into_s3(&myb2_name)?;
        let s3_b2_g12 = S3EncryptedBlobStore::open(
            myb2_name.clone(),
            b2_g12_store_cfg.clone(),
            &b2_cli_g12_enc.files,
            &b2_g12_creds,
            &id_srv_secret,
        )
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
            .put_with_gen(Box::pin(Cursor::new(g1_active_pt.clone())), 1024 * 1024, 1)
            .await?;
        let put_g1_arch = s3_b2_g12
            .put_with_gen(Box::pin(Cursor::new(g1_arch_pt.clone())), 1024 * 1024, 1)
            .await?;
        let put_g2_healthy = s3_b2_g12
            .put_with_gen(Box::pin(Cursor::new(g2_healthy_pt.clone())), 1024 * 1024, 2)
            .await?;
        let put_g1_pub_up = s3_b2_g12
            .put_with_gen(
                Box::pin(Cursor::new(g1_pub_upload_pt.clone())),
                1024 * 1024,
                1,
            )
            .await?;

        let f_g1_active = Uuid::now_v7();
        let f_g1_arch = Uuid::now_v7();
        let f_g2_healthy = Uuid::now_v7();
        let f_g1_pub_up = Uuid::now_v7();
        insert_vault_file_owner(
            &context_pool,
            f_g1_active,
            document_playbook_b,
            "g1-active.pdf",
            "application/pdf",
            VaultBlob::from(&put_g1_active),
            false,
        )
        .await?;
        insert_vault_file_owner(
            &context_pool,
            f_g1_arch,
            document_playbook_b,
            "g1-archived.pdf",
            "application/pdf",
            VaultBlob::from(&put_g1_arch),
            true,
        )
        .await?;
        insert_vault_file_owner(
            &context_pool,
            f_g2_healthy,
            document_playbook_b,
            "g2-healthy.pdf",
            "application/pdf",
            VaultBlob::from(&put_g2_healthy),
            false,
        )
        .await?;
        insert_vault_file_owner(
            &context_pool,
            f_g1_pub_up,
            document_playbook_b,
            "g1-published-upload.pdf",
            "application/pdf",
            VaultBlob::from(&put_g1_pub_up),
            false,
        )
        .await?;

        // Mint gen 3 via `rotate-gen --init-only` (honoring `min_next_gen = 3` and `If-None-Match: *`).
        let b2_gen3 =
            run_keys_rotate_gen_init_encrypted(&b2_cli_g12_enc, Some(&parsed_srv)).await?;
        assert_eq!(b2_gen3.gen_id, 3);
        assert_eq!(b2_gen3.min_next_gen, 4);
        assert_eq!(b2_gen3.object_key, "prod/keys/gen-3.age");
        assert!(b2_gen3.roundtrip_verified);
        let hint = b2_gen3.render_toml_update_hint();
        assert!(hint.contains("active_gen = 3"));
        assert!(hint.contains("min_next_gen = 4"));
        assert!(hint.contains(b2_gen3.commitment.as_str()));

        // Verify `If-None-Match: *` prevents overwriting `gen-3.age` directly.
        assert!(
            qualify_client
                .put_object(
                    "prod/keys/gen-3.age",
                    axum::body::Bytes::from_static(b"clobber"),
                    None,
                    myctx_blobs::PutCondition::IfNoneMatchStar,
                )
                .await
                .is_err()
        );

        // Create two non-terminal gen-1 `mcp.blob_uploads` rows:
        // (a) `open` with a live S3 multipart upload on `mock_b2`
        let g1_kek = *s3_b2_g12
            .key_runtime()
            .gen_kek(1)
            .context("missing gen 1 kek")?;
        let open_blob_id = BlobId::now_v7();
        let open_key = b2_g12_store_cfg.blob_object_key(open_blob_id);
        let open_mpu_id = s3_b2_g12
            .s3_client()
            .create_multipart_upload(&open_key, Some("application/octet-stream"))
            .await?;
        assert_eq!(mock_b2.active_multipart_uploads(), 1);
        let open_upload_id = insert_blob_upload_row(
            &context_pool,
            UploadRow {
                file_id: Uuid::now_v7(),
                user_id: env.alice_id.as_uuid(),
                document_id: document_playbook_b,
                store_name: &myb2_name,
                store_id: b2_gen1.store_id,
                blob_id: open_blob_id,
                s3_key: &open_key,
                s3_upload_id: &open_mpu_id,
                gen_id: 1,
                gen_kek: &g1_kek,
                total_size_bytes: 6 * 1024 * 1024,
                status: "open",
                computed_sha256: None,
            },
        )
        .await?;

        // (b) `object_committed` whose `vault.files` row (`f_g1_pub_up`) IS already published!
        let BlobRef::StoreV1 {
            blob_id: pub_up_blob_id,
            ..
        } = put_g1_pub_up.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let pub_up_key = b2_g12_store_cfg.blob_object_key(pub_up_blob_id);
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
                gen_id: 1,
                gen_kek: &g1_kek,
                total_size_bytes: put_g1_pub_up.size_bytes,
                status: "object_committed",
                computed_sha256: Some(&put_g1_pub_up.sha256_hex),
            },
        )
        .await?;

        // (c) `object_committed` with NO `vault.files` row (unpublished) -> drain MUST abort & delete S3 object!
        let put_g1_unpub_up = s3_b2_g12
            .put_with_gen(
                Box::pin(Cursor::new(
                    b"%PDF-1.7\nUnpublished object_committed\n%%EOF".to_vec(),
                )),
                1024 * 1024,
                1,
            )
            .await?;
        let BlobRef::StoreV1 {
            blob_id: unpub_up_blob_id,
            ..
        } = put_g1_unpub_up.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let unpub_up_key = b2_g12_store_cfg.blob_object_key(unpub_up_blob_id);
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
                gen_id: 1,
                gen_kek: &g1_kek,
                total_size_bytes: put_g1_unpub_up.size_bytes,
                status: "object_committed",
                computed_sha256: Some(&put_g1_unpub_up.sha256_hex),
            },
        )
        .await?;

        // (d) `completing` whose `vault.files` row IS already published -> drain MUST reconcile to `published`!
        let put_g1_comp_pub = s3_b2_g12
            .put_with_gen(
                Box::pin(Cursor::new(
                    b"%PDF-1.7\nPublished completing upload\n%%EOF".to_vec(),
                )),
                1024 * 1024,
                1,
            )
            .await?;
        let f_g1_comp_pub = Uuid::now_v7();
        insert_vault_file_owner(
            &context_pool,
            f_g1_comp_pub,
            document_playbook_b,
            "g1-completing-published.pdf",
            "application/pdf",
            VaultBlob::from(&put_g1_comp_pub),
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
        let comp_pub_key = b2_g12_store_cfg.blob_object_key(comp_pub_blob_id);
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
                gen_id: 1,
                gen_kek: &g1_kek,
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
        let b2_cli_g123 = Config::from_toml_for_cli_with_env(
            &b2_toml_g123,
            &myb2_name,
            |v| match v {
                "MYCTX_STORE_MYB2_ACCESS_KEY_ID" => Some(b2_ak.to_string()),
                "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY" => Some(b2_sk.to_string()),
                "MYCTX_STORE_MYB2_IDENTITIES" => Some(id_srv_str.clone()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let s3_b2_g123 = S3EncryptedBlobStore::open(
            myb2_name.clone(),
            b2_cli_g123.store.clone(),
            &b2_cli_g123.files,
            &b2_cli_g123.credentials,
            &id_srv_secret,
        )
        .await?;

        let enc_b2_g12 = EncryptedStore::S3(Arc::new(s3_b2_g12));
        let enc_b2_g123 = EncryptedStore::S3(Arc::new(s3_b2_g123));

        // Barrier Step 1 guard: `s3_b2_g12` (where `active_gen == 1`) MUST refuse `rotate-gen --from 1 --to 2`.
        let b1_err = run_keys_rotate_gen_reencrypt_encrypted(
            &enc_b2_g12,
            &context_pool,
            RotateGenReencryptOptions {
                from_gen: 1,
                to_gen: 2,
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
                from_gen: 1,
                to_gen: 2,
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
                from_gen: 1,
                to_gen: 3,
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
        let drain_rep = run_keys_drain_uploads(&b2_cli_g123, &context_pool, Some(1)).await?;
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

        // A failed abort must not stop the delete, and the command must fail: the row is already
        // `aborted`, so another run would not retry.
        let put_failed_cleanup = enc_b2_g12
            .put_with_gen(
                Box::pin(Cursor::new(
                    b"%PDF-1.7\nUnpublished completing\n%%EOF".to_vec(),
                )),
                1024 * 1024,
                1,
            )
            .await?;
        let BlobRef::StoreV1 {
            blob_id: failed_cleanup_blob_id,
            ..
        } = put_failed_cleanup.blob_ref
        else {
            anyhow::bail!("expected StoreV1");
        };
        let failed_cleanup_key = b2_g12_store_cfg.blob_object_key(failed_cleanup_blob_id);
        let failed_cleanup_upload_id = insert_blob_upload_row(
            &context_pool,
            UploadRow {
                file_id: Uuid::now_v7(),
                user_id: env.alice_id.as_uuid(),
                document_id: document_playbook_b,
                store_name: &myb2_name,
                store_id: b2_gen1.store_id,
                blob_id: failed_cleanup_blob_id,
                s3_key: &failed_cleanup_key,
                s3_upload_id: "mpu-failed-cleanup",
                gen_id: 1,
                gen_kek: &g1_kek,
                total_size_bytes: put_failed_cleanup.size_bytes,
                status: "completing",
                computed_sha256: Some(&put_failed_cleanup.sha256_hex),
            },
        )
        .await?;
        mock_b2.inject_next_error(StatusCode::FORBIDDEN, "AccessDenied", "Access Denied");
        let mut drain = Command::new(env!("CARGO_BIN_EXE_myctx"));
        drain
            .args(["keys", "--store", "myb2", "drain-uploads", "--all-gens"])
            .env_clear()
            .env("DATABASE_URL", &env.context_url)
            .env("MYCTX_CONFIG_TOML", &b2_toml_g123)
            .env("MYCTX_STORE_MYB2_ACCESS_KEY_ID", b2_ak)
            .env("MYCTX_STORE_MYB2_SECRET_ACCESS_KEY", b2_sk);
        // The fake S3 server runs on this thread's runtime.
        let drain = tokio::task::spawn_blocking(move || drain.output()).await??;
        let drain_stderr = String::from_utf8(drain.stderr)?;
        assert!(!drain.status.success(), "{drain_stderr}");
        assert!(
            drain_stderr.contains("failed 1 S3 cleanup request(s)"),
            "{drain_stderr}"
        );
        assert!(drain_stderr.contains(&failed_cleanup_key), "{drain_stderr}");
        let drain_json: serde_json::Value = serde_json::from_slice(&drain.stdout)?;
        assert_eq!(drain_json["aborted"], 1);
        assert_eq!(drain_json["s3_cleanup_errors"], 1);
        assert_eq!(drain_json["s3_deleted_objects"], 1);
        assert_eq!(drain_json["remaining_non_terminal"], 0);
        assert!(mock_b2.get_raw_object(&failed_cleanup_key).is_none());
        let failed_cleanup_status: String =
            sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
                .bind(failed_cleanup_upload_id)
                .fetch_one(&context_pool)
                .await?;
        assert_eq!(failed_cleanup_status, "aborted");

        // Dry-run `rotate-gen --from 1 --to 3`: matches all 4 gen-1 rows without mutating DB!
        let dry_rot = run_keys_rotate_gen_reencrypt_encrypted(
            &enc_b2_g123,
            &context_pool,
            RotateGenReencryptOptions {
                from_gen: 1,
                to_gen: 3,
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

        // Real `rotate-gen --from 1 --to 3`: re-encrypts active + soft-archived gen-1 rows to fresh
        // `blob_id`s under gen 3, leaves healthy gen-2 row untouched, and preserves old gen-1 S3 objects!
        let rot_rep = run_keys_rotate_gen_reencrypt_encrypted(
            &enc_b2_g123,
            &context_pool,
            RotateGenReencryptOptions {
                from_gen: 1,
                to_gen: 3,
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
            sqlx::query_scalar("SELECT external_uri FROM vault.files WHERE id = $1")
                .bind(f_g1_active)
                .fetch_one(&context_pool)
                .await?;
        let uri_g1_arch_after: String =
            sqlx::query_scalar("SELECT external_uri FROM vault.files WHERE id = $1")
                .bind(f_g1_arch)
                .fetch_one(&context_pool)
                .await?;
        let uri_g2_after: String =
            sqlx::query_scalar("SELECT external_uri FROM vault.files WHERE id = $1")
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
                .get_raw_object(&b2_cli_g123.store.blob_object_key(old_g1_active_id))
                .is_some(),
            "rotate-gen must never delete superseded gen-1 S3 objects"
        );

        // Verify audit log recorded change_reason = 'keys-rotate-gen'.
        let audit_cnt: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM context.audit_log
         WHERE actor_app = 'myctx-cli' AND change_reason = 'keys-rotate-gen'",
        )
        .fetch_one(&context_pool)
        .await?;
        assert!(
            audit_cnt >= 3,
            "expected >= 3 audit rows with reason 'keys-rotate-gen', got {audit_cnt}"
        );

        // Re-run `rotate-gen --from 1 --to 3` idempotently -> 0 matched, 4 skipped_other_gen!
        let rot_idem = run_keys_rotate_gen_reencrypt_encrypted(
            &enc_b2_g123,
            &context_pool,
            RotateGenReencryptOptions {
                from_gen: 1,
                to_gen: 3,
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
        let b2_cli_g23 = Config::from_toml_for_encrypted_cli_with_env(
            &b2_toml_g23,
            &myb2_name,
            true,
            |v| match v {
                "MYCTX_STORE_MYB2_ACCESS_KEY_ID" => Some(b2_ak.to_string()),
                "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY" => Some(b2_sk.to_string()),
                "MYCTX_STORE_MYB2_IDENTITIES" => Some(id_srv_str.clone()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let (b2_g23_store_cfg, b2_g23_creds) = b2_cli_g23.target.clone().into_s3(&myb2_name)?;
        let s3_b2_g23 = S3EncryptedBlobStore::open(
            myb2_name.clone(),
            b2_g23_store_cfg,
            &b2_cli_g23.files,
            &b2_g23_creds,
            &id_srv_secret,
        )
        .await?;
        let enc_b2_g23 = EncryptedStore::S3(Arc::new(s3_b2_g23.clone()));
        let verify_post_b = run_verify_blobs_encrypted(
            &enc_b2_g23,
            &context_pool,
            VerifyBlobsOptions {
                sample: None,
                headers_only: false,
                forbid_gen: Some(1),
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
        let rec_id_file = rec_dir.join("recovery.key");
        fs::write(&rec_id_file, &id_rec_str)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&rec_id_file, fs::Permissions::from_mode(0o600))?;
        }
        let rec_out = rec_dir.join("recovered-g3.pdf");
        let rec_info = run_recover_blob_from_store(
            &b2_cli_g23,
            &RecoverBlobFromStoreOptions {
                blob_id: g3_active_blob_id,
                output_path: rec_out.clone(),
                identity_override: Some(rec_id_file),
            },
        )
        .await?;
        assert_eq!(rec_info.store_id, b2_gen1.store_id);
        assert_eq!(rec_info.gen_id, 3);
        assert_eq!(rec_info.blob_id, g3_active_blob_id);
        assert_eq!(fs::read(&rec_out)?, g1_active_pt);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&rec_out)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "recover-blob --store output must be 0600");
        }
        // Refuses to overwrite existing output file!
        assert!(
            run_recover_blob_from_store(
                &b2_cli_g23,
                &RecoverBlobFromStoreOptions {
                    blob_id: g3_active_blob_id,
                    output_path: rec_out.clone(),
                    identity_override: None,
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
                "description": "Shared payload 1",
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
                "description": "Shared payload 2 (identical plaintext)",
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
                "description": "Archived local payload",
                "mime_type": "application/pdf",
                "content_base64": B64_STD.encode(arch_local_pt),
                "reason": "e2e migrate seed 3"
            }),
        )
        .await?;
    assert!(!is_err, "local upload 3 failed: {up_m_arch}");
    let f_loc_arch = Uuid::parse_str(up_m_arch["id"].as_str().context("missing id")?)?;
    sqlx::query("UPDATE vault.files SET archived_at = now() WHERE id = $1")
        .bind(f_loc_arch)
        .execute(&context_pool)
        .await?;

    // Build full 3-store config (`local`, `myb2`, `my_r2`) and open `StoreRegistry`.
    let r2_store = TestStore {
        name: "my_r2",
        mock: &mock_r2,
        prefix: "archive",
        id: r2_gen1.store_id,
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
    let mut store_secrets = HashMap::new();
    store_secrets.insert(
        myb2_name.clone(),
        StoreSecrets {
            s3: Some(test_s3_credentials(b2_ak, b2_sk)),
            identities: Some(id_srv_secret.clone()),
            identities_path: None,
        },
    );
    store_secrets.insert(
        myr2_name.clone(),
        StoreSecrets {
            s3: Some(test_s3_credentials(r2_ak, r2_sk)),
            identities: Some(id_srv_secret.clone()),
            identities_path: None,
        },
    );
    let full_cfg = build_full_config(env, "myb2", true, &stores_toml, store_secrets.clone())?;
    let registry = Arc::new(StoreRegistry::open_from_config(&full_cfg).await?);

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
    assert_eq!(dry_l2s.total_candidates, 3);
    assert_eq!(dry_l2s.migrated, 0);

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
    assert_eq!(rep_l2s.total_candidates, 3);
    assert_eq!(rep_l2s.migrated, 3);
    assert_eq!(rep_l2s.failed, 0);

    // Two rows with identical plaintext MUST receive distinct S3 `blob_id`s (zero cross-user dedup)!
    let uri_m1_b2: String =
        sqlx::query_scalar("SELECT external_uri FROM vault.files WHERE id = $1")
            .bind(f_loc_1)
            .fetch_one(&context_pool)
            .await?;
    let uri_m2_b2: String =
        sqlx::query_scalar("SELECT external_uri FROM vault.files WHERE id = $1")
            .bind(f_loc_2)
            .fetch_one(&context_pool)
            .await?;
    let uri_arch_b2: String =
        sqlx::query_scalar("SELECT external_uri FROM vault.files WHERE id = $1")
            .bind(f_loc_arch)
            .fetch_one(&context_pool)
            .await?;
    assert!(uri_m1_b2.starts_with("store:myb2/v1/"));
    assert!(uri_m2_b2.starts_with("store:myb2/v1/"));
    assert!(uri_arch_b2.starts_with("store:myb2/v1/"));
    assert_ne!(
        uri_m1_b2, uri_m2_b2,
        "identical plaintexts must NEVER share an S3 blob_id across rows"
    );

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
    assert_eq!(rep_s2s.total_candidates, 8); // 5 from Playbook B + 3 from local -> myb2
    assert_eq!(rep_s2s.migrated, 8);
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
            .get_raw_object(&s3_b2_g23.store_config().blob_object_key(m1_b2_id))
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
    insert_vault_file_owner(
        &context_pool,
        f_b2_extra,
        document_migrate_1,
        "b2-extra-1.pdf",
        "application/pdf",
        VaultBlob::from(&put_b2_extra),
        false,
    )
    .await?;

    let mut all_store_reports = Vec::new();
    for (sname, enc_store) in registry.encrypted_stores() {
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
    assert_eq!(all_store_reports[0].verified, 8);
    assert_eq!(all_store_reports[1].store_name, "myb2");
    assert_eq!(all_store_reports[1].verified, 1);

    // 2c. `myb2 -> local` with BOTH `uq_vault_files_document_uri` preflight failure cases:
    //   Case 1: duplicate active `(document_id, checksum)` inside `myb2` source set (`f_b2_extra` + `f_b2_dup`)
    let put_b2_dup = s3_b2_g23
        .put(Box::pin(Cursor::new(b2_extra_pt.clone())), 1024 * 1024)
        .await?;
    let f_b2_dup = Uuid::now_v7();
    insert_vault_file_owner(
        &context_pool,
        f_b2_dup,
        document_migrate_1,
        "b2-extra-dup.pdf",
        "application/pdf",
        VaultBlob::from(&put_b2_dup),
        false,
    )
    .await?;

    //   Case 2: active `myb2` row colliding with an ALREADY-EXISTING active `local` row on `document_migrate_2`
    let collide_pt = b"%PDF-1.7\nExisting active local collision payload\n%%EOF".to_vec();
    let (_, local_store) = registry.local_store().context("missing local store")?;
    let local_existing_put = local_store
        .put(Box::pin(Cursor::new(collide_pt.clone())), 1024 * 1024)
        .await?;
    let f_existing_local = Uuid::now_v7();
    insert_vault_file_owner(
        &context_pool,
        f_existing_local,
        document_migrate_2,
        "existing-local.pdf",
        "application/pdf",
        VaultBlob::from(&local_existing_put),
        false,
    )
    .await?;

    let put_b2_collide = s3_b2_g23
        .put(Box::pin(Cursor::new(collide_pt.clone())), 1024 * 1024)
        .await?;
    let f_b2_collide = Uuid::now_v7();
    insert_vault_file_owner(
        &context_pool,
        f_b2_collide,
        document_migrate_2,
        "b2-colliding.pdf",
        "application/pdf",
        VaultBlob::from(&put_b2_collide),
        false,
    )
    .await?;

    // Preflight MUST fail closed reporting BOTH conflicts without modifying any row!
    let preflight_err = run_migrate_blobs(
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
    .await
    .err()
    .context("myb2 -> local must fail preflight on duplicate + existing-local collision")?;
    let preflight_msg = preflight_err.to_string();
    assert!(
        preflight_msg.contains(&f_b2_extra.to_string())
            && preflight_msg.contains(&f_b2_dup.to_string()),
        "preflight diagnostic must list duplicate active source file_ids: {preflight_msg}"
    );
    assert!(
        preflight_msg.contains(&f_b2_collide.to_string())
            && preflight_msg.contains(&f_existing_local.to_string()),
        "preflight diagnostic must list existing active local collision file_ids: {preflight_msg}"
    );

    // Archive both conflicting source rows, then re-run `myb2 -> local --verify` -> succeeds!
    sqlx::query("UPDATE vault.files SET archived_at = now() WHERE id = ANY($1)")
        .bind(vec![f_b2_dup, f_b2_collide])
        .execute(&context_pool)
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
    assert_eq!(rep_s2l.total_candidates, 3);
    assert_eq!(rep_s2l.migrated, 3);
    assert_eq!(rep_s2l.failed, 0);

    // Read migrated `f_b2_extra` back cleanly from `LocalPlaintextBlobStore` via `StoreRegistry`!
    let migrated_local_uri: String =
        sqlx::query_scalar("SELECT external_uri FROM vault.files WHERE id = $1")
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
            Some(&sha256_hex(&b2_extra_pt)),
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
        let gc_boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &gc_boot_toml,
            &gc_name,
            |v| match v {
                "MYCTX_STORE_MY_GC_ACCESS_KEY_ID" => Some(gc_ak.to_string()),
                "MYCTX_STORE_MY_GC_SECRET_ACCESS_KEY" => Some(gc_sk.to_string()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let gc_gen1 = run_keys_init_encrypted(&gc_boot, Some(&parsed_srv), false).await?;
        let gc_store_block = TestStore {
            name: "my_gc",
            mock: &mock_gc,
            prefix: "gcprod",
            id: gc_gen1.store_id,
        }
        .toml(1, 2, &[(1, gc_gen1.commitment.to_string())], &[&pub_srv]);
        let mut gc_secrets_with_id = HashMap::new();
        gc_secrets_with_id.insert(
            gc_name.clone(),
            StoreSecrets {
                s3: Some(test_s3_credentials(gc_ak, gc_sk)),
                identities: Some(id_srv_secret.clone()),
                identities_path: None,
            },
        );
        let gc_cfg_writer =
            build_full_config(env, "my_gc", false, &gc_store_block, gc_secrets_with_id)?;
        let gc_reg = StoreRegistry::open_from_config(&gc_cfg_writer).await?;
        let gc_s3 = gc_reg.s3_store(&gc_name).context("missing my_gc store")?;
        let gc_kek = *gc_s3.key_runtime().gen_kek(1).context("missing gc kek")?;

        // Upload 6 distinct blobs to `my_gc`:
        // 1. Active `vault.files` row
        let put_gc_active = gc_s3
            .put(
                Box::pin(Cursor::new(b"gc-active-file".to_vec())),
                1024 * 1024,
            )
            .await?;
        insert_vault_file_owner(
            &context_pool,
            Uuid::now_v7(),
            document_gc,
            "gc-active.bin",
            "application/octet-stream",
            VaultBlob::from(&put_gc_active),
            false,
        )
        .await?;

        // 2. Soft-archived `vault.files` row
        let put_gc_arch = gc_s3
            .put(
                Box::pin(Cursor::new(b"gc-archived-file".to_vec())),
                1024 * 1024,
            )
            .await?;
        insert_vault_file_owner(
            &context_pool,
            Uuid::now_v7(),
            document_gc,
            "gc-archived.bin",
            "application/octet-stream",
            VaultBlob::from(&put_gc_arch),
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
        let gc_open_key = gc_s3.store_config().blob_object_key(gc_open_blob_id);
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
                gen_id: 1,
                gen_kek: &gc_kek,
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
        let gc_comm_key = gc_s3.store_config().blob_object_key(gc_comm_blob_id);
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
                gen_id: 1,
                gen_kek: &gc_kek,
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
            let u_key = gc_s3.store_config().blob_object_key(u_blob_id);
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
                    gen_id: 1,
                    gen_kek: &gc_kek,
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
        let gc_fresh_key = gc_s3.store_config().blob_object_key(gc_fresh_id);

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
        let gc_expired_key = gc_s3.store_config().blob_object_key(gc_expired_id);
        let now = SystemTime::now();
        // Backdate every referenced object too to prove references (not mtime) protect them!
        [
            gc_s3
                .store_config()
                .blob_object_key(match put_gc_active.blob_ref {
                    BlobRef::StoreV1 { blob_id, .. } => blob_id,
                    BlobRef::LocalSha256(_) => anyhow::bail!("expected StoreV1"),
                }),
            gc_s3
                .store_config()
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

        // 3a. Fail-closed on unconfigured store name in `vault.files`:
        //     `gc_only_toml` omits `my_r2` (which has live rows in `vault.files` from Scenario 2),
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
        let gc_missing_store_cfg = Config::from_toml_for_blobs_cli_with_env(
            &gc_only_toml,
            &env.context_url,
            false,
            Some(&gc_name),
            |v| match v {
                "MYCTX_STORE_MY_GC_ACCESS_KEY_ID" => Some(gc_ak.to_string()),
                "MYCTX_STORE_MY_GC_SECRET_ACCESS_KEY" => Some(gc_sk.to_string()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let uncfg_err = run_gc_blobs_with_options(
            &gc_missing_store_cfg,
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
        .context(
            "gc-blobs must fail closed when vault.files references an unconfigured S3 store",
        )?;
        assert!(
            uncfg_err.to_string().contains("not configured"),
            "expected unconfigured store error, got: {uncfg_err:#}"
        );
        assert!(mock_gc.get_raw_object(&gc_expired_key).is_some());

        // 3b. Build a truly identity-FREE Config with ALL stores declared (`myb2`, `my_r2`, `my_gc`)
        //     AND deliberately point `*_IDENTITIES_FILE` at a nonexistent/unreadable path ->
        //     proves `load_for_blobs_cli(..., false, Some(&gc_name))` NEVER opens age identity files
        //     or non-target store credential files!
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
"#,
            rauthy = env.rauthy.addr,
        );
        let gc_identity_free_cfg = Config::from_toml_for_blobs_cli_with_env(
            &gc_full_cli_toml,
            &env.context_url,
            false,
            Some(&gc_name),
            |v| match v {
                "MYCTX_STORE_MY_GC_ACCESS_KEY_ID" => Some(gc_ak.to_string()),
                "MYCTX_STORE_MY_GC_SECRET_ACCESS_KEY" => Some(gc_sk.to_string()),
                "MYCTX_STORE_MY_GC_IDENTITIES_FILE" => {
                    Some("/nonexistent/unreadable-by-gc.key".to_string())
                }
                "MYCTX_BLOBS_IDENTITIES_FILE" => {
                    Some("/nonexistent/shared-unreadable.key".to_string())
                }
                _ => None,
            },
            |p| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("GC must never read file {p}"),
                ))
            },
        )?;
        assert!(
            gc_identity_free_cfg
                .secrets
                .store_identities(&gc_name)
                .is_none(),
            "GC config must operate with zero age private identities"
        );

        // 3c. Verify running GC as proxy role `myctx_mcp` fails closed!
        let proxy_err = run_gc_blobs_with_options(
            &gc_identity_free_cfg,
            &env.proxy_url,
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
        .context("gc-blobs as myctx_mcp MUST fail closed")?;
        assert!(proxy_err.to_string().contains("context"));

        // 3d. Verify short grace period without `allow_short_grace = true` fails closed!
        let short_grace_err = run_gc_blobs_with_options(
            &gc_identity_free_cfg,
            &env.context_url,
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
                gen_id: 1,
                gen_kek: &gc_kek,
                total_size_bytes: 6 * 1024 * 1024,
                status: "open",
                computed_sha256: None,
            },
        )
        .await?;
        let mismatch_err = run_gc_blobs_with_options(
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
        .context("gc-blobs must fail closed on mismatched store_id in mcp.blob_uploads")?;
        assert!(
            mismatch_err
                .to_string()
                .contains("does not match configured store_id")
        );
        assert!(mock_gc.get_raw_object(&gc_expired_key).is_some());
        sqlx::query("DELETE FROM mcp.blob_uploads WHERE id = $1")
            .bind(bad_store_id_upload)
            .execute(&context_pool)
            .await?;

        // 3f. Verify malformed `store:my_gc/v1/not-a-uuid` URI in `vault.files` fails closed!
        let bad_uri_file = Uuid::now_v7();
        insert_vault_file_owner(
            &context_pool,
            bad_uri_file,
            document_gc,
            "malformed-uri.bin",
            "application/octet-stream",
            VaultBlob {
                uri: "store:my_gc/v1/not-a-uuid".into(),
                size_bytes: 10,
                checksum: "",
            },
            false,
        )
        .await?;
        let bad_uri_err = run_gc_blobs_with_options(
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
        .context("gc-blobs must fail closed on malformed store:* URI in vault.files")?;
        assert!(bad_uri_err.to_string().contains("invalid or unparseable"));
        assert!(mock_gc.get_raw_object(&gc_expired_key).is_some());
        sqlx::query("DELETE FROM vault.files WHERE id = $1")
            .bind(bad_uri_file)
            .execute(&context_pool)
            .await?;

        // Dry-run GC: deletes nothing and reports exact counts (9 total: 7 referenced, 1 fresh, 1 expired).
        let gc_dry = run_gc_blobs_with_options(
            &gc_identity_free_cfg,
            &env.context_url,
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
            &env.context_url,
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
            &env.context_url,
            GcBlobsOptions {
                store: Some(gc_name),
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
        Ok::<_, anyhow::Error>(())
    })
    .await?;

    context_pool.close().await;
    Ok(())
}
