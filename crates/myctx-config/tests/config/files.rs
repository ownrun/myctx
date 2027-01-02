use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_age_keys::ClassicalKeys;
use myctx_blobs::options::{RecipientPolicy, S3SseMode};
use myctx_config::{Config, RuntimeSecrets, StoreConfig};
use myctx_types::{StoreId, StoreName};
use rstest::rstest;

use crate::fixtures::{
    base_toml, local_enc_store_block, refused_without_the_secret, s3_store_block,
    store_test_secrets, test_config, wrap_files_toml,
};

#[rstest]
#[case("\"us-west-004\"", "files.stores.myb2.region: ")]
#[case("\"bkt\"", "files.stores.myb2.bucket: ")]
#[case("\"prod\"", "files.stores.myb2.prefix: ")]
#[case(
    "\"https://s3.example.com\"",
    "files.stores.myb2.endpoint: must be an address"
)]
fn a_secret_in_the_wrong_setting_of_a_store_is_not_shown(
    #[case] from: &str,
    #[case] reason: &str,
) -> Result<()> {
    refused_without_the_secret(s3_store_changed(from, "\"DEMO7341://a?b\""), reason)
}

#[test]
fn s3_encryption_rejects_mixed_recipients_legacy_writer_and_bad_generations() -> anyhow::Result<()>
{
    let pq = myctx_test_basics::test_pq_age_recipient(7)?;
    let classical = myctx_test_basics::test_classical_age_recipient(9)?;
    let sid = StoreId::now_v7().to_string();
    let commitment = "0123456789abcdef".repeat(4);

    let wrap = |files_body: &str| base_toml(files_body);

    // 1. Mixed classical + PQ recipients forbidden even under legacy-read-only
    let mixed = wrap(&format!(
        r#"
[files]
default_store = "local"
[files.stores.local]
type = "local"
blob_dir = "/tmp/local"
[files.stores.myb2]
type = "s3"
access_key_id = "AKIAEXAMPLE"
secret_access_key = "SECRETEXAMPLE"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "legacy-read-only"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{pq}", "{classical}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&mixed, store_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("must not mix"))
    );

    // 2. Classical recipient forbidden under pq-required
    let classical_under_pq = wrap(&format!(
        r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
access_key_id = "AKIAEXAMPLE"
secret_access_key = "SECRETEXAMPLE"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{classical}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&classical_under_pq, store_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("pq-required"))
    );

    // 3. legacy-read-only rejected as default_store, allowed as non-default read-only store
    let legacy_as_writer = wrap(&format!(
        r#"
[files]
default_store = "old_s3"
[files.stores.old_s3]
type = "s3"
access_key_id = "AKIAEXAMPLE"
secret_access_key = "SECRETEXAMPLE"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.old_s3.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "legacy-read-only"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{classical}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&legacy_as_writer, store_test_secrets(&["old_s3"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("legacy-read-only"))
    );

    let legacy_as_reader = wrap(&format!(
        r#"
[files]
default_store = "local"
[files.stores.local]
type = "local"
blob_dir = "/tmp/local"
[files.stores.old_s3]
type = "s3"
access_key_id = "AKIAEXAMPLE"
secret_access_key = "SECRETEXAMPLE"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.old_s3.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "legacy-read-only"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{classical}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&legacy_as_reader, store_test_secrets(&["old_s3"])?).is_ok()
    );

    // 4. active_gen not in generations
    let missing_active = wrap(&format!(
        r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
access_key_id = "AKIAEXAMPLE"
secret_access_key = "SECRETEXAMPLE"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
active_gen = 2
min_next_gen = 3
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{pq}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&missing_active, store_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("active_gen (2) is not present"))
    );

    // 5. min_next_gen <= max(generations.id)
    let bad_hwm = wrap(&format!(
        r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
access_key_id = "AKIAEXAMPLE"
secret_access_key = "SECRETEXAMPLE"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
active_gen = 2
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
  {{ id = 2, commitment = "{commitment}" }},
]
recipients = ["{pq}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&bad_hwm, store_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("min_next_gen (2)"))
    );

    // 6. Insecure http:// endpoint rejected without allow_insecure_http = true
    let insecure = wrap(&format!(
        r#"
[files]
default_store = "myb2"
{}
"#,
        s3_store_block("myb2", "http://minio.local:9000", "bkt", "prod", &sid, &pq)
    ));
    assert!(
        Config::from_toml_and_secrets(&insecure, store_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("allow_insecure_http"))
    );

    let allowed = insecure.replace(
        "path_style = true",
        "path_style = true\nallow_insecure_http = true",
    );
    Config::from_toml_and_secrets(&allowed, store_test_secrets(&["myb2"])?)?;

    // 7. Duplicate generation IDs rejected
    let dup_gen = wrap(&format!(
        r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
access_key_id = "AKIAEXAMPLE"
secret_access_key = "SECRETEXAMPLE"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
  {{ id = 1, commitment = "{commitment}" }},
]
recipients = ["{pq}"]
"#
    ));
    assert!(
        Config::from_toml_and_secrets(&dup_gen, store_test_secrets(&["myb2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("duplicate generation id"))
    );
    Ok(())
}

#[rstest]
#[case::same_prefix_canonical_endpoint(
    "https://S3.Example.com:443/",
    "bkt",
    "prod",
    "https://s3.example.com",
    "bkt",
    "/prod/",
    false
)]
#[case::empty_prefix_overlaps_non_empty(
    "https://s3.example.com",
    "bkt",
    "",
    "https://s3.example.com",
    "bkt",
    "prod",
    false
)]
#[case::segment_ancestor_overlaps(
    "https://s3.example.com",
    "bkt",
    "prod",
    "https://s3.example.com",
    "bkt",
    "prod/v2",
    false
)]
#[case::sibling_prefix_allowed(
    "https://s3.example.com",
    "bkt",
    "prod",
    "https://s3.example.com",
    "bkt",
    "prod2",
    true
)]
#[case::different_bucket_allowed(
    "https://s3.example.com",
    "bkt-a",
    "prod",
    "https://s3.example.com",
    "bkt-b",
    "prod",
    true
)]
fn physical_namespace_overlap_cases(
    #[case] ep_a: &str,
    #[case] bkt_a: &str,
    #[case] pfx_a: &str,
    #[case] ep_b: &str,
    #[case] bkt_b: &str,
    #[case] pfx_b: &str,
    #[case] allowed: bool,
) -> anyhow::Result<()> {
    let pq = myctx_test_basics::test_pq_age_recipient(11)?;
    let id_a = StoreId::now_v7().to_string();
    let id_b = StoreId::now_v7().to_string();
    let toml = base_toml(&format!(
        r#"
[files]
default_store = "store_a"
{}
{}
"#,
        s3_store_block("store_a", ep_a, bkt_a, pfx_a, &id_a, &pq),
        s3_store_block("store_b", ep_b, bkt_b, pfx_b, &id_b, &pq),
    ));
    let res = Config::from_toml_and_secrets(&toml, store_test_secrets(&["store_a", "store_b"])?);
    assert_eq!(res.is_ok(), allowed, "unexpected result: {res:?}");
    if let Err(error) = res {
        let shown = format!("{error:#}");
        assert!(
            !shown.contains("example.com") && !shown.contains("bkt"),
            "{shown}"
        );
    }
    Ok(())
}

#[test]
fn a_store_defaults_to_pq_recipients_without_s3_encryption_headers() -> Result<()> {
    let config = s3_store_changed("recipient_policy = \"pq-required\"", "")?;
    let store = config
        .files
        .s3_store(&StoreName::try_new("myb2")?)
        .context("no store")?;
    assert_eq!(
        store.encryption.recipient_policy,
        RecipientPolicy::PqRequired
    );
    assert_eq!(store.sse, S3SseMode::None);
    Ok(())
}

#[test]
fn the_login_of_an_s3_store_is_read_and_not_shown() -> Result<()> {
    let config = s3_store_changed(
        "secret_access_key = \"SECRETEXAMPLE\"",
        "secret_access_key = \"DEMO-secret\"\nsession_token = \"DEMO-session\"",
    )?;
    let store = config.files.s3_store(&StoreName::try_new("myb2")?);
    let login = &store.context("no store")?.credentials;
    assert_eq!(login.access_key_id.as_ref().expose(), "AKIAEXAMPLE");
    assert_eq!(login.secret_access_key.as_ref().expose(), "DEMO-secret");
    let session = login.session_token.as_ref().context("no session")?;
    assert_eq!(session.as_ref().expose(), "DEMO-session");
    let shown = format!("{config:?}");
    assert!(!shown.contains("DEMO") && !shown.contains("AKIAEXAMPLE"));
    Ok(())
}

#[rstest]
#[case::no_id(
    "access_key_id = \"AKIAEXAMPLE\"",
    "",
    "files.stores.myb2.access_key_id is missing"
)]
#[case::no_secret(
    "secret_access_key = \"SECRETEXAMPLE\"",
    "",
    "files.stores.myb2.secret_access_key is missing"
)]
#[case::number(
    "\"SECRETEXAMPLE\"",
    "7341",
    "invalid files.stores.myb2.secret_access_key: must be a text in quotes"
)]
#[case::white_space(
    "\"SECRETEXAMPLE\"",
    "\"DEMO-secret \"",
    "invalid files.stores.myb2.secret_access_key: it has white space at the start or the end"
)]
#[case::empty_session(
    "access_key_id",
    "session_token = \"\"\naccess_key_id",
    "invalid files.stores.myb2.session_token: it is empty"
)]
fn a_wrong_s3_login_is_refused(
    #[case] from: &str,
    #[case] to: &str,
    #[case] reason: &str,
) -> Result<()> {
    let error = s3_store_changed(from, to)
        .err()
        .context("it was accepted")?;
    let shown = format!("{error:#}");
    assert!(shown.contains(reason), "{shown}");
    assert!(
        !shown.contains("DEMO") && !shown.contains("7341"),
        "{shown}"
    );
    Ok(())
}

#[test]
fn multipart_phase2_config_defaults_helpers_and_validation() -> anyhow::Result<()> {
    let base = |files_extra: &str| {
        base_toml(&format!(
            r#"
[files]
blob_dir = "/tmp/lc-blobs"
{files_extra}
"#
        ))
    };

    // Defaults and byte-limit helpers at K = 64
    let default_cfg = Config::from_toml_and_secrets(&base(""), RuntimeSecrets::default())?;
    assert_eq!(
        default_cfg.files.multipart_session_ttl.into_inner(),
        Duration::from_secs(86_400)
    );
    assert!(!default_cfg.files.multipart_strict_mime_allowlist);
    assert_eq!(
        default_cfg.files.max_proxied_chunks_per_part.into_inner(),
        64
    );

    // Explicit valid boundary overrides
    let custom_cfg = Config::from_toml_and_secrets(
        &base(
            "multipart_session_ttl = \"60s\"\nmultipart_strict_mime_allowlist = true\nmultipart_chunks_per_part = 5\nmax_proxied_chunks_per_part = 5119\n",
        ),
        RuntimeSecrets::default(),
    )?;
    assert_eq!(
        custom_cfg.files.multipart_session_ttl.into_inner(),
        Duration::from_secs(60)
    );
    assert!(custom_cfg.files.multipart_strict_mime_allowlist);
    assert_eq!(
        custom_cfg.files.max_proxied_chunks_per_part.into_inner(),
        5119
    );

    // Reject out-of-range TTL and chunk bounds
    [
        "multipart_session_ttl = \"59s\"\n",
        "multipart_session_ttl = \"7d 1s\"\n",
        "multipart_chunks_per_part = 5\nmax_proxied_chunks_per_part = 4\n",
        "max_proxied_chunks_per_part = 5120\n",
        "multipart_chunks_per_part = 32\nmax_proxied_chunks_per_part = 16\n",
    ]
    .into_iter()
    .for_each(|bad| {
        assert!(
            Config::from_toml_and_secrets(&base(bad), RuntimeSecrets::default()).is_err(),
            "expected config error for: {bad:?}"
        );
    });

    // Reject max_proxied_chunks_per_part exceeding S3 store provider_max_chunks_per_part (R2 = 5114)
    let pq = myctx_test_basics::test_pq_age_recipient(42)?;
    let sid = StoreId::now_v7().to_string();
    let over_r2 = base_toml(&format!(
        r#"
[files]
default_store = "my_r2"
max_proxied_chunks_per_part = 5115
{}
"#,
        s3_store_block(
            "my_r2",
            "https://acct.r2.cloudflarestorage.com",
            "bkt",
            "prod",
            &sid,
            &pq
        )
    ));
    assert!(
        Config::from_toml_and_secrets(&over_r2, store_test_secrets(&["my_r2"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("provider ceiling"))
    );

    Ok(())
}

#[test]
fn local_encrypted_store_parses_capabilities_and_multiplicity() -> anyhow::Result<()> {
    let pq1 = myctx_test_basics::test_pq_age_recipient(51)?;
    let pq2 = myctx_test_basics::test_pq_age_recipient(52)?;
    let classical = myctx_test_basics::test_classical_age_recipient(53)?;
    let id1 = StoreId::now_v7().to_string();
    let id2 = StoreId::now_v7().to_string();
    let id3 = StoreId::now_v7().to_string();
    let id4 = StoreId::now_v7().to_string();

    // 1. Fresh deployment naming its single LocalEncrypted store "local" with omitted default_store
    let fresh_local_enc = format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://id.example.com"
client_id = "lc"
{}
"#,
        local_enc_store_block(
            "local",
            "/var/lib/myctx/blobs-enc",
            &id1,
            &pq1,
            "pq-required"
        )
    );
    let fresh_cfg =
        Config::from_toml_and_secrets(&fresh_local_enc, store_test_secrets(&["local"])?)?;
    assert_eq!(fresh_cfg.files.default_store.as_str(), "local");
    let local_name = StoreName::try_new("local")?;
    let default_store_cfg = fresh_cfg
        .files
        .stores
        .get(&fresh_cfg.files.default_store)
        .context("default store")?;
    assert!(matches!(
        default_store_cfg,
        StoreConfig::LocalEncrypted(local) if local.blob_dir == Path::new("/var/lib/myctx/blobs-enc")
    ));
    assert!(default_store_cfg.encryption().is_some());
    assert!(!default_store_cfg.is_plaintext());
    assert!(default_store_cfg.encryption().is_some());
    assert!(default_store_cfg.is_writable());
    assert!(fresh_cfg.files.s3_store(&local_name).is_none());
    assert_eq!(
        fresh_cfg.files.encrypted_stores(),
        std::collections::BTreeMap::from([(local_name, ClassicalKeys::Refused)])
    );

    // 2. Mixed deployment: 1 LocalPlaintext + 2 LocalEncrypted (1 writable + 1 legacy-read-only) + 1 S3Encrypted
    let mixed_toml = format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://id.example.com"
client_id = "lc"

[files]
default_store = "enc_a"

[files.stores.local]
type = "local"
blob_dir = "/tmp/lc-mixed-cas"
{}
{}
{}
"#,
        local_enc_store_block("enc_a", "/tmp/lc-mixed-enc-a", &id1, &pq1, "pq-required"),
        local_enc_store_block(
            "enc_ro",
            "/tmp/lc-mixed-enc-ro",
            &id2,
            &classical,
            "legacy-read-only"
        ),
        s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id3, &pq2),
    );
    let secrets = store_test_secrets(&["enc_a", "enc_ro", "myb2"])?;
    let cfg = Config::from_toml_and_secrets(&mixed_toml, secrets)?;
    assert_eq!(cfg.files.stores.len(), 4);

    let local_plaintext = cfg
        .files
        .store(&StoreName::try_new("local")?)
        .context("local")?;
    assert!(local_plaintext.is_plaintext());
    assert!(!local_plaintext.encryption().is_some());
    assert!(local_plaintext.is_writable());
    assert!(local_plaintext.encryption().is_none());

    let enc_ro = cfg
        .files
        .store(&StoreName::try_new("enc_ro")?)
        .context("enc_ro")?;
    assert!(!enc_ro.is_plaintext());
    assert!(enc_ro.encryption().is_some());
    assert!(!enc_ro.is_writable());

    let s3 = cfg
        .files
        .store(&StoreName::try_new("myb2")?)
        .context("myb2")?;
    assert!(!s3.is_plaintext());
    assert!(s3.encryption().is_some());
    assert!(s3.is_writable());

    let local_list: Vec<(&str, &Path, bool)> = cfg
        .files
        .local_stores()
        .map(|(n, p, enc)| (n.as_str(), p, enc))
        .collect();
    assert_eq!(
        local_list,
        vec![
            ("enc_a", Path::new("/tmp/lc-mixed-enc-a"), true),
            ("enc_ro", Path::new("/tmp/lc-mixed-enc-ro"), true),
            ("local", Path::new("/tmp/lc-mixed-cas"), false),
        ]
    );
    let encrypted = cfg.files.encrypted_stores();
    let encrypted: Vec<_> = encrypted
        .iter()
        .map(|(name, keys)| (name.as_str(), *keys))
        .collect();
    assert_eq!(
        encrypted,
        [
            ("enc_a", ClassicalKeys::Refused),
            ("enc_ro", ClassicalKeys::Allowed),
            ("myb2", ClassicalKeys::Refused),
        ]
    );
    assert_eq!(
        cfg.files
            .stores
            .values()
            .filter(|store| matches!(store, StoreConfig::S3Encrypted(_)))
            .count(),
        1
    );

    // 3. Reject legacy-read-only LocalEncrypted as default_store
    let ro_default = format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://id.example.com"
client_id = "lc"
[files]
default_store = "enc_ro"
{}
"#,
        local_enc_store_block(
            "enc_ro",
            "/tmp/lc-ro-default",
            &id4,
            &classical,
            "legacy-read-only"
        )
    );
    assert!(
        Config::from_toml_and_secrets(&ro_default, store_test_secrets(&["enc_ro"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("legacy-read-only"))
    );

    Ok(())
}

fn local_enc_toml(
    store_name: &str,
    blob_dir: &str,
    sid: &str,
    recipient: &str,
    policy: &str,
) -> String {
    wrap_files_toml(&format!(
        "[files]\ndefault_store = \"{store_name}\"\n{}",
        local_enc_store_block(store_name, blob_dir, sid, recipient, policy)
    ))
}

#[test]
fn local_encrypted_rejects_mode_none_relative_path_and_max_blob_overflow() -> anyhow::Result<()> {
    let pq = myctx_test_basics::test_pq_age_recipient(61)?;
    let sid = StoreId::now_v7().to_string();
    let commitment = "0123456789abcdef".repeat(4);

    let cases: [(&str, String, RuntimeSecrets, Option<&str>); 6] = [
        (
            "encryption.mode = none",
            wrap_files_toml(&format!(
                "[files]\ndefault_store = \"local_enc\"\n\
                 [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-mode-none\"\n\
                 [files.stores.local_enc.encryption]\nmode = \"none\"\nrecipients = [\"{pq}\"]"
            )),
            store_test_secrets(&["local_enc"])?,
            None,
        ),
        (
            "missing encryption.mode",
            wrap_files_toml(&format!(
                "[files]\ndefault_store = \"local_enc\"\n\
                 [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-no-mode\"\n\
                 [files.stores.local_enc.encryption]\nstore_id = \"{sid}\"\nactive_gen = 1\n\
                 min_next_gen = 2\ngenerations = [{{ id = 1, commitment = \"{commitment}\" }}]\n\
                 recipients = [\"{pq}\"]"
            )),
            store_test_secrets(&["local_enc"])?,
            None,
        ),
        (
            "relative blob_dir",
            local_enc_toml("local_enc", "relative/blobs-enc", &sid, &pq, "pq-required"),
            store_test_secrets(&["local_enc"])?,
            Some("absolute path"),
        ),
        (
            "missing blob_dir",
            wrap_files_toml(&format!(
                "[files]\ndefault_store = \"local_enc\"\n\
                 [files.stores.local_enc]\ntype = \"local\"\n\
                 [files.stores.local_enc.encryption]\nmode = \"encrypted\"\nstore_id = \"{sid}\"\n\
                 active_gen = 1\nmin_next_gen = 2\n\
                 generations = [{{ id = 1, commitment = \"{commitment}\" }}]\n\
                 recipients = [\"{pq}\"]"
            )),
            store_test_secrets(&["local_enc"])?,
            Some("blob_dir is required"),
        ),
        (
            "max_blob_bytes LCB2 overflow",
            wrap_files_toml(&format!(
                "[files]\ndefault_store = \"local_enc\"\nmax_blob_bytes = 9223372036854775807\n{}",
                local_enc_store_block("local_enc", "/tmp/lc-overflow", &sid, &pq, "pq-required")
            )),
            store_test_secrets(&["local_enc"])?,
            Some("at most 4503599626321920 for an encrypted store, not 9223372036854775807"),
        ),
        (
            "missing age identities in strict mode",
            local_enc_toml("local_enc", "/tmp/lc-missing-id", &sid, &pq, "pq-required"),
            RuntimeSecrets::default(),
            Some("encryption.store_key"),
        ),
    ];

    cases
        .into_iter()
        .try_for_each(|(label, toml, secrets, expected_substr)| {
            let err = Config::from_toml_and_secrets(&toml, secrets)
                .err()
                .with_context(|| format!("expected rejection for {label}"))?;
            if let Some(substr) = expected_substr {
                assert!(
                    err.to_string().contains(substr),
                    "case {label}: expected {substr:?} in {err}"
                );
            }
            anyhow::Ok(())
        })?;

    Ok(())
}

#[rstest]
#[case::bucket_of_a_folder(
    "local",
    "bucket = 'demo'",
    "files.stores.one.bucket is only for a store with type = \"s3\""
)]
#[case::folder_of_s3(
    "s3",
    "blob_dir = '/demo'",
    "files.stores.one.blob_dir is only for a store with type = \"local\""
)]
#[case::no_endpoint("s3", "", "files.stores.one.endpoint is missing")]
fn a_store_has_the_settings_of_its_kind(
    #[case] kind: &str,
    #[case] setting: &str,
    #[case] reason: &str,
) -> Result<()> {
    let store = format!("[files.stores.one]\ntype = '{kind}'\n{setting}");
    refused_without_the_secret(test_config("", &store, RuntimeSecrets::default()), reason)
}

#[test]
fn the_id_and_the_folder_of_an_encrypted_store_are_not_shown() -> Result<()> {
    let recipient = myctx_test_basics::test_pq_age_recipient(42)?;
    let load = |folder: &str, id: &str| {
        let store = local_enc_store_block("local_enc", folder, id, &recipient, "pq-required");
        test_config("", &store, RuntimeSecrets::default())
    };
    let id = StoreId::now_v7().to_string();
    let wrong_id = load("/tmp/demo", "DEMO");
    refused_without_the_secret(wrong_id, "files.stores.local_enc.encryption.store_id: ")?;
    let folder = "files.stores.local_enc.blob_dir must be an absolute path";
    refused_without_the_secret(load("DEMO", &id), folder)
}

#[rstest]
#[case("upload_cutoff_bytes", &["1", "16777216"], &[("0", "must be between 1 and 16777216, not 0."), ("16777217", "must be between 1 and 16777216, not 16777217.")])]
#[case("chunks_per_part", &["5", "64"], &[("4", "must be between 5 and 5119, not 4."), ("5120", "must be between 5 and 5119, not 5120.")])]
#[case("request_timeout", &["'1ns'"], &[("'0m'", "must be more than 0, not 0s.")])]
#[case("connect_timeout", &["'1ns'"], &[("'0m'", "must be more than 0, not 0s.")])]
fn a_setting_of_a_store_has_a_limit(
    #[case] setting: &str,
    #[case] accepted: &[&str],
    #[case] refused: &[(&str, &str)],
) -> Result<()> {
    accepted
        .iter()
        .try_for_each(|value| s3_store_with(&format!("{setting} = {value}")).map(drop))?;
    refused.iter().try_for_each(|(value, text)| {
        let refused = s3_store_with(&format!("{setting} = {value}")).err();
        let error = format!("{:?}", refused.context("accepted")?);
        assert!(
            error.contains(&format!("files.stores.myb2.{setting}: ")),
            "{error}"
        );
        assert!(error.contains(text), "{error}");
        Ok(())
    })
}

#[rstest]
#[case("active_gen = 1", "active_gen = 0", "active_gen")]
#[case("id = 1", "id = 0", "generations[0].id")]
fn a_generation_is_not_0(
    #[case] from: &str,
    #[case] to: &str,
    #[case] setting: &str,
) -> Result<()> {
    let reason = format!("files.stores.myb2.encryption.{setting}: must be at least 1, not 0.");
    refused_without_the_secret(s3_store_changed(from, to), &reason)
}

#[test]
fn the_smallest_part_has_room_for_five_chunks() -> Result<()> {
    let load = |bytes: u64| {
        s3_store_with(&format!("provider_max_part_bytes = {bytes}")).map_err(|e| format!("{e:?}"))
    };
    // Five chunks fit, but the default of `max_proxied_chunks_per_part` does not.
    let error = load(5_243_240).err().context("accepted")?;
    assert!(error.contains("provider ceiling (5)"), "{error}");
    let error = load(5_243_239).err().context("accepted")?;
    assert!(
        error.contains("files.stores.myb2.provider_max_part_bytes: ")
            && error.contains("must be at least 5243240, not 5243239."),
        "{error}"
    );
    Ok(())
}

/// The settings with an S3 store that has these lines.
fn s3_store_with(lines: &str) -> Result<Config> {
    s3_store_changed("type = \"s3\"", &format!("type = \"s3\"\n{lines}"))
}

fn s3_store_changed(from: &str, to: &str) -> Result<Config> {
    let recipient = myctx_test_basics::test_pq_age_recipient(42)?;
    let id = StoreId::now_v7().to_string();
    let block = s3_store_block(
        "myb2",
        "https://s3.example.com",
        "bkt",
        "prod",
        &id,
        &recipient,
    );
    let block = block.replacen(from, to, 1);
    let sections = format!("[files]\ndefault_store = \"myb2\"\n{block}");
    test_config("", &sections, store_test_secrets(&["myb2"])?)
}
