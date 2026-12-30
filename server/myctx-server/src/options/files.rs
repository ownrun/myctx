use myctx_config::Config;
use myctx_transfers::options::FileOptions;

pub fn file_options(config: &Config) -> FileOptions {
    let files = &config.files;
    FileOptions {
        max_blob_bytes: files.max_blob_bytes.into_inner(),
        max_direct_upload_bytes: files.max_direct_upload_bytes.into_inner(),
        download_ttl: files.download_ttl.into_inner(),
        upload_ttl: files.upload_ttl,
        max_capabilities: files.max_capabilities,
        max_concurrent_transfers: files.max_concurrent_transfers.into_inner(),
        upload_cutoff_bytes: files.upload_cutoff_bytes.into_inner(),
        max_proxied_chunks_per_part: files.max_proxied_chunks_per_part.into_inner(),
        multipart_session_ttl: files.multipart_session_ttl.into_inner(),
        max_open_uploads_per_user: files.max_open_uploads_per_user.into_inner(),
        multipart_strict_mime_allowlist: files.multipart_strict_mime_allowlist,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use myctx_config::RuntimeSecrets;

    use super::*;

    // No value here is the default, and no two are the same.
    const SETTINGS: &str = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "first"
issuer = "https://first.example.com"
client_id = "first-client"

[files]
blob_dir = "/tmp/myctx-files"
max_blob_bytes = 9000001
max_direct_upload_bytes = 1000002
max_inline_image_bytes = 1000003
upload_cutoff_bytes = 5000004
download_ttl = "11m"
upload_ttl = "12m"
multipart_session_ttl = "13h"
max_capabilities = 21
max_concurrent_transfers = 22
max_open_uploads_per_user = 23
multipart_chunks_per_part = 24
max_proxied_chunks_per_part = 5119
multipart_strict_mime_allowlist = true
"#;

    #[test]
    fn options_have_every_value_of_the_settings() -> anyhow::Result<()> {
        let config = Config::from_toml_and_secrets(
            SETTINGS,
            RuntimeSecrets::empty_for_db_url(
                "postgres://myctx_mcp:db-password@127.0.0.1/context".into(),
            ),
        )?;
        let options = file_options(&config);
        // The largest part that the settings allow. It does not fit into 32 bits.
        assert_eq!(
            options.max_proxied_plaintext_part_bytes(),
            5119 * 1024 * 1024
        );
        let FileOptions {
            max_blob_bytes,
            max_direct_upload_bytes,
            download_ttl,
            upload_ttl,
            max_capabilities,
            max_concurrent_transfers,
            upload_cutoff_bytes,
            max_proxied_chunks_per_part,
            multipart_session_ttl,
            max_open_uploads_per_user,
            multipart_strict_mime_allowlist,
        } = options;
        assert_eq!(max_blob_bytes, 9_000_001);
        assert_eq!(max_direct_upload_bytes, 1_000_002);
        assert_eq!(upload_cutoff_bytes, 5_000_004);
        assert_eq!(download_ttl, Duration::from_mins(11));
        assert_eq!(upload_ttl, Duration::from_mins(12));
        assert_eq!(multipart_session_ttl, Duration::from_hours(13));
        assert_eq!(max_capabilities, 21);
        assert_eq!(max_concurrent_transfers, 22);
        assert_eq!(max_open_uploads_per_user, 23);
        assert_eq!(max_proxied_chunks_per_part, 5119);
        assert!(multipart_strict_mime_allowlist);
        Ok(())
    }
}
