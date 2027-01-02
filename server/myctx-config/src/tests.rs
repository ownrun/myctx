use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys, new_identity};
use myctx_secret::SecretText;
use myctx_types::{AuthScope, StoreId, StoreName};
use rstest::rstest;

use super::*;
use crate::files::local_paths_overlap_with_case;
use crate::limits::ProviderPartBytes;
use crate::secrets::{
    find_all_store_identities, find_main_key, load_runtime_secrets_with, missing_main_key_file_with,
};

/// A file as the server requires it. Returns its path.
fn secret_file(dir: &tempfile::TempDir, name: &str, text: &str) -> Result<String> {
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
fn public_keys(identities: Option<&AgeIdentities>) -> Result<Vec<AgeRecipient>> {
    Ok(identities.context("no private keys")?.recipients()?)
}

/// Stores that only take post-quantum keys.
fn encrypted_stores(names: &[&StoreName]) -> BTreeMap<StoreName, ClassicalKeys> {
    names
        .iter()
        .map(|name| ((*name).clone(), ClassicalKeys::Refused))
        .collect()
}

#[test]
fn single_provider_shorthand_and_defaults_parse() -> Result<()> {
    let toml = r#"
[server]
public_base_url = "https://ctx.example.com/"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://auth.example.com/auth/v1/"
client_id = "myctx-console"
scopes = ["openid", "profile", "email", "groups"]
registration = "group"
allowed_groups = ["myctx"]
"#;
    let cfg = Config::from_toml_and_secrets(toml, RuntimeSecrets::default())?;
    assert_eq!(
        cfg.server.public_base_url_trimmed(),
        "https://ctx.example.com"
    );
    assert!(!cfg.server.public_tool_list);
    assert_eq!(
        cfg.server.canonical_allowed_origins().len(),
        DEFAULT_ALLOWED_ORIGINS.len()
    );
    assert_eq!(cfg.auth.providers.len(), 1);
    assert_eq!(cfg.auth.providers[0].id_str(), "rauthy");
    assert_eq!(
        cfg.auth.providers[0].issuer_trimmed(),
        "https://auth.example.com/auth/v1"
    );
    assert_eq!(cfg.auth.providers[0].client_auth, ClientAuthMethod::None);
    assert_eq!(
        cfg.auth.providers[0].registration,
        ProviderRegistrationMode::Group
    );
    assert_eq!(cfg.auth.providers[0].groups_claim.as_ref(), "groups");
    assert_eq!(cfg.auth.external_as.provider_id.as_str(), "rauthy");
    assert_eq!(
        cfg.auth.external_as.issuer.as_str(),
        "https://auth.example.com/auth/v1"
    );
    assert_eq!(
        texts(&cfg.auth.external_as.scopes_supported),
        ["context:read", "context:write"]
    );
    assert_eq!(
        texts(&cfg.auth.external_as.required_scopes),
        ["context:read"]
    );
    assert_eq!(
        cfg.auth.sessions.idle_ttl.into_inner(),
        Duration::from_secs(604_800)
    );
    assert_eq!(
        cfg.auth.sessions.absolute_ttl.into_inner(),
        Duration::from_secs(2_592_000)
    );
    assert_eq!(
        cfg.auth.sessions.eligibility_recheck_ttl.into_inner(),
        Duration::from_secs(86_400)
    );
    assert_eq!(
        cfg.auth.sessions.fresh_auth_ttl.into_inner(),
        Duration::from_secs(600)
    );
    Ok(())
}

#[test]
fn server_origins_none_and_additional_work() -> Result<()> {
    let toml = r#"
[server]
public_base_url = "http://localhost:8090"

[server.origins]
base = "none"
additional = ["https://app.example.com/", "https://app.example.com:443", "https://demo@App.example.com"]

[auth.provider]
issuer = "http://localhost:8085/auth/v1"
client_id = "myctx-console"
internal_url = "http://rauthy:8085"
forward_public_host = true
"#;
    let cfg = Config::from_toml_and_secrets(toml, RuntimeSecrets::default())?;
    assert_eq!(
        cfg.server.canonical_allowed_origins(),
        &["https://app.example.com".to_string()]
    );
    assert_eq!(
        cfg.server.rmcp_allowed_origins()?,
        vec!["https://app.example.com:443".to_string()]
    );
    assert_eq!(cfg.auth.providers[0].id_str(), DEFAULT_OIDC_PROVIDER_ID);
    assert_eq!(
        cfg.auth.providers[0].internal_url_trimmed(),
        Some("http://rauthy:8085")
    );
    assert!(cfg.auth.providers[0].forward_public_host);
    Ok(())
}

#[test]
fn rejects_all_removed_legacy_fields() {
    let legacy_cases = [
        // [admin] removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[admin]
web_ui_enabled = false
"#,
        // server.state_dir removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
state_dir = "/tmp/lc"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
"#,
        // [auth.oidc] removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.oidc]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
"#,
        // rauthy_* removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth]
rauthy_public_issuer = "https://auth.example.com/auth/v1"
"#,
        // dcr_enabled removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth]
dcr_enabled = true
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
"#,
        // connectors.session_ttl_secs removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[connectors]
session_ttl_secs = 3600
"#,
        // auto_provision removed
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
auto_provision = true
"#,
        // both [auth.provider] and [[auth.providers]]
        r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[[auth.providers]]
id = "other"
issuer = "https://other.example.com"
client_id = "lc"
"#,
    ];

    legacy_cases.iter().enumerate().for_each(|(idx, toml)| {
        assert!(
            Config::from_toml_and_secrets(toml, RuntimeSecrets::default()).is_err(),
            "legacy case #{idx} should have been rejected"
        );
    });
}

fn texts<T: AsRef<str>>(list: &[T]) -> Vec<&str> {
    list.iter().map(AsRef::as_ref).collect()
}

/// `client` goes into `[auth.provider]` and `external` into `[auth.external_as]`.
fn toml_with(client: &str, external: &str) -> String {
    base_toml(external).replace(
        "client_id = \"myctx-console\"",
        &format!("client_id = \"myctx-console\"\n{client}"),
    )
}

fn auth_with(client: &str, external: &str) -> Result<AuthConfig> {
    let toml = toml_with(client, external);
    Ok(Config::from_toml_and_secrets(&toml, RuntimeSecrets::default())?.auth)
}

const INTROSPECT: &str = "introspect = true\nintrospection_client_id = \"rs\"\n";

#[test]
fn each_client_has_its_own_secret() -> Result<()> {
    let auth = auth_with(
        "client_auth = \"client_secret_basic\"\nclient_secret = \"DEMO-sign-in\"",
        &format!("{INTROSPECT}introspection_client_secret = \"DEMO-introspect\""),
    )?;
    let sign_in = auth.providers[0].client_secret.as_ref();
    assert_eq!(sign_in.map(SecretText::expose), Some("DEMO-sign-in"));
    let introspect = auth.external_as.introspection_client_secret.as_ref();
    assert_eq!(introspect.map(SecretText::expose), Some("DEMO-introspect"));
    assert!(!format!("{auth:?}").contains("DEMO"));
    Ok(())
}

#[rstest]
#[case::missing("client_auth = \"client_secret_post\"", "client_secret is required")]
#[case::public_client(
    "client_secret = \"DEMO-secret\"",
    "client_secret is forbidden when client_auth = \"none\""
)]
#[case::empty(
    "client_auth = \"client_secret_basic\"\nclient_secret = \"\"",
    "invalid auth.provider.client_secret: it is empty"
)]
#[case::white_space(
    "client_auth = \"client_secret_basic\"\nclient_secret = \"DEMO-secret \"",
    "invalid auth.provider.client_secret: it has white space at the start or the end"
)]
#[case::number(
    "client_auth = \"client_secret_basic\"\nclient_secret = 7341",
    "invalid auth.provider.client_secret: must be a text in quotes"
)]
#[case::number_above_64_bits(
    "client_auth = \"client_secret_basic\"\nclient_secret = 73417341734173417341734",
    "invalid auth.provider.client_secret: must be a text in quotes"
)]
#[case::old_setting(
    "client_auth = \"client_secret_basic\"\nclient_secret_env = \"DEMO_VARIABLE\"",
    "Put the secret itself into auth.provider.client_secret and remove auth.provider.client_secret_env and its variable or its file"
)]
fn a_wrong_client_secret_is_refused(#[case] client: &str, #[case] reason: &str) -> Result<()> {
    refused_without_the_secret(auth_with(client, ""), reason)
}

#[rstest]
#[case::missing("", "introspection_client_secret is required when introspect = true")]
#[case::number(
    "introspection_client_secret = 7341",
    "invalid auth.external_as.introspection_client_secret: must be a text in quotes"
)]
#[case::old_setting(
    "introspection_client_secret_env = \"DEMO_VARIABLE\"",
    "Put the secret itself into auth.external_as.introspection_client_secret"
)]
fn a_wrong_secret_for_introspection_is_refused(
    #[case] setting: &str,
    #[case] reason: &str,
) -> Result<()> {
    refused_without_the_secret(auth_with("", &format!("{INTROSPECT}{setting}")), reason)
}

fn refused_without_the_secret<T>(loaded: Result<T>, reason: &str) -> Result<()> {
    let error = loaded.err().context("it was accepted")?;
    let shown = format!("{error:#}");
    assert!(shown.contains(reason), "{shown}");
    assert!(
        !shown.contains("DEMO") && !shown.contains("7341"),
        "{shown}"
    );
    Ok(())
}

/// Somebody can put a secret into the wrong line, and logs are often open to more people than the config.
#[rstest]
#[case("", "id = 'DEMO!'", "auth.provider.id")]
#[case("", "scopes = ['openid', 'DEMO key']", "auth.provider.scopes, entry 2")]
#[case("", "groups_claim = 'DEMO key'", "auth.provider.groups_claim")]
#[case(
    "",
    "allowed_groups = ['family', \"DEMO\\u0007\"]",
    "auth.provider.allowed_groups, entry 2"
)]
#[case(
    "",
    "[auth.external_as]\nprovider = 'DEMO!'",
    "auth.external_as.provider"
)]
#[case(
    "",
    "[auth.external_as]\nprovider = 'demo7341'",
    "auth.external_as.provider does not match the id"
)]
#[case(
    "",
    "[auth.external_as]\nscopes_supported = ['openid', 'DEMO']",
    "auth.external_as.scopes_supported, entry 2"
)]
#[case(
    "",
    "[auth.external_as]\nrequired_scopes = ['DEMO']",
    "auth.external_as.required_scopes, entry 1"
)]
#[case(
    "",
    "[auth.external_as]\ndefault_scopes = ['sources:read', 'DEMO']",
    "auth.external_as.default_scopes, entry 2"
)]
#[case("", "[files]\ndefault_store = 'DEMO!'", "files.default_store")]
#[case(
    "",
    "[files]\ndefault_store = 'demo7341'",
    "files.default_store is not the name of a store"
)]
#[case("mcp_request_timeout = 'DEMO'", "", "invalid duration")]
#[case("mcp_request_timeout = '5m DEMO'", "", "invalid duration")]
#[case("mcp_request_timeout = '-7341s'", "", "must not be negative")]
#[case("mcp_request_timeout = 'P7341Y'", "", "unsupported calendar units")]
fn a_secret_in_the_wrong_setting_is_not_shown(
    #[case] server: &str,
    #[case] provider_and_sections: &str,
    #[case] reason: &str,
) -> Result<()> {
    let toml = format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"
{server}
[auth.provider]
issuer = "https://id.example.com"
client_id = "myctx"
{provider_and_sections}
"#
    );
    let loaded = Config::from_toml_and_secrets(&toml, RuntimeSecrets::default());
    refused_without_the_secret(loaded, reason)
}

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
fn a_name_has_characters_and_not_bytes() -> Result<()> {
    let load = |length| auth_with(&format!("display_name = '{}'", "é".repeat(length)), "");
    load(64)?;
    refused_without_the_secret(
        load(65),
        "auth.provider.display_name: must have 1 to 64 characters",
    )
}

#[test]
fn group_names_and_claims_count_characters() -> Result<()> {
    let longest = "é".repeat(128);
    let auth = auth_with(
        &format!(
            "registration = 'group'\nallowed_groups = ['{longest}']\ngroups_claim = '{longest}'"
        ),
        "",
    )?;
    assert_eq!(auth.providers[0].groups_claim.as_ref(), longest);
    assert_eq!(texts(&auth.providers[0].allowed_groups), [longest.as_str()]);
    auth_with(
        "registration = 'group'\nallowed_groups = ['é']\ngroups_claim = 'é'",
        "",
    )?;
    assert!(auth_with("allowed_groups = ['']", "").is_err());
    assert!(auth_with(&format!("allowed_groups = ['{longest}a']"), "").is_err());
    ["", ".a", "a.", "a..b", &format!("{longest}a")]
        .into_iter()
        .for_each(|claim| {
            assert!(auth_with(&format!("groups_claim = '{claim}'"), "").is_err());
        });
    Ok(())
}

#[test]
fn scopes_keep_the_first_of_equal_entries() -> Result<()> {
    let defaults = auth_with("", "")?;
    assert_eq!(
        texts(&defaults.providers[0].scopes),
        ["openid", "profile", "email"]
    );
    [
        "' profile  openid profile '",
        "[' profile ', 'openid', 'profile']",
    ]
    .into_iter()
    .try_for_each(|scopes| {
        let auth = auth_with(&format!("scopes = {scopes}"), "")?;
        assert_eq!(texts(&auth.providers[0].scopes), ["profile", "openid"]);
        anyhow::Ok(())
    })?;
    assert!(auth_with("scopes = ''", "").is_err());
    assert!(auth_with("scopes = []", "").is_err());
    Ok(())
}

#[rstest]
#[case::omitted(None)]
#[case::empty(Some(""))]
#[case::spaces(Some("   "))]
fn empty_optional_texts_use_the_defaults(#[case] blank: Option<&str>) -> Result<()> {
    let auth = match blank {
        None => auth_with("", "")?,
        Some(blank) => auth_with(
            &format!("display_name = '{blank}'\ninternal_url = '{blank}'"),
            &format!("introspection_url = '{blank}'\nintrospection_client_id = '{blank}'"),
        )?,
    };
    assert_eq!(auth.providers[0].display_name.as_ref(), "SSO");
    assert!(auth.providers[0].internal_url.is_none());
    assert!(auth.external_as.introspection_url.is_none());
    assert!(auth.external_as.introspection_client_id.is_none());
    Ok(())
}

#[test]
fn registration_external_as_scopes_and_sessions_fail_closed() -> Result<()> {
    let make = |issuer: &str, provider_extra: &str, extra: &str| -> String {
        format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "idp"
issuer = "{issuer}"
client_id = "lc"
{provider_extra}

{extra}
"#
        )
    };

    // registration = "group" requires non-empty allowed_groups.
    assert!(
        Config::from_toml_and_secrets(
            &make(
                "https://auth.example.com/auth/v1",
                r#"registration = "group""#,
                ""
            ),
            RuntimeSecrets::default()
        )
        .is_err()
    );

    // registration = "anyone" rejects all well-known public consumer issuers.
    [
        "https://accounts.google.com",
        "https://appleid.apple.com",
        "https://github.com",
        "https://login.microsoftonline.com/common",
        "https://login.microsoftonline.com/consumers/v2.0",
        "https://login.microsoftonline.com/organizations/v2.0",
        "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
    ]
    .into_iter()
    .try_for_each(|bad_issuer| -> Result<()> {
        let error = Config::from_toml_and_secrets(
            &make(bad_issuer, r#"registration = "anyone""#, ""),
            RuntimeSecrets::default(),
        )
        .err()
        .context("accepted a public issuer with open registration")?;
        assert_eq!(
            format!("{error:#}"),
            r#"auth.provider: registration = "anyone" is forbidden for an issuer where everybody can get an account; use registration = "invite_only" or "group""#
        );
        Ok(())
    })?;
    // A provider of your own, or one company at Microsoft.
    [
        "https://auth.example.com/auth/v1",
        "https://login.microsoftonline.com/01234567-89ab-cdef-0123-456789abcdef/v2.0",
    ]
    .into_iter()
    .flat_map(|issuer| [(issuer, ""), (issuer, "allowed_groups = []")])
    .try_for_each(|(issuer, groups)| {
        let provider = format!("registration = \"anyone\"\n{groups}");
        let toml = make(issuer, &provider, "");
        Config::from_toml_and_secrets(&toml, RuntimeSecrets::default()).map(drop)
    })?;

    // Everybody in is the opposite of only some groups.
    let groups = "allowed_groups = [\"family\"]";
    let load = |registration: &str| {
        let provider = format!("registration = \"{registration}\"\n{groups}");
        let toml = make("https://auth.example.com/auth/v1", &provider, "");
        Config::from_toml_and_secrets(&toml, RuntimeSecrets::default())
    };
    let error = format!("{:#}", load("anyone").err().context("accepted")?);
    assert_eq!(
        error,
        "auth.provider has allowed_groups, but registration = \"anyone\" lets everybody in. Write registration = \"group\" to let in only these groups, or remove allowed_groups"
    );
    load("group")?;
    load("invite_only")?;

    // console:full forbidden in scopes_supported and required_scopes.
    assert!(
        Config::from_toml_and_secrets(
            &make(
                "https://auth.example.com/auth/v1",
                "",
                r#"
[auth.external_as]
scopes_supported = ["context:read", "console:full"]
required_scopes = ["context:read"]
"#
            ),
            RuntimeSecrets::default()
        )
        .is_err()
    );

    // Legacy/unknown scope name rejected in external_as.
    assert!(
        Config::from_toml_and_secrets(
            &make(
                "https://auth.example.com/auth/v1",
                "",
                r#"
[auth.external_as]
scopes_supported = ["myctx"]
required_scopes = ["myctx"]
"#
            ),
            RuntimeSecrets::default()
        )
        .is_err()
    );

    // Bare write-only required_scopes rejected.
    assert!(
        Config::from_toml_and_secrets(
            &make(
                "https://auth.example.com/auth/v1",
                "",
                r#"
[auth.external_as]
scopes_supported = ["context:read", "context:write"]
required_scopes = ["context:write"]
"#
            ),
            RuntimeSecrets::default()
        )
        .is_err()
    );

    // required_scopes must be subset of scopes_supported.
    assert!(
        Config::from_toml_and_secrets(
            &make(
                "https://auth.example.com/auth/v1",
                "",
                r#"
[auth.external_as]
scopes_supported = ["context:read"]
required_scopes = ["context:read", "context:write"]
"#
            ),
            RuntimeSecrets::default()
        )
        .is_err()
    );

    // Session TTL invariants fail closed.
    [
        "[auth.sessions]\nidle_ttl = \"0s\"",
        "[auth.sessions]\nidle_ttl = \"100s\"\nabsolute_ttl = \"50s\"",
        "[auth.sessions]\nfresh_auth_ttl = \"0s\"",
        "[auth.sessions]\neligibility_recheck_ttl = \"120d\"",
    ]
    .into_iter()
    .for_each(|bad_sessions| {
        assert!(
            Config::from_toml_and_secrets(
                &make("https://auth.example.com/auth/v1", "", bad_sessions),
                RuntimeSecrets::default()
            )
            .is_err(),
            "expected {bad_sessions} to fail"
        );
    });

    // Valid multi-provider selecting provider #2 as external_as.
    let multi = r#"
[server]
public_base_url = "https://ctx.example.com"

[[auth.providers]]
id = "google"
issuer = "https://accounts.google.com"
client_id = "lc-google"
registration = "invite_only"

[[auth.providers]]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc-rauthy"
registration = "group"
groups_claim = "realm_access.roles"
allowed_groups = ["myctx"]
backchannel_logout = true
rp_initiated_logout = true

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "profile", "email", "groups", "context:read", "context:write", "vault:read", "vault:write", "offline_access"]
required_scopes = ["context:read", "context:write"]
"#;
    let cfg = Config::from_toml_and_secrets(multi, RuntimeSecrets::default())?;
    assert_eq!(cfg.auth.providers.len(), 2);
    assert_eq!(cfg.auth.external_as_provider().id_str(), "rauthy");
    assert!(cfg.auth.external_as_provider().backchannel_logout);
    assert!(cfg.auth.external_as_provider().rp_initiated_logout);
    Ok(())
}

#[test]
fn settings_come_from_the_file_or_the_variable_but_never_from_both() -> Result<()> {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../self-hosting/config.toml"
    );
    let from_file =
        Config::read_config_from(Err(std::env::VarError::NotPresent), Some(file.into()))?;
    assert_eq!(from_file.source, file);
    assert_eq!(from_file.contents, fs::read_to_string(file)?);
    let inline = Config::read_config_from(Ok(from_file.contents.clone()), None)?;
    assert_eq!(inline.source, "MYCTX_CONFIG_TOML");
    assert_eq!(inline.contents, from_file.contents);
    assert!(matches!(
        Config::read_config_from(Ok(from_file.contents), Some(file.into())),
        Err(ConfigReadError::TwoSources)
    ));
    assert!(matches!(
        Config::read_config_from(Ok(" ".into()), None),
        Err(ConfigReadError::EmptyInline)
    ));
    assert!(matches!(
        Config::read_config_from(
            Err(std::env::VarError::NotUnicode("invalid".into())),
            Some(file.into())
        ),
        Err(ConfigReadError::NonUnicodeInline)
    ));
    Ok(())
}

#[test]
fn missing_config_preserves_file_path_and_io_error() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let missing = tmp.path().join("absent.toml").display().to_string();
    assert!(matches!(
        Config::read_config_from(Err(std::env::VarError::NotPresent), Some(missing.clone())),
        Err(ConfigReadError::File { path, source })
            if path == missing && source.kind() == io::ErrorKind::NotFound
    ));
    Ok(())
}

#[test]
fn settings_in_place_of_their_path_are_not_repeated() -> Result<()> {
    let settings = "[auth]\nclient_secret = \"horse\"".to_owned();
    let not_set = Err(std::env::VarError::NotPresent);
    let Err(err) = Config::read_config_from(not_set, Some(settings)) else {
        anyhow::bail!("settings are not a path");
    };
    let shown = format!("{err} {err:?}");
    assert!(shown.contains("MYCTX_CONFIG_TOML"), "{shown}");
    assert!(!shown.contains("horse"), "{shown}");
    Ok(())
}

#[test]
fn config_path_resolution_uses_only_myctx_config() -> Result<()> {
    let chosen = |name: &str, value: &str| {
        chosen_config_path(|asked| (asked == name).then(|| value.to_owned()))
    };
    assert_eq!(
        chosen("MYCTX_CONFIG", "  /custom/config.toml ").as_deref(),
        Some("/custom/config.toml")
    );
    assert_eq!(chosen("MYCTX_CONFIG", " "), None);
    assert_eq!(chosen("MYCTX_MCP_CONFIG", "/legacy/mcp.toml"), None);
    assert_eq!(or_default_path(None)?, "/etc/myctx/config.toml");
    assert_eq!(
        or_default_path(Some("/custom/config.toml".into()))?,
        "/custom/config.toml"
    );
    Ok(())
}

#[test]
fn shipped_example_configs_and_rauthy_bootstrap_are_valid() -> Result<()> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

    // 1. Primary example config (`self-hosting/config.toml`) must parse unconditionally.
    let main_example_path = repo_root.join("self-hosting/config.toml");
    let main_toml = fs::read_to_string(&main_example_path)
        .with_context(|| format!("missing {}", main_example_path.display()))?;
    let main_cfg = Config::from_toml_and_secrets(&main_toml, RuntimeSecrets::default())?;
    assert!(main_cfg.server.db_url.is_some());
    assert_eq!(main_cfg.auth.external_as.provider_id.as_str(), "rauthy");
    assert_eq!(
        texts(&main_cfg.auth.external_as.required_scopes),
        ["context:read"]
    );
    assert_eq!(
        main_cfg.auth.external_as_provider().registration,
        ProviderRegistrationMode::Group
    );
    assert_eq!(
        texts(&main_cfg.auth.external_as_provider().allowed_groups),
        ["myctx"]
    );

    // 2. Rauthy external-AS integration config + bootstrap JSON files must parse and cross-check.
    let rauthy_dir = repo_root.join("demo");
    let compose = fs::read_to_string(rauthy_dir.join("docker-compose.yml"))?;
    // The lines under this variable, without their indentation.
    let (_, inline) = compose
        .split_once("MYCTX_CONFIG_TOML: |\n")
        .context("the demo has no settings")?;
    let rauthy_toml: String = inline
        .split_inclusive('\n')
        .map_while(|line| {
            line.strip_prefix("        ")
                .or((line == "\n").then_some(line))
        })
        .collect();
    let rauthy_cfg = Config::from_toml_and_secrets(&rauthy_toml, RuntimeSecrets::default())?;
    assert!(rauthy_cfg.server.db_url.is_some());
    assert_eq!(
        texts(&rauthy_cfg.auth.external_as.required_scopes),
        ["context:read", "context:write"]
    );
    let provider = rauthy_cfg.auth.external_as_provider();
    assert_eq!(provider.id_str(), "rauthy");
    assert_eq!(provider.registration, ProviderRegistrationMode::Group);
    assert_eq!(texts(&provider.allowed_groups), ["myctx"]);
    assert!(provider.backchannel_logout);
    assert!(provider.rp_initiated_logout);

    let scopes_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(rauthy_dir.join("bootstrap/scopes.json"))
            .context("missing bootstrap/scopes.json")?,
    )?;
    let scope_names: Vec<&str> = scopes_json
        .as_array()
        .context("scopes.json must be an array")?
        .iter()
        .map(|item| item["name"].as_str().context("scope entry missing name"))
        .collect::<Result<_>>()?;
    scope_names.iter().for_each(|scope| {
        assert!(
            AuthScope::parse_external(scope).is_some(),
            "bootstrap/scopes.json contains non-canonical scope {scope:?}"
        );
    });
    rauthy_cfg
        .auth
        .external_as
        .scopes_supported
        .iter()
        .for_each(|supported| {
            if AuthScope::parse_external(supported.as_ref()).is_some() {
                assert!(
                    scope_names.contains(&supported.as_ref()),
                    "scope {supported:?} of the demo is missing from bootstrap/scopes.json"
                );
            }
        });

    let clients_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(rauthy_dir.join("bootstrap/clients.json"))
            .context("missing bootstrap/clients.json")?,
    )?;
    let console_client = clients_json
        .as_array()
        .context("clients.json must be an array")?
        .iter()
        .find(|c| c["id"].as_str() == Some(provider.client_id.as_ref()))
        .context("clients.json missing myctx-console client")?;
    let expected_cb = format!(
        "{}/oauth/callback",
        rauthy_cfg.server.public_base_url_trimmed()
    );
    let redirect_uris = console_client["redirect_uris"]
        .as_array()
        .context("redirect_uris array")?;
    assert!(
        redirect_uris.iter().any(|uri| uri == &expected_cb),
        "clients.json redirect_uris missing {expected_cb}"
    );
    let bcl_uri = console_client["backchannel_logout_uri"]
        .as_str()
        .context("clients.json missing backchannel_logout_uri")?;
    assert!(
        bcl_uri.ends_with("/oauth/backchannel-logout/rauthy"),
        "unexpected backchannel_logout_uri: {bcl_uri}"
    );

    let groups_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(rauthy_dir.join("bootstrap/groups.json"))
            .context("missing bootstrap/groups.json")?,
    )?;
    let group_names: Vec<&str> = groups_json
        .as_array()
        .context("groups.json must be an array")?
        .iter()
        .filter_map(|g| g["name"].as_str())
        .collect();
    provider.allowed_groups.iter().for_each(|required_group| {
        assert!(
            group_names.contains(&required_group.as_ref()),
            "bootstrap/groups.json missing allowed group {required_group:?}"
        );
    });

    let users_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(rauthy_dir.join("bootstrap/users.json"))
            .context("missing bootstrap/users.json")?,
    )?;
    let users = users_json
        .as_array()
        .context("users.json must be an array")?;
    assert!(
        users.iter().any(|u| {
            u["enabled"].as_bool() == Some(true)
                && u["email_verified"].as_bool() == Some(true)
                && u["groups"]
                    .as_array()
                    .is_some_and(|gs| gs.iter().any(|g| g.as_str() == Some("myctx")))
        }),
        "bootstrap/users.json must include an enabled verified member of group myctx"
    );
    assert!(
        users.iter().any(|u| {
            u["enabled"].as_bool() == Some(true)
                && u["groups"]
                    .as_array()
                    .is_some_and(|gs| !gs.iter().any(|g| g.as_str() == Some("myctx")))
        }),
        "bootstrap/users.json must include an enabled outsider without group myctx"
    );
    Ok(())
}

fn base_toml(extra: &str) -> String {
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

#[rstest]
#[case::user("alice", "' alice'")]
#[case::user_trimmed_first("' alice'", "alice")]
fn repeated_quota_user_points_to_the_second_name(
    #[case] first: &str,
    #[case] second: &str,
) -> Result<()> {
    let settings = format!(
        "[quotas.users.{first}]\ndocuments = 0\n[quotas.users.{second}]\ndocuments = 200\n{}",
        base_toml("")
    );
    let error = parse_toml::<RawConfig>(&settings)
        .err()
        .context("one quota replaced another")?;
    assert_eq!(
        format!("{error:#}"),
        "line 3, column 15: quotas.users, entry 2: two users have the same name after trimming whitespace"
    );
    Ok(())
}

#[rstest]
#[case::profile("default", "' default'")]
#[case::profile_trimmed_first("' default'", "default")]
fn repeated_profile_points_to_the_second_name(
    #[case] first: &str,
    #[case] second: &str,
) -> Result<()> {
    let settings = format!(
        "[embeddings.profiles.{first}]\nprovider='bge-m3'\nhost='novita'\ntoken='DEMO-token'\n\
         [embeddings.profiles.{second}]\nprovider='bge-m3'\nhost='ovhcloud'\ntoken='DEMO-other'\n{}",
        base_toml("")
    );
    let error = parse_toml::<RawConfig>(&settings)
        .err()
        .context("one profile replaced another")?;
    assert_eq!(
        format!("{error:#}"),
        "line 5, column 22: embeddings.profiles, entry 2: two profiles have the same name after trimming whitespace"
    );
    Ok(())
}

#[test]
fn distinct_users_and_profiles_keep_their_settings_after_trimming() -> Result<()> {
    let settings = base_toml(
        "[quotas.users.' alice ']\ndocuments = 0\n[quotas.users.bob]\ndocuments = 200\n\
         [embeddings.profiles.' default ']\nprovider='bge-m3'\nhost='novita'\ntoken='DEMO-token'\n\
         [embeddings.profiles.other]\nprovider='bge-m3'\nhost='ovhcloud'\ntoken='DEMO-other'",
    );
    let config = Config::from_toml_and_secrets(&settings, RuntimeSecrets::default())?;
    assert_eq!(
        config.quotas.users[&Username::try_new("alice")?].documents,
        Some(0)
    );
    assert_eq!(
        config.quotas.users[&Username::try_new("bob")?].documents,
        Some(200)
    );
    assert_eq!(config.embeddings.profiles["default"].name(), "novita");
    assert_eq!(config.embeddings.profiles["other"].name(), "ovhcloud");
    Ok(())
}

/// Each of these stores is encrypted and has a private key.
fn store_test_secrets(stores: &[&str]) -> anyhow::Result<RuntimeSecrets> {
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

fn s3_store_block(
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

#[test]
fn legacy_blob_dir_synthesizes_local_store_and_rejects_conflicts() -> anyhow::Result<()> {
    let cfg = Config::from_toml_and_secrets(
        &base_toml(
            r#"
[files]
blob_dir = "/tmp/myctx-cfg-test-blobs"
"#,
        ),
        RuntimeSecrets::default(),
    )?;
    assert_eq!(cfg.files.default_store.as_str(), "local");
    assert_eq!(cfg.files.stores.len(), 1);
    let Some(StoreConfig::LocalPlaintext(local_cfg)) =
        cfg.files.store(&StoreName::try_new("local")?)
    else {
        anyhow::bail!("the unencrypted store must exist");
    };
    assert_eq!(
        local_cfg.blob_dir,
        PathBuf::from("/tmp/myctx-cfg-test-blobs")
    );

    // Reject mixing legacy top-level blob_dir with [files.stores]
    let conflicting = base_toml(
        r#"
[files]
blob_dir = "/tmp/old"
[files.stores.local]
type = "local"
blob_dir = "/tmp/new"
"#,
    );
    assert!(
        Config::from_toml_and_secrets(&conflicting, RuntimeSecrets::default())
            .err()
            .is_some_and(|e| e.to_string().contains("conflicting files configuration"))
    );

    // Reject more than one `type = "local"` store
    let two_locals = base_toml(
        r#"
[files]
default_store = "local"
[files.stores.local]
type = "local"
blob_dir = "/tmp/a"
[files.stores.local2]
type = "local"
blob_dir = "/tmp/b"
"#,
    );
    assert!(
        Config::from_toml_and_secrets(&two_locals, RuntimeSecrets::default())
            .err()
            .is_some_and(|e| e.to_string().contains("at most one plaintext local store"))
    );
    Ok(())
}

#[test]
fn multi_store_s3_config_parses_canonicalizes_and_computes_keys() -> anyhow::Result<()> {
    let pq1 = myctx_test_basics::test_pq_age_recipient(1)?;
    let pq2 = myctx_test_basics::test_pq_age_recipient(2)?;
    let id1 = StoreId::now_v7().to_string();
    let id2 = StoreId::now_v7().to_string();
    let toml = base_toml(&format!(
        r#"
[files]
default_store = "myb2"
max_blob_bytes = 5368709120
upload_cutoff_bytes = 8388608
multipart_chunks_per_part = 16
max_proxied_chunks_per_part = 64

[files.stores.local]
type = "local"
blob_dir = "/var/lib/myctx/blobs"
{}
{}
"#,
        s3_store_block(
            "myb2",
            "https://S3.US-West-004.BackblazeB2.com:443/",
            "myctx-blobs",
            "/prod/",
            &id1,
            &pq1,
        ),
        s3_store_block(
            "my_r2",
            "https://s3.example.com/objects///",
            "myctx-blobs",
            "prod2",
            &id2,
            &pq2,
        ),
    ));

    let cfg = Config::from_toml_and_secrets(&toml, store_test_secrets(&["myb2", "my_r2"])?)?;
    assert_eq!(cfg.files.default_store.as_str(), "myb2");
    assert_eq!(cfg.files.stores.len(), 3);
    let other = cfg
        .files
        .s3_store(&StoreName::try_new("my_r2")?)
        .context("my_r2 store")?;
    assert_eq!(other.endpoint.as_str(), "https://s3.example.com/objects");
    let myb2_name = StoreName::try_new("myb2")?;
    let myb2 = cfg.files.s3_store(&myb2_name).context("myb2 store")?;
    assert_eq!(
        myb2.canonical_endpoint(),
        "https://s3.us-west-004.backblazeb2.com"
    );
    assert_eq!(myb2.prefix.as_str(), "prod");
    assert_eq!(myb2.provider_max_chunks_per_part(), 5114);
    assert_eq!(myb2.effective_upload_cutoff_bytes(&cfg.files), 8_388_608);
    assert_eq!(myb2.effective_chunks_per_part(&cfg.files), 16);

    // AWS 5 GiB part cap -> 5119 chunks/part
    let mut aws = myb2.clone();
    aws.provider_max_part_bytes = ProviderPartBytes::try_new(5 * 1024 * 1024 * 1024)?;
    assert_eq!(aws.provider_max_chunks_per_part(), 5119);
    aws.provider_max_part_bytes = ProviderPartBytes::try_new(u64::MAX)?;
    assert_eq!(aws.provider_max_chunks_per_part(), u32::MAX);
    Ok(())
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
fn bootstrap_mode_loads_s3_store_before_keys_init_and_rejects_strict() -> anyhow::Result<()> {
    let pq = myctx_test_basics::test_pq_age_recipient(21)?;
    let pre_init_toml = base_toml(&format!(
        r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
access_key_id = "AKIAEXAMPLE"
secret_access_key = "SECRETEXAMPLE"
endpoint = "https://s3.us-west-004.backblazeb2.com"
region = "us-west-004"
bucket = "myctx-blobs"
prefix = "prod"

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pq}"]
"#
    ));

    let store_name = StoreName::try_new("myb2")?;

    // Strict mode MUST fail before store_id / generations exist
    assert!(Config::from_toml_and_secrets(&pre_init_toml, store_test_secrets(&["myb2"])?).is_err());

    // Bootstrap mode (`keys --store myb2 init`) succeeds without DB/OAuth/identities/store_id
    let boot = Config::from_toml_for_encrypted_keys_init(&pre_init_toml, &store_name)?;
    assert_eq!(boot.store_name, store_name);
    let boot = boot.target.into_s3(&store_name)?;
    assert!(boot.encryption.store_id.is_none());
    assert!(boot.encryption.generations.is_empty());
    assert_eq!(
        boot.credentials.access_key_id.as_ref().expose(),
        "AKIAEXAMPLE"
    );
    assert_eq!(
        boot.credentials.secret_access_key.as_ref().expose(),
        "SECRETEXAMPLE"
    );

    let empty = pre_init_toml.replace(
        "mode = \"encrypted\"",
        "mode = \"encrypted\"\nstore_id = '  '",
    );
    let boot = Config::from_toml_for_encrypted_keys_init(&empty, &store_name)?;
    assert!(boot.target.encryption().store_id.is_none());

    // Strict CLI loader rejects pre-init config
    assert!(
        Config::from_toml_for_encrypted_cli_with_env(&pre_init_toml, &store_name, true, |_| None)
            .is_err()
    );
    Ok(())
}

#[test]
fn a_store_has_its_own_private_keys_before_the_shared_ones() -> anyhow::Result<()> {
    let myb2 = StoreName::try_new("myb2")?;
    let my_r2 = StoreName::try_new("my_r2")?;

    let dir = tempfile::tempdir()?;
    let (b2_private, b2_public) = new_identity()?;
    let (shared_private, shared_public) = new_identity()?;
    let b2_id = secret_file(&dir, "b2_id", b2_private.as_ref().expose())?;
    let shared_id = secret_file(&dir, "shared_id", shared_private.as_ref().expose())?;
    let env_map: HashMap<&str, &str> = HashMap::from([
        ("MYCTX_STORE_MYB2_IDENTITIES_FILE", b2_id.as_str()),
        ("MYCTX_STORE_MYB2_IDENTITIES", "inline-id-loses"),
        ("MYCTX_BLOBS_IDENTITIES_FILE", shared_id.as_str()),
    ]);
    let lookup = |k: &str| env_map.get(k).map(|v| (*v).to_string());

    let secrets = RuntimeSecrets {
        store_identities: find_all_store_identities(&encrypted_stores(&[&myb2, &my_r2]), &lookup)?,
        ..Default::default()
    };
    assert_eq!(public_keys(secrets.store_identities(&myb2))?, [b2_public]);
    assert_eq!(
        public_keys(secrets.store_identities(&my_r2))?,
        [shared_public]
    );

    let shown = format!("{secrets:?}");
    assert!(shown.contains("myb2"), "{shown}");
    [&b2_private, &shared_private]
        .into_iter()
        .for_each(|private| assert!(!shown.contains(private.as_ref().expose()), "{shown}"));
    Ok(())
}

#[rstest]
#[case::number("7341", "invalid server.db_url: must be a text in quotes")]
#[case::empty("\"\"", "invalid server.db_url: it is empty")]
fn a_wrong_address_of_the_database_is_refused(
    #[case] entered: &str,
    #[case] reason: &str,
) -> Result<()> {
    let error = test_config(
        &format!("db_url = {entered}"),
        "",
        RuntimeSecrets::default(),
    );
    let shown = format!("{:#}", error.err().context("it was accepted")?);
    assert!(shown.contains(reason) && !shown.contains("7341"), "{shown}");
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

#[cfg(unix)]
#[test]
fn remote_only_verify_runtime_prereqs_skips_local_blob_dir() -> anyhow::Result<()> {
    let pq = myctx_test_basics::test_pq_age_recipient(33)?;
    let sid = StoreId::now_v7().to_string();
    let toml = base_toml(&format!(
        r#"
[files]
default_store = "myb2"
{}
"#,
        s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &sid, &pq)
    ));

    let cfg = Config::from_toml_and_secrets(&toml, store_test_secrets(&["myb2"])?)?;
    assert_eq!(cfg.files.local_stores().count(), 0);

    cfg.verify_runtime_prereqs()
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

fn local_enc_store_block(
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
        encrypted_stores(&[&local_name])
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

fn wrap_files_toml(files_body: &str) -> String {
    format!(
        "[server]\npublic_base_url = \"https://ctx.example.com\"\n\
         [auth.provider]\nid = \"rauthy\"\nissuer = \"https://id.example.com\"\nclient_id = \"lc\"\n{files_body}\n"
    )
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
            Some("missing age private identities"),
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

#[test]
fn stage1_namespace_overlap_and_global_store_id_uniqueness() -> anyhow::Result<()> {
    let pq = myctx_test_basics::test_pq_age_recipient(71)?;
    let id_a = StoreId::now_v7().to_string();
    let id_b = StoreId::now_v7().to_string();

    let two_local_toml = |dir_a: &str, id1: &str, dir_b: &str, id2: &str| {
        wrap_files_toml(&format!(
            "[files]\ndefault_store = \"enc_a\"\n{}\n{}",
            local_enc_store_block("enc_a", dir_a, id1, &pq, "pq-required"),
            local_enc_store_block("enc_b", dir_b, id2, &pq, "pq-required"),
        ))
    };

    // 1. Duplicate store_id across LocalEncrypted + S3Encrypted rejected
    let dup_cross = wrap_files_toml(&format!(
        "[files]\ndefault_store = \"local_enc\"\n{}\n{}",
        local_enc_store_block("local_enc", "/tmp/lc-dup-local", &id_a, &pq, "pq-required"),
        s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id_a, &pq),
    ));
    let secrets = store_test_secrets(&["local_enc", "myb2"])?;
    assert!(
        Config::from_toml_and_secrets(&dup_cross, secrets)
            .err()
            .is_some_and(|e| e.to_string().contains("duplicate encryption.store_id"))
    );

    // 2. Duplicate store_id across two LocalEncrypted stores rejected
    let dup_local = two_local_toml("/tmp/lc-dup-a", &id_a, "/tmp/lc-dup-b", &id_a);
    assert!(
        Config::from_toml_and_secrets(&dup_local, store_test_secrets(&["enc_a", "enc_b"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("duplicate encryption.store_id"))
    );

    // 3. Lexical normalization: equal, trailing slash, .., and nested paths rejected; sibling allowed
    [
        ("/tmp/lc-ov-same", "/tmp/lc-ov-same/", false),
        ("/tmp/lc-ov-dot/./x/../y", "/tmp/lc-ov-dot/y", false),
        ("/tmp/lc-ov-parent", "/tmp/lc-ov-parent/child", false),
        ("/tmp/lc-ov-parent/child", "/tmp/lc-ov-parent", false),
        ("/tmp/lc-ov-sib", "/tmp/lc-ov-sib2", true),
    ]
    .into_iter()
    .try_for_each(|(dir_a, dir_b, allowed)| {
        let toml = two_local_toml(dir_a, &id_a, dir_b, &id_b);
        let res = Config::from_toml_and_secrets(&toml, store_test_secrets(&["enc_a", "enc_b"])?);
        assert_eq!(
            res.is_ok(),
            allowed,
            "unexpected overlap result for ({dir_a}, {dir_b}): {res:?}"
        );
        anyhow::Ok(())
    })?;

    let same = two_local_toml("/tmp/DEMO", &id_a, "/tmp/DEMO/child", &id_b);
    let same = Config::from_toml_and_secrets(&same, store_test_secrets(&["enc_a", "enc_b"])?);
    refused_without_the_secret(same, "equal or nested blob_dir")?;

    // 4. LocalPlaintext + LocalEncrypted overlap rejected (equal & nested)
    let cas_overlap = wrap_files_toml(&format!(
        "[files]\ndefault_store = \"local_enc\"\n\
         [files.stores.local]\ntype = \"local\"\nblob_dir = \"/tmp/lc-cas-root\"\n{}",
        local_enc_store_block(
            "local_enc",
            "/tmp/lc-cas-root/encrypted",
            &id_a,
            &pq,
            "pq-required"
        ),
    ));
    assert!(
        Config::from_toml_and_secrets(&cas_overlap, store_test_secrets(&["local_enc"])?)
            .err()
            .is_some_and(|e| e.to_string().contains("equal or nested blob_dir"))
    );

    // 5. Deepest-existing-ancestor canonicalization through a symlinked parent detects overlap
    //    even when the leaf store directories do NOT exist yet (pre-`keys init`).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let base = tempfile::Builder::new()
            .prefix("lc-stage1-sym-")
            .tempdir()?;
        let real_parent = base.path().join("real");
        let link_parent = base.path().join("link");
        fs::create_dir_all(&real_parent)?;
        symlink(&real_parent, &link_parent)?;

        let path_a = real_parent.join("not-created-yet");
        let path_b = link_parent.join("not-created-yet").join("nested");
        let toml = two_local_toml(
            &path_a.display().to_string(),
            &id_a,
            &path_b.display().to_string(),
            &id_b,
        );
        let res = Config::from_toml_and_secrets(&toml, store_test_secrets(&["enc_a", "enc_b"])?);
        assert!(
            res.err()
                .is_some_and(|e| e.to_string().contains("equal or nested blob_dir")),
            "symlinked ancestor overlap must be caught pre-init"
        );
    }

    // 6. Case sensitivity helper check
    assert!(local_paths_overlap_with_case(
        Path::new("/Var/Lib/Blobs"),
        Path::new("/var/lib/blobs/sub"),
        true
    ));
    assert!(!local_paths_overlap_with_case(
        Path::new("/Var/Lib/Blobs"),
        Path::new("/var/lib/blobs/sub"),
        false
    ));

    Ok(())
}

#[test]
fn each_command_loads_only_the_private_keys_that_it_needs() -> anyhow::Result<()> {
    let local_enc = StoreName::try_new("local_enc")?;
    let myb2 = StoreName::try_new("myb2")?;
    let pq = myctx_test_basics::test_pq_age_recipient(81)?;
    let id_local = StoreId::now_v7().to_string();
    let id_s3 = StoreId::now_v7().to_string();

    let dir = tempfile::tempdir()?;
    let (local_private, local_public) = new_identity()?;
    let (shared_private, shared_public) = new_identity()?;
    let local_id = secret_file(&dir, "local_id", local_private.as_ref().expose())?;
    let shared_id = secret_file(&dir, "shared_id", shared_private.as_ref().expose())?;
    let missing_id = dir.path().join("missing_id");
    let missing_id = missing_id.to_str().context("path")?;
    let env_map: HashMap<&str, &str> = HashMap::from([
        // Per-store identity for local_enc overrides shared MYCTX_BLOBS_IDENTITIES
        ("MYCTX_STORE_LOCAL_ENC_IDENTITIES_FILE", local_id.as_str()),
        ("MYCTX_BLOBS_IDENTITIES_FILE", shared_id.as_str()),
    ]);
    let lookup = |k: &str| env_map.get(k).map(|v| (*v).to_string());

    // Full TOML with 1 LocalEncrypted + 1 S3Encrypted
    let strict_toml = wrap_files_toml(&format!(
        "[files]\ndefault_store = \"local_enc\"\n{}\n{}",
        local_enc_store_block(
            "local_enc",
            "/tmp/lc-cli-enc",
            &id_local,
            &pq,
            "pq-required"
        ),
        s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id_s3, &pq),
    ));

    // Every read of a file with identities fails.
    let missing = |k: &str| match k {
        "MYCTX_STORE_LOCAL_ENC_IDENTITIES_FILE" | "MYCTX_BLOBS_IDENTITIES_FILE" => {
            Some(missing_id.to_owned())
        }
        _ => lookup(k),
    };

    // blobs CLI with require_identities=false (gc-blobs) succeeds without reading any identity files
    let gc_cfg = Config::from_toml_for_blobs_cli_with_env(&strict_toml, false, None, missing)?;
    assert!(gc_cfg.secrets.store_identities(&local_enc).is_none());
    assert!(gc_cfg.secrets.store_identities(&myb2).is_none());

    // blobs CLI with require_identities=true loads identities for BOTH local_enc and myb2
    let verify_cfg = Config::from_toml_for_blobs_cli_with_env(&strict_toml, true, None, lookup)?;
    assert_eq!(
        public_keys(verify_cfg.secrets.store_identities(&local_enc))?,
        std::slice::from_ref(&local_public)
    );
    assert_eq!(
        public_keys(verify_cfg.secrets.store_identities(&myb2))?,
        std::slice::from_ref(&shared_public)
    );

    // Unified strict CLI loader for LocalEncrypted
    let local_cli =
        Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &local_enc, true, lookup)?;
    assert!(matches!(
        local_cli.target,
        EncryptedStoreCliTarget::Local(_)
    ));
    assert_eq!(
        public_keys(local_cli.identities.as_ref())?,
        std::slice::from_ref(&local_public)
    );

    // Unified strict CLI loader with load_identities=false never touches identity files
    let local_cli_no_id =
        Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &local_enc, false, missing)?;
    assert!(local_cli_no_id.identities.is_none());
    assert!(
        Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &local_enc, true, missing,)
            .is_err(),
        "a missing identity file must fail when a command needs the identities"
    );

    // Only the shared identity file is set, and it is missing
    let lookups = std::cell::Cell::new(0);
    let shared_only = |k: &str| {
        (k == "MYCTX_BLOBS_IDENTITIES_FILE").then(|| {
            lookups.set(lookups.get() + 1);
            missing_id.to_owned()
        })
    };
    let load_shared_only = |load_identities| {
        Config::from_toml_for_encrypted_cli_with_env(
            &strict_toml,
            &local_enc,
            load_identities,
            shared_only,
        )
    };
    assert!(load_shared_only(false)?.identities.is_none());
    assert_eq!(
        lookups.get(),
        0,
        "no command looks for keys that it does not need"
    );
    let err = load_shared_only(true)
        .err()
        .context("a missing shared identity file must fail")?;
    let err = format!("{err:#}");
    assert!(err.contains("MYCTX_BLOBS_IDENTITIES_FILE names"), "{err}");
    assert!(!err.contains(missing_id), "{err}");
    assert_eq!(lookups.get(), 1);

    let s3_cli = Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &myb2, true, lookup)?;
    assert!(matches!(s3_cli.target, EncryptedStoreCliTarget::S3(_)));

    // Pre-init LocalEncrypted bootstrap loader for `keys init` and `local-qualify`
    let pre_init_toml = format!(
        "[files]\ndefault_store = \"local_enc\"\n\
         [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-pre-init-enc\"\n\
         [files.stores.local_enc.encryption]\nmode = \"encrypted\"\n\
         recipient_policy = \"pq-required\"\nrecipients = [\"{pq}\"]\n"
    );
    let init_bundle = Config::from_toml_for_encrypted_keys_init(&pre_init_toml, &local_enc)?;
    assert!(matches!(
        init_bundle.target,
        EncryptedStoreCliTarget::Local(_)
    ));
    assert!(init_bundle.target.encryption().store_id.is_none());

    let qual = Config::from_toml_for_local_qualify(&pre_init_toml, &local_enc)?;
    assert!(qual.is_encrypted);
    assert_eq!(qual.blob_dir, PathBuf::from("/tmp/lc-pre-init-enc"));

    // local-qualify rejects S3 store
    assert!(Config::from_toml_for_local_qualify(&strict_toml, &myb2).is_err());

    // files-only strict loader works without any variable
    let files_only = Config::from_toml_files_only(&strict_toml)?;
    assert_eq!(files_only.encrypted_stores().len(), 2);

    Ok(())
}

#[test]
fn external_as_default_scopes_validation() -> Result<()> {
    // Stock OIDC IdP mode: OIDC-only scopes_supported/required_scopes + canonical default_scopes.
    let valid_toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
client_id = "myctx-console"
registration = "group"
allowed_groups = ["family"]

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "email", "groups", "sources:read", "sources:write"]
required_scopes = ["openid", "email", "groups", "sources:read"]
default_scopes = [
  "context:read",
  "context:write",
  "vault:read",
  "vault:write",
  "sharing:write",
  "sources:read",
  "sources:write",
]
"#;
    let cfg = Config::from_toml_and_secrets(valid_toml, RuntimeSecrets::default())?;
    assert_eq!(
        texts(&cfg.auth.external_as.scopes_supported),
        ["openid", "email", "groups", "sources:read", "sources:write"]
    );
    assert_eq!(
        texts(&cfg.auth.external_as.required_scopes),
        ["openid", "email", "groups", "sources:read"]
    );
    assert!(
        cfg.auth
            .external_as
            .default_scopes
            .has(AuthScope::ContextRead)
    );
    assert!(
        cfg.auth
            .external_as
            .default_scopes
            .has(AuthScope::VaultWrite)
    );
    // The old scopes for connected accounts are only names.
    assert_eq!(cfg.auth.external_as.default_scopes.to_strings().len(), 5);
    assert!(!cfg.auth.external_as.default_scopes.is_console_full());

    // Reject console:full, OIDC protocol scopes, unknown scopes, and write-without-read.
    [
        r#"default_scopes = ["console:full"]"#,
        r#"default_scopes = ["openid"]"#,
        r#"default_scopes = ["unknown:scope"]"#,
        r#"default_scopes = ["context:write"]"#,
        r#"default_scopes = ["vault:write"]"#,
        r#"default_scopes = ["sharing:write"]"#,
    ]
    .into_iter()
    .for_each(|bad| {
        let toml = format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "email", "groups"]
required_scopes = ["openid"]
{bad}
"#
        );
        assert!(
            Config::from_toml_and_secrets(&toml, RuntimeSecrets::default()).is_err(),
            "expected config error for {bad}"
        );
    });

    Ok(())
}

#[test]
fn download_links_last_at_most_an_hour() {
    let resolve = |snippet: &str| {
        let raw = parse_toml::<RawFilesConfig>(snippet)?;
        resolve_raw_files(raw, FilesValidationMode::Strict)
    };
    assert!(resolve("download_ttl = \"1h\"").is_ok());
    assert!(resolve("download_ttl = \"PT3600S\"").is_ok());
    assert!(resolve("download_ttl = \"1h 1s\"").is_err());
    assert!(resolve("download_ttl = \"0s\"").is_err());
    assert!(resolve("download_ttl = \"500ms\"").is_err());
    assert!(resolve("download_ttl_secs = 3600").is_err());
}

#[test]
fn duration_strings_parse_friendly_and_iso8601_and_reject_invalid() -> Result<()> {
    assert_eq!(parse_config_duration("500ms")?, Duration::from_millis(500));
    assert_eq!(parse_config_duration("30s")?, Duration::from_secs(30));
    assert_eq!(parse_config_duration("5m")?, Duration::from_secs(300));
    assert_eq!(parse_config_duration("1h 30m")?, Duration::from_secs(5_400));
    assert_eq!(parse_config_duration("24h")?, Duration::from_secs(86_400));
    assert_eq!(parse_config_duration("7d")?, Duration::from_secs(604_800));
    assert_eq!(parse_config_duration("1w")?, Duration::from_secs(604_800));
    assert_eq!(
        parse_config_duration("30d")?,
        Duration::from_secs(2_592_000)
    );
    assert_eq!(parse_config_duration("PT5M")?, Duration::from_secs(300));
    assert_eq!(parse_config_duration("P7D")?, Duration::from_secs(604_800));

    [
        "",
        "   ",
        "-5s",
        "-1d",
        "1mo",
        "1y",
        "P1M",
        "P1Y",
        "notaduration",
    ]
    .into_iter()
    .for_each(|bad| {
        assert!(
            parse_config_duration(bad).is_err(),
            "expected error for duration {bad:?}"
        );
    });

    let toml = r#"
[server]
public_base_url = "https://ctx.example.com"
db_statement_timeout = "1500ms"
db_file_statement_timeout = "45s"
mcp_request_timeout = "PT45S"
file_request_timeout = "3m"
trash_days = 7

[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "myctx-console"

[auth.sessions]
idle_ttl = "7d"
absolute_ttl = "30d"
eligibility_recheck_ttl = "1d"
fresh_auth_ttl = "10m"

[files]
blob_dir = "/tmp/lc-blobs"
download_ttl = "20m"
upload_ttl = "15m"
multipart_session_ttl = "2d"

[connectors]
default_poll_interval = "10m"

[worker]
poll_interval = "5s"
"#;
    let cfg = Config::from_toml_and_secrets(toml, RuntimeSecrets::default())?;
    assert_eq!(
        cfg.server.db_statement_timeout.into_inner(),
        Duration::from_millis(1500)
    );
    assert_eq!(
        cfg.server.db_file_statement_timeout.into_inner(),
        Duration::from_secs(45)
    );
    assert_eq!(
        cfg.server.mcp_request_timeout.into_inner(),
        Duration::from_secs(45)
    );
    assert_eq!(
        cfg.server.file_request_timeout.into_inner(),
        Duration::from_secs(180)
    );
    assert_eq!(cfg.server.trash_days, 7);
    assert_eq!(
        cfg.auth.sessions.idle_ttl.into_inner(),
        Duration::from_secs(604_800)
    );
    assert_eq!(
        cfg.auth.sessions.absolute_ttl.into_inner(),
        Duration::from_secs(2_592_000)
    );
    assert_eq!(
        cfg.auth.sessions.eligibility_recheck_ttl.into_inner(),
        Duration::from_secs(86_400)
    );
    assert_eq!(
        cfg.auth.sessions.fresh_auth_ttl.into_inner(),
        Duration::from_secs(600)
    );
    assert_eq!(
        cfg.files.download_ttl.into_inner(),
        Duration::from_secs(1_200)
    );
    assert_eq!(cfg.files.upload_ttl.into_inner(), Duration::from_secs(900));
    assert_eq!(
        cfg.files.multipart_session_ttl.into_inner(),
        Duration::from_secs(172_800)
    );
    assert_eq!(
        cfg.connectors.default_poll_interval.into_inner(),
        Duration::from_secs(600)
    );
    assert_eq!(
        cfg.worker.poll_interval.into_inner(),
        Duration::from_secs(5)
    );

    // Removed legacy numeric keys must fail closed under deny_unknown_fields.
    [
        "[server]\npublic_base_url = \"https://ctx.example.com\"\ndb_statement_timeout_ms = 10000\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n",
        "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n[auth.sessions]\nidle_ttl_secs = 604800\n",
        "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n[files]\ndownload_ttl_secs = 900\n",
        "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n[connectors]\npoll_tick_secs = 30\n",
    ]
    .into_iter()
    .for_each(|legacy| {
        assert!(
            Config::from_toml_and_secrets(legacy, RuntimeSecrets::default()).is_err(),
            "expected legacy key rejection for:\n{legacy}"
        );
    });

    Ok(())
}

/// Everything after the address would land behind it, as in `https://ctx.example.com/?a/mcp`.
#[rstest]
#[case(
    "https://ctx.example.com/?a=DEMO",
    "must not have a query or a fragment."
)]
#[case("https://ctx.example.com/?", "must not have a query or a fragment.")]
#[case(
    "https://ctx.example.com/#DEMO",
    "must not have a query or a fragment."
)]
#[case("https://DEMO@ctx.example.com", "must not have a login.")]
#[case("https://:DEMO@ctx.example.com", "must not have a login.")]
#[case(
    "https://ctx.example.com/DEMO",
    "must not have a path, because myctx needs a host name of its own."
)]
#[case("http://demo.example.com", "must start with https://")]
#[case("DEMO", "must be an address that starts with https://")]
fn the_public_address_is_only_an_address(
    #[case] address: &str,
    #[case] reason: &str,
) -> Result<()> {
    let toml = format!(
        "[server]\npublic_base_url = \"{address}\"\n[auth.provider]\nissuer = \"https://id.example.com\"\nclient_id = \"myctx\"\n"
    );
    let loaded = Config::from_toml_and_secrets(&toml, RuntimeSecrets::default());
    let reason = format!("line 2, column 19: server.public_base_url: {reason}");
    refused_without_the_secret(loaded, &reason)
}

#[rstest]
#[case::number(
    "[server]\ntrash_days = 'DEMO'",
    "line 2, column 14: server.trash_days: has a value of the wrong kind"
)]
#[case::large_number(
    "[server]\ntrash_days = 7341000",
    "line 2, column 14: server.trash_days: has a value that does not fit"
)]
#[case::larger_than_any(
    "[server]\ntrash_days = 73410000000000000000000",
    "line 2, column 14: server.trash_days: has a value that does not fit"
)]
#[case::yes_or_no(
    "[server]\npublic_tool_list = 'DEMO'",
    "line 2, column 20: server.public_tool_list: has a value of the wrong kind"
)]
#[case::text(
    "[server]\npublic_base_url = 7341",
    "line 2, column 19: server.public_base_url: has a value of the wrong kind"
)]
#[case::address(
    "[server]\nbind_addr = 'DEMO'",
    "line 2, column 13: server.bind_addr: "
)]
#[case::table(
    "server = 'DEMO'",
    "line 1, column 10: server: has a value of the wrong kind"
)]
#[case::list(
    "[server.origins]\nadditional = 'DEMO'",
    "line 2, column 14: server.origins.additional: has a value of the wrong kind"
)]
#[case::origin(
    "[server.origins]\nadditional = ['https://a.example', 'https://a.example/DEMO']",
    "line 2, column 36: server.origins.additional, entry 2: must not have a path."
)]
#[case::choice(
    "[auth.provider]\nclient_auth = 'DEMO'",
    "line 2, column 15: auth.provider.client_auth: must be one of: none, client_secret_basic, client_secret_post"
)]
#[case::registration(
    "[auth.provider]\nregistration = 'DEMO'",
    "line 2, column 16: auth.provider.registration: must be one of: "
)]
#[case::in_a_list(
    "[[auth.providers]]\nissuer = 'https://a.example'\nclient_id = 'a'\n[[auth.providers]]\nissuer = 'DEMO'",
    "line 5, column 10: auth.providers[1].issuer: "
)]
#[case::internal_url(
    "[auth.provider]\ninternal_url = 'http://a.example/DEMO'",
    "line 2, column 16: auth.provider.internal_url: must not have a path."
)]
#[case::introspection_url(
    "[auth.external_as]\nintrospection_url = 'http://a.example/DEMO'",
    "line 2, column 21: auth.external_as.introspection_url: must start with https://"
)]
#[case::scopes_as_a_text(
    "[auth.external_as]\nscopes_supported = 'openid DEMO'",
    "line 2, column 20: auth.external_as.scopes_supported: entry 2: must be one of "
)]
#[case::kind_of_store(
    "[files.stores.one]\ntype = 'DEMO'",
    "line 2, column 8: files.stores.one.type: must be one of: local, s3"
)]
#[case::s3_login(
    "[files.stores.one]\nendpoint = 'https://DEMO@s3.example.com'",
    "line 2, column 12: files.stores.one.endpoint: must not have a login."
)]
#[case::s3_query(
    "[files.stores.one]\nendpoint = 'https://s3.example.com/?key=DEMO'",
    "line 2, column 12: files.stores.one.endpoint: must not have a query or a fragment."
)]
#[case::s3_fragment(
    "[files.stores.one]\nendpoint = 'https://s3.example.com/#DEMO'",
    "line 2, column 12: files.stores.one.endpoint: must not have a query or a fragment."
)]
#[case::encryption(
    "[files.stores.one.encryption]\nmode = 'DEMO'",
    "line 2, column 8: files.stores.one.encryption.mode: must be one of: encrypted"
)]
#[case::active_generation(
    "[files.stores.one.encryption]\nactive_gen = 'DEMO7341'",
    "line 2, column 14: files.stores.one.encryption.active_gen: has a value of the wrong kind"
)]
#[case::generation_id(
    "[[files.stores.one.encryption.generations]]\nid = 'DEMO7341'",
    "line 2, column 6: files.stores.one.encryption.generations[0].id: has a value of the wrong kind"
)]
#[case::name_of_a_store(
    "[files.stores.'DEMO 7341']\ntype = 'local'",
    "line 1, column 15: files.stores, entry 1: store name"
)]
#[case::quotas(
    "[quotas]\nperiod = 'DEMO'",
    "line 2, column 10: quotas.period: must be one of: "
)]
#[case::unknown_setting(
    "[server]\n\n  'DEMO-secret' = true",
    "line 3, column 3: server: unknown field, expected one of: "
)]
#[case::duplicate_key(
    "'DEMO-secret' = 1\n'DEMO-secret' = 2",
    "line 2, column 1: duplicate key"
)]
#[case::broken_toml("[server]\npublic_base_url = 'DEMO", "line 2, column 24:")]
#[case::missing_store_type(
    "[files.stores.'DEMO-secret']",
    "line 1, column 15: files.stores, entry 1: store name"
)]
#[case::bad_store_type(
    "[files.stores.one]\ntype = 'local'\n[files.stores.\"DEMO\\nsecret\"]\ntype = 'wrong'",
    "line 3, column 15: files.stores, entry 2: store name"
)]
#[case::store_name_with_white_space(
    "[files.stores.\"\\none\\n\"]\ntype = 'DEMO'",
    "line 2, column 8: files.stores.one.type: must be one of: local, s3"
)]
#[case::stores_as_text(
    "[files]\nstores = 'DEMO'",
    "line 2, column 10: files.stores: has a value of the wrong kind, expected a table of stores"
)]
#[case::unknown_provider_setting(
    "[embeddings.profiles.default]\nprovider = 'bge-m3'\n'DEMO-key' = 7341-01-01",
    "line 3, column 1: embeddings.profiles.default: unknown field, expected one of: host, token"
)]
#[case::multiline_list(
    "[connectors]\nallowed_private_hosts = [\n  'mail.example.com',\n  'DEMO host',\n]",
    "line 4, column 3: connectors.allowed_private_hosts, entry 2: a host must be a name"
)]
#[case::store_id(
    "[files.stores.one.encryption]\nstore_id = 'DEMO'",
    "line 2, column 12: files.stores.one.encryption.store_id: "
)]
#[case::wrong_kind_for_optional_text(
    "[auth.provider]\ninternal_url = 7341",
    "line 2, column 16: auth.provider.internal_url: has a value of the wrong kind"
)]
#[case::date(
    "[server]\ntrash_days = 7341-01-01",
    "line 2, column 14: server.trash_days: has a value of the wrong kind"
)]
#[case::float(
    "[server]\ntrash_days = 7341.5",
    "line 2, column 14: server.trash_days: has a value of the wrong kind"
)]
fn a_secret_in_the_file_is_named_by_its_place(
    #[case] toml: &str,
    #[case] reason: &str,
) -> Result<()> {
    assert!(toml.contains("DEMO") || toml.contains("7341"));
    let loaded = Config::from_toml_and_secrets(toml, RuntimeSecrets::default());
    refused_without_the_secret(loaded, reason)
}

#[rstest]
#[case::client_id(
    "[auth.provider]\nclient_id = ' '",
    "line 2, column 13: auth.provider.client_id: "
)]
#[case::console_scope(
    "[auth.external_as]\ndefault_scopes = ['console:full']",
    "line 2, column 19: auth.external_as.default_scopes, entry 1: must be one of "
)]
#[case::folder(
    "[files]\nblob_dir = ''",
    "line 2, column 12: files.blob_dir: must be the path of a folder."
)]
#[case::folder_of_a_store(
    "[files.stores.one]\ntype = 'local'\nblob_dir = ''",
    "line 3, column 12: files.stores.one.blob_dir: must be the path of a folder."
)]
#[case::generation(
    "[[files.stores.one.encryption.generations]]\nid = 0",
    "line 2, column 6: files.stores.one.encryption.generations[0].id: must be at least 1, not 0."
)]
#[case::active_generation(
    "[files.stores.one.encryption]\nactive_gen = 0",
    "line 2, column 14: files.stores.one.encryption.active_gen: must be at least 1, not 0."
)]
fn a_wrong_setting_is_named_by_its_place(#[case] toml: &str, #[case] reason: &str) -> Result<()> {
    let error = parse_toml::<RawConfig>(toml)
        .err()
        .context("it was accepted")?;
    let shown = format!("{error:#}");
    assert!(shown.starts_with(reason), "{shown}");
    Ok(())
}

#[rstest]
#[case::capitals("ONE")]
#[case::whitespace("' one '")]
fn repeated_store_points_to_the_second_name(#[case] second: &str) -> Result<()> {
    let settings =
        format!("[files.stores.one]\ntype = 'local'\n[files.stores.{second}]\ntype = 'local'");
    let error = parse_toml::<RawConfig>(&settings)
        .err()
        .context("one store replaced another")?;
    assert_eq!(
        format!("{error:#}"),
        "line 3, column 15: files.stores, entry 2: two stores have the same name after trimming whitespace and ignoring case"
    );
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
fn typed_url_config_fields_preserve_canonical_origin_and_host() -> Result<()> {
    let toml = r#"
[server]
public_base_url = "https://Ctx.Example.com:8443///"

[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
internal_url = "http://127.0.0.1:8080/"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
introspect = true
introspection_url = "http://127.0.0.1:8080/oauth/introspect"
introspection_client_id = "myctx-rs"
introspection_client_secret = "DEMO-introspect"
scopes_supported = ["openid", "email", "groups"]
required_scopes = ["openid"]
"#;
    let cfg = Config::from_toml_and_secrets(toml, RuntimeSecrets::default())?;

    assert_eq!(
        cfg.server.public_base_url_trimmed(),
        "https://ctx.example.com:8443"
    );
    assert_eq!(cfg.server.public_host()?, "ctx.example.com:8443");
    assert_eq!(
        cfg.auth.providers[0].internal_url_trimmed(),
        Some("http://127.0.0.1:8080")
    );
    assert_eq!(
        cfg.auth
            .external_as
            .introspection_url
            .as_ref()
            .map(|url| url.as_ref().as_str()),
        Some("http://127.0.0.1:8080/oauth/introspect")
    );
    Ok(())
}

#[test]
fn the_old_names_of_the_connected_account_settings_mean_the_new_ones() -> anyhow::Result<()> {
    let load = |connectors: &str| {
        let toml = format!(
            "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n{connectors}"
        );
        Config::from_toml_and_secrets(&toml, RuntimeSecrets::default())
    };
    let rest =
        "enabled = false\npoll_tick = \"45s\"\nallowed_private_hosts = [\"mail.example.com\"]\n";
    let new = load(&format!(
        "[connectors]\nmax_connected_accounts_per_user = 7\n{rest}"
    ))?;
    assert_eq!(
        new.connectors.max_connected_accounts_per_user.into_inner(),
        7
    );
    ["plugins", "sources"].into_iter().try_for_each(|name| {
        let old = load(&format!("[{name}]\nmax_{name}_per_user = 7\n{rest}"))?;
        assert_eq!(
            format!("{:?}", old.connectors),
            format!("{:?}", new.connectors)
        );
        let both =
            format!("[connectors]\nmax_connected_accounts_per_user = 7\nmax_{name}_per_user = 7\n");
        assert!(load(&both).is_err(), "{name}");
        anyhow::Ok(())
    })?;

    [
        ["connectors", "sources"],
        ["connectors", "plugins"],
        ["plugins", "sources"],
    ]
    .into_iter()
    .for_each(|[one, other]| {
        let both = load(&format!(
            "[{one}]\nenabled = true\n[{other}]\nenabled = true\n"
        ));
        let error = both.err().map(|err| err.to_string()).unwrap_or_default();
        assert!(
            error.contains(&format!("both [{one}] and [{other}]")),
            "{error}"
        );
    });
    Ok(())
}

#[test]
fn an_allowed_private_host_that_is_none_is_refused_without_showing_it() -> anyhow::Result<()> {
    let load = |hosts: &str| {
        let toml = format!(
            "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n[connectors]\nallowed_private_hosts = {hosts}"
        );
        Config::from_toml_and_secrets(&toml, RuntimeSecrets::default())
    };
    let good = load(r#"[" Mail.Example ", "10.0.0.7", "[fd00::1]", "fd00::2"]"#)?;
    assert_eq!(good.connectors.allowed_private_hosts.len(), 4);
    [
        "",
        "[mail.example]",
        "mail.example:993",
        "10.0.0.0/24",
        "https://alice:made-up-secret@paperless.example",
    ]
    .into_iter()
    .for_each(|host| {
        let error = load(&format!("[\"10.0.0.7\", \"{host}\"]"))
            .err()
            .map(|err| format!("{err:#}"))
            .unwrap_or_default();
        assert!(
            error.contains("line 7, column 38: connectors.allowed_private_hosts, entry 2: a host must be a name"),
            "{error}"
        );
        assert!(!error.contains("made-up-secret"), "{error}");
        assert!(host.is_empty() || !error.contains(host), "{error}");
    });
    Ok(())
}

#[test]
fn connected_accounts_are_on_with_a_key_unless_the_settings_say_otherwise() {
    [
        (None, true, true),
        (None, false, false),
        (Some(false), true, false),
        (Some(true), false, true),
    ]
    .into_iter()
    .for_each(|(enabled, database_has_key, on)| {
        let connectors = ConnectorsConfig {
            enabled,
            ..Default::default()
        };
        assert_eq!(connectors.are_on(database_has_key), on, "{enabled:?}");
    });
}

/// Settings with these lines in `[server]` and these sections.
pub fn test_config(server: &str, sections: &str, secrets: RuntimeSecrets) -> Result<Config> {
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
#[case(
    "https://one.example.com",
    "auth.providers[1] has the id of an earlier provider"
)]
#[case(
    "https://two.example.com/DEMO",
    "auth.providers[1] has the issuer of an earlier provider"
)]
fn two_equal_providers_are_named_by_their_place(
    #[case] first: &str,
    #[case] reason: &str,
) -> Result<()> {
    let id = if first.contains("one") {
        "demo7341"
    } else {
        "other"
    };
    let toml = format!(
        r#"
[server]
public_base_url = "https://ctx.example.com"
[[auth.providers]]
id = "{id}"
issuer = "{first}"
client_id = "myctx"
[[auth.providers]]
id = "demo7341"
issuer = "https://two.example.com/DEMO"
client_id = "myctx"
"#
    );
    let error = Config::from_toml_and_secrets(&toml, RuntimeSecrets::default())
        .err()
        .context("accepted a repeated provider")?;
    assert_eq!(format!("{error:#}"), reason);
    Ok(())
}

/// What the administrator sees when the server does not start.
fn refusal(sections: &str) -> Result<String> {
    let refused = test_config("", sections, RuntimeSecrets::default()).err();
    let error = refused.with_context(|| format!("accepted: {sections}"))?;
    Ok(format!("{error:?}"))
}

/// The accepted lines are the ends of each limit, with what else they need. The refused values are
/// just outside, with the text that says so.
#[rstest]
#[case("connectors", "max_message_bytes", &["65536"], &[("65535", "must be at least 65536, not 65535.")])]
#[case("connectors", "max_initial_messages", &["1", "500"], &[("0", "must be between 1 and 500, not 0."), ("501", "must be between 1 and 500, not 501.")])]
#[case("connectors", "max_connected_accounts_per_user", &["1", "100"], &[("0", "must be between 1 and 100, not 0."), ("101", "must be between 1 and 100, not 101.")])]
#[case("plugins", "max_plugins_per_user", &["1", "100"], &[("0", "must be between 1 and 100, not 0."), ("101", "must be between 1 and 100, not 101.")])]
#[case("sources", "max_sources_per_user", &["1", "100"], &[("0", "must be between 1 and 100, not 0."), ("101", "must be between 1 and 100, not 101.")])]
#[case("connectors", "default_poll_interval", &["'1m'", "'24h'"], &[("'59s'", "must be between 1m and 24h, not 59s."), ("'24h 1s'", "must be between 1m and 24h, not 24h 1s.")])]
#[case("sources", "default_poll_interval", &["'1m'", "'1d'"], &[("'59s'", "must be between 1m and 24h, not 59s."), ("'1d 1s'", "must be between 1m and 24h, not 24h 1s.")])]
#[case("worker", "poll_interval", &["'1s'", "'30s'"], &[("'999ms'", "must be between 1s and 30s, not 999ms."), ("'31s'", "must be between 1s and 30s, not 31s.")])]
#[case("files", "max_blob_bytes", &["1\nmax_direct_upload_bytes = 1"], &[("0", "must be at least 1, not 0.")])]
#[case("files", "max_direct_upload_bytes", &["1"], &[("0", "must be at least 1, not 0.")])]
#[case("files", "max_concurrent_transfers", &["1"], &[("0", "must be at least 1, not 0.")])]
#[case("files", "max_open_uploads_per_user", &["1", "100"], &[("0", "must be between 1 and 100, not 0."), ("101", "must be between 1 and 100, not 101.")])]
#[case("files", "upload_cutoff_bytes", &["1", "16777216"], &[("0", "must be between 1 and 16777216, not 0."), ("16777217", "must be between 1 and 16777216, not 16777217.")])]
#[case("files", "multipart_chunks_per_part", &["5", "5119\nmax_proxied_chunks_per_part = 5119"], &[("4", "must be between 5 and 5119, not 4."), ("5120", "must be between 5 and 5119, not 5120.")])]
#[case("files", "max_proxied_chunks_per_part", &["5\nmultipart_chunks_per_part = 5", "5119"], &[("4", "must be between 5 and 5119, not 4."), ("5120", "must be between 5 and 5119, not 5120.")])]
#[case("files", "download_ttl", &["'1s'", "'1h'"], &[("'999ms'", "must be between 1s and 1h, not 999ms."), ("'1h 1s'", "must be between 1s and 1h, not 1h 1s.")])]
#[case("files", "upload_ttl", &["'1s'", "'30d'"], &[("'0s'", "must be at least 1s, not 0s."), ("'999ms'", "must be at least 1s, not 999ms.")])]
#[case("files", "max_capabilities", &["1"], &[("0", "must be at least 1, not 0.")])]
#[case("files", "multipart_session_ttl", &["'1m'", "'7d'"], &[("'59s'", "must be between 1m and 7d, not 59s."), ("'7d 1s'", "must be between 1m and 7d, not 168h 1s.")])]
#[case("auth.sessions", "idle_ttl", &["'1s'"], &[("'999ms'", "must be at least 1s, not 999ms.")])]
#[case("auth.sessions", "fresh_auth_ttl", &["'1s'"], &[("'999ms'", "must be at least 1s, not 999ms.")])]
#[case("auth.sessions", "eligibility_recheck_ttl", &["'1s'"], &[("'999ms'", "must be at least 1s, not 999ms.")])]
#[case(
    "auth.sessions",
    "absolute_ttl",
    &["'1s'\nidle_ttl = '1s'\nfresh_auth_ttl = '1s'\neligibility_recheck_ttl = '1s'"],
    &[("'999ms'", "must be at least 1s, not 999ms.")]
)]
fn a_setting_has_a_limit(
    #[case] table: &str,
    #[case] setting: &str,
    #[case] accepted: &[&str],
    #[case] refused: &[(&str, &str)],
) -> Result<()> {
    accepted.iter().try_for_each(|value| {
        let lines = format!("[{table}]\n{setting} = {value}");
        test_config("", &lines, RuntimeSecrets::default()).map(drop)
    })?;
    refused.iter().try_for_each(|(value, text)| {
        let error = refusal(&format!("[{table}]\n{setting} = {value}"))?;
        assert!(error.contains(setting), "{error}");
        assert!(error.contains(text), "{error}");
        Ok(())
    })
}

#[rstest]
#[case("db_max_connections", &["1", "18"], &[("0", "must be at least 1, not 0.")])]
#[case("db_file_pool_connections", &["1", "12"], &[("0", "must be at least 1, not 0.")])]
#[case("db_statement_timeout", &["'0s'", "'1ms'", "'24h'"], &[("'999us'", "must be between 1ms and 24h, or 0s for no limit, not 999µs."), ("'24h 1ms'", "must be between 1ms and 24h, or 0s for no limit, not 24h 1ms.")])]
#[case("db_file_statement_timeout", &["'0s'", "'1ms'", "'24h'"], &[("'999us'", "must be between 1ms and 24h, or 0s for no limit, not 999µs."), ("'24h 1ms'", "must be between 1ms and 24h, or 0s for no limit, not 24h 1ms.")])]
#[case("mcp_max_concurrent", &["1"], &[("0", "must be at least 1, not 0.")])]
#[case("mcp_request_timeout", &["'1ns'"], &[("'0s'", "must be more than 0, not 0s.")])]
#[case("file_request_timeout", &["'1ns'"], &[("'0s'", "must be more than 0, not 0s.")])]
fn a_setting_of_the_server_has_a_limit(
    #[case] setting: &str,
    #[case] accepted: &[&str],
    #[case] refused: &[(&str, &str)],
) -> Result<()> {
    let load = |value: &str| {
        test_config(
            &format!("{setting} = {value}"),
            "",
            RuntimeSecrets::default(),
        )
    };
    accepted
        .iter()
        .try_for_each(|value| load(value).map(drop))?;
    refused.iter().try_for_each(|(value, text)| {
        let error = format!("{:?}", load(value).err().context("accepted")?);
        assert!(error.contains(setting), "{error}");
        assert!(error.contains(text), "{error}");
        Ok(())
    })
}

#[test]
fn a_session_ends_at_the_latest_with_its_sign_in() -> Result<()> {
    let error = refusal("[auth.sessions]\nidle_ttl = '30d'\nabsolute_ttl = '7d'")?;
    let text = "auth.sessions.idle_ttl must be at most absolute_ttl, which is 7d, not 30d";
    assert!(error.contains(text), "{error}");
    Ok(())
}

#[test]
fn both_pools_together_stay_below_the_limit_of_the_proxy() {
    let load = |main: u32, files: u32| {
        let server = format!("db_max_connections = {main}\ndb_file_pool_connections = {files}");
        test_config(&server, "", RuntimeSecrets::default())
    };
    assert!(load(18, 2).is_ok());
    assert!(load(18, 3).is_err());
    assert!(load(u32::MAX, 1).is_err(), "the sum does not fit into u32");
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

#[cfg(unix)]
#[rstest]
#[case::main_key("MYCTX_MAIN_KEY_FILE")]
#[case::store_keys("MYCTX_STORE_MYB2_IDENTITIES_FILE")]
#[case::shared_store_keys("MYCTX_BLOBS_IDENTITIES_FILE")]
fn a_secret_that_others_can_read_is_refused_at_the_start(#[case] variable: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir()?;
    let (private, _public) = new_identity()?;
    let secret = private.as_ref().expose();
    let path = secret_file(&dir, "secret", secret)?;
    let encrypted = encrypted_stores(&[&StoreName::try_new("myb2")?]);
    let load =
        || load_runtime_secrets_with(&encrypted, |name| (name == variable).then(|| path.clone()));
    load()?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
    let error = load()
        .err()
        .context("a file that others can read was used")?;
    let shown = format!("{error:#}");
    assert!(
        shown.contains(variable) && !shown.contains(&path),
        "{shown}"
    );
    assert!(shown.contains("0444") && shown.contains("0600"), "{shown}");
    assert!(!shown.contains(secret), "{shown}");
    Ok(())
}

/// Without this, a server with the old setting would say that it has no key.
#[rstest]
#[case::key("MYCTX_SERVER_KEY", "MYCTX_MAIN_KEY")]
#[case::file("MYCTX_SERVER_KEY_FILE", "MYCTX_MAIN_KEY_FILE")]
fn the_old_name_of_the_main_key_is_refused(#[case] old: &str, #[case] new: &str) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let ((old_key, _), (new_key, new_public)) = (new_identity()?, new_identity()?);
    let value = |name: &str, key: &str| -> Result<String> {
        if new.ends_with("_FILE") {
            secret_file(&dir, name, key)
        } else {
            Ok(key.to_owned())
        }
    };
    let old_value = value("old", old_key.as_ref().expose())?;
    let new_value = value("new", new_key.as_ref().expose())?;
    let load = |settings: &[(&str, &str)]| {
        load_runtime_secrets_with(&BTreeMap::new(), |asked| {
            settings
                .iter()
                .find(|(name, _)| *name == asked)
                .map(|(_, value)| (*value).to_owned())
        })
    };
    let old = (old, old_value.as_str());
    // Compose passes on a setting that is not in `.env` as an empty one.
    [&[old][..], &[old, (new, "")]]
        .into_iter()
        .try_for_each(|settings| {
            let error = load(settings).err().context("the old name was accepted")?;
            let shown = format!("{error:#}");
            assert!(
                shown.contains(&format!("{} has a new name: {new}.", old.0)),
                "{shown}"
            );
            assert!(!shown.contains(old_key.as_ref().expose()), "{shown}");
            anyhow::Ok(())
        })?;
    let both = load(&[old, (new, &new_value)])?;
    let main_key = both.main_key.context("no main key")?;
    assert_eq!(main_key.recipients()?, [new_public]);
    assert!(load(&[])?.main_key.is_none());
    Ok(())
}

/// The container setups always name a file, also if the person has set a key.
#[test]
fn a_main_key_that_a_person_sets_counts_before_the_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let ((in_file, file_public), (set, set_public)) = (new_identity()?, new_identity()?);
    let file = secret_file(&dir, "main_key", in_file.as_ref().expose())?;
    let missing = dir.path().join("missing").display().to_string();
    let set = set.as_ref().expose();
    let settings = |value: &str, file: &str| {
        let (value, file) = (value.to_owned(), file.to_owned());
        move |name: &str| match name {
            "MYCTX_MAIN_KEY" => Some(value.clone()),
            "MYCTX_MAIN_KEY_FILE" => Some(file.clone()),
            _ => None,
        }
    };
    // Compose passes on a setting that is not in `.env` as an empty one.
    [
        (set, &file, Some(&set_public), false),
        (set, &missing, Some(&set_public), false),
        ("", &file, Some(&file_public), false),
        ("", &missing, None, true),
        // Tests run in the folder of the crate. This file has no key, but the relative path to it is fine.
        ("", &"Cargo.toml".to_owned(), None, false),
    ]
    .into_iter()
    .try_for_each(|(value, file, public, is_missing)| {
        let lookup = settings(value, file);
        let found = missing_main_key_file_with(&lookup)?;
        assert_eq!(found, is_missing.then(|| PathBuf::from(file)));
        let key = find_main_key(&lookup);
        match public {
            Some(public) => {
                let key = key?.context("no main key")?;
                assert_eq!(key.recipients()?, std::slice::from_ref(public));
            }
            None => assert!(key.is_err()),
        }
        anyhow::Ok(())
    })
}

/// `myctx db migrate` shows the path of a missing file or makes it, so it must not get the key itself.
#[test]
fn a_main_key_in_place_of_its_file_is_not_shown() -> Result<()> {
    let (key, _) = new_identity()?;
    let key = key.as_ref().expose();
    let lookup = |name: &str| (name == "MYCTX_MAIN_KEY_FILE").then(|| key.to_owned());
    let errors = [
        missing_main_key_file_with(&lookup).err(),
        find_main_key(&lookup).err(),
    ];
    errors.into_iter().try_for_each(|err| {
        let err = format!("{:#}", err.context("it took the key for a path")?);
        assert!(
            err.contains("MYCTX_MAIN_KEY_FILE"),
            "the setting is not named"
        );
        assert!(!err.contains(key), "the error shows the key");
        anyhow::Ok(())
    })
}

/// `takes_old` is whether a classical key is enough. No key takes a text that is not a key.
#[rstest]
#[case::main_key("MYCTX_MAIN_KEY", "legacy-read-only", false)]
#[case::new_store("MYCTX_STORE_LOCAL_ENC_IDENTITIES", "pq-required", false)]
#[case::all_stores("MYCTX_BLOBS_IDENTITIES", "pq-required", false)]
#[case::old_store("MYCTX_STORE_LOCAL_ENC_IDENTITIES", "legacy-read-only", true)]
fn a_wrong_private_key_is_refused_at_the_start(
    #[case] variable: &str,
    #[case] policy: &str,
    #[case] takes_old: bool,
) -> Result<()> {
    let public = myctx_test_basics::test_pq_age_recipient(81)?;
    let id = StoreId::now_v7().to_string();
    // An old store cannot be the default one.
    let toml = wrap_files_toml(&format!(
        "[files]\ndefault_store = \"local\"\n[files.stores.local]\ntype = \"local\"\nblob_dir = \"/tmp/lc-plain\"\n{}",
        local_enc_store_block("local_enc", "/tmp/lc-keys", &id, &public, policy),
    ));
    let config = Config::from_toml_and_secrets(&toml, store_test_secrets(&["local_enc"])?)?;
    let load = |name: &str, value: &str| {
        load_runtime_secrets_with(&config.files.encrypted_stores(), |asked| {
            (asked == name).then(|| value.to_owned())
        })
    };
    let dir = tempfile::tempdir()?;
    let file_variable = format!("{variable}_FILE");
    let refused = |key: &str| {
        let file = secret_file(&dir, "key", key)?;
        [(variable, key), (file_variable.as_str(), file.as_str())]
            .into_iter()
            .try_for_each(|(name, value)| {
                let error = load(name, value).err().context("a wrong key was used")?;
                let shown = format!("{error:#}");
                assert!(shown.contains(name) && !shown.contains(key), "{shown}");
                assert_eq!(shown.contains(&file), value == file, "{shown}");
                anyhow::Ok(())
            })
    };
    refused("DEMO-not-a-key")?;
    let old = myctx_test_basics::test_encode_bech32("age-secret-key-", &[7; 32])?.to_uppercase();
    if takes_old {
        load(variable, &old)?;
        return Ok(());
    }
    refused(&old)
}

/// The cases below add tables, and these two are always there.
#[test]
fn the_address_of_the_database_and_the_secret_of_the_first_provider_count() -> Result<()> {
    let with_address = base_toml("").replace("[server]", "[server]\ndb_url = \"DEMO-address\"");
    assert!(parse_toml::<RawConfig>(&with_address)?.has_secret());
    let has_secret =
        |client| anyhow::Ok(parse_toml::<RawConfig>(&toml_with(client, ""))?.has_secret());
    assert!(has_secret("client_secret = \"DEMO-secret\"")?);
    assert!(!has_secret("")?);
    Ok(())
}

const TOKEN: &str =
    "[embeddings.profiles.default]\nprovider='bge-m3'\nhost='novita'\ntoken='DEMO-token'";

#[cfg(unix)]
#[rstest]
#[case::only_the_owner(0o600, TOKEN, true)]
#[case::the_group(0o640, TOKEN, true)]
#[case::everybody(0o644, TOKEN, false)]
#[case::everybody_can_write(0o602, TOKEN, false)]
#[case::s3(
    0o644,
    "[files.stores.myb2]\ntype='s3'\nendpoint='https://s3.example.com'\nregion='r'\nbucket='bkt'\nsecret_access_key='DEMO-secret'\n[files.stores.myb2.encryption]\nmode='encrypted'\nrecipients=[]",
    false
)]
#[case::introspection(0o644, "introspection_client_secret='DEMO-secret'", false)]
#[case::sign_in(
    0o644,
    "[[auth.providers]]\nissuer='https://id.example.com'\nclient_id='two'\nclient_secret='DEMO-secret'",
    false
)]
#[case::no_secret(0o644, "", true)]
fn a_config_with_a_secret_is_not_open_to_everybody(
    #[case] mode: u32,
    #[case] settings: &str,
    #[case] allowed: bool,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir()?;
    let path = secret_file(&dir, "config.toml", &base_toml(settings))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    let config = Config::read_config_from(Err(std::env::VarError::NotPresent), Some(path.clone()))?;
    let raw: RawConfig = parse_toml(&config.contents)?;
    let checked = config.refuse_open_secret(raw.has_secret());
    assert_eq!(checked.is_ok(), allowed);
    if let Err(error) = checked {
        let shown = format!("{error:#}");
        assert!(shown.contains(&path) && !shown.contains("DEMO"), "{shown}");
    }
    Ok(())
}
