use anyhow::Result;
use myctx_config::{AuthConfig, Config, RuntimeSecrets};
use myctx_secret::SecretText;
use rstest::rstest;

use crate::fixtures::{refused_without_the_secret, texts, toml_with};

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
