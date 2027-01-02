use anyhow::Result;
use myctx_config::{Config, RuntimeSecrets};
use myctx_types::Username;
use rstest::rstest;

use crate::fixtures::{base_toml, refused_without_the_secret};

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
#[case::sse(
    "[files.stores.one]\nsse = 'DEMO'",
    "line 2, column 7: files.stores.one.sse: must be one of: none, aes256"
)]
#[case::recipient_policy(
    "[files.stores.one.encryption]\nrecipient_policy = 'DEMO'",
    "line 2, column 20: files.stores.one.encryption.recipient_policy: must be one of: pq-required, legacy-read-only"
)]
fn a_secret_in_the_file_is_named_by_its_place(
    #[case] toml: &str,
    #[case] reason: &str,
) -> Result<()> {
    assert!(toml.contains("DEMO") || toml.contains("7341"));
    let loaded = Config::from_toml_and_secrets(toml, RuntimeSecrets::default());
    refused_without_the_secret(loaded, reason)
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

#[test]
fn positional_settings_refuse_the_first_extra_entry() -> Result<()> {
    let settings = |origins: &str| {
        format!(
            r#"[server]
public_base_url = "https://ctx.example.com"
origins = {origins}

[auth.provider]
issuer = "https://id.example.com"
client_id = "myctx"

[connectors]
poll_tick = [1, 2]
"#
        )
    };
    let valid = settings("['none', []]");
    let config = Config::from_toml_and_secrets(&valid, RuntimeSecrets::default())?;
    assert!(config.server.allowed_origins.is_empty());

    let extra = settings("['none', [],\n  'DEMO', '7341']");
    refused_without_the_secret(
        Config::from_toml_and_secrets(&extra, RuntimeSecrets::default()),
        "line 4, column 3: server.origins, entry 3: extra setting",
    )?;
    // A files-only command still ignores the whole server table.
    Config::from_toml_files_only(&extra)?;
    Ok(())
}
