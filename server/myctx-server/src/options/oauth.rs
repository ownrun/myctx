use myctx_config::{ClientAuthMethod, Config, OidcProviderConfig};
use myctx_identity::options::{
    self, ExternalAsOptions, IntrospectionClientSecret, OAuthOptions, OidcClientSecret,
    ProviderOptions, SessionOptions,
};

pub fn oauth_options(config: &Config) -> OAuthOptions {
    let external_as = &config.auth.external_as;
    let sessions = config.auth.sessions;
    OAuthOptions {
        public_base_url: config.server.public_base_url_trimmed().to_owned(),
        mcp_resource: config.server.mcp_resource_uri(),
        providers: config
            .auth
            .providers()
            .iter()
            .map(|provider| provider_options(config, provider))
            .collect(),
        external_as: ExternalAsOptions {
            provider_id: external_as.provider_id.clone(),
            required_scopes: external_as.required_scopes.clone(),
            default_scopes: external_as.default_scopes.clone(),
            introspect: external_as.introspect,
            introspection_url: external_as.introspection_url.clone(),
            introspection_client_id: external_as.introspection_client_id.clone(),
            introspection_client_secret: config
                .secrets
                .introspection_client_secret()
                .cloned()
                .map(IntrospectionClientSecret::new),
        },
        sessions: SessionOptions {
            idle_ttl: sessions.idle_ttl.into_inner(),
            absolute_ttl: sessions.absolute_ttl.into_inner(),
            eligibility_recheck_ttl: sessions.eligibility_recheck_ttl.into_inner(),
            fresh_auth_ttl: sessions.fresh_auth_ttl.into_inner(),
        },
    }
}

fn provider_options(config: &Config, provider: &OidcProviderConfig) -> ProviderOptions {
    ProviderOptions {
        id: provider.id.clone(),
        display_name: provider.display_name.clone(),
        issuer: provider.issuer.clone(),
        client_id: provider.client_id.clone(),
        client_auth: match provider.client_auth {
            ClientAuthMethod::None => options::ClientAuthMethod::None,
            ClientAuthMethod::ClientSecretBasic => options::ClientAuthMethod::ClientSecretBasic,
            ClientAuthMethod::ClientSecretPost => options::ClientAuthMethod::ClientSecretPost,
        },
        client_secret: config
            .secrets
            .oidc_client_secret(provider.id.as_str())
            .cloned()
            .map(OidcClientSecret::new),
        scopes: provider.scopes.clone(),
        registration: provider.registration,
        groups_claim: provider.groups_claim.clone(),
        allowed_groups: provider.allowed_groups.clone(),
        backchannel_logout: provider.backchannel_logout,
        rp_initiated_logout: provider.rp_initiated_logout,
        internal_url: provider.internal_url.clone(),
        forward_public_host: provider.forward_public_host,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use myctx_config::RuntimeSecrets;
    use myctx_secret::SecretText;
    use myctx_types::ProviderRegistrationMode;

    use super::*;

    // No value here is the default, so a setting that gets lost on its way changes the result.
    const SETTINGS: &str = r#"
[server]
public_base_url = "https://ctx.example.com/"

[[auth.providers]]
id = "first"
display_name = "First"
issuer = "https://first.example.com/auth"
client_id = "first-client"
client_auth = "client_secret_basic"
client_secret_env = "FIRST_SECRET"
scopes = ["openid", "roles"]
registration = "group"
groups_claim = "realm_access.roles"
allowed_groups = ["family"]
backchannel_logout = true
rp_initiated_logout = false
internal_url = "http://127.0.0.1:8085"
forward_public_host = true

[[auth.providers]]
id = "second"
display_name = "Second"
issuer = "https://second.example.com"
client_id = "second-client"
client_auth = "client_secret_post"
client_secret_env = "SECOND_SECRET"
rp_initiated_logout = true

[[auth.providers]]
id = "third"
issuer = "https://third.example.com"
client_id = "third-client"
backchannel_logout = true

[auth.external_as]
provider = "second"
scopes_supported = ["openid", "context:read", "vault:read"]
required_scopes = ["openid", "vault:read"]
default_scopes = ["context:read"]
introspect = true
introspection_url = "https://second.example.com/introspect"
introspection_client_id = "resource-server"
introspection_client_secret_env = "INTROSPECTION_SECRET"

[auth.sessions]
idle_ttl = "61m"
absolute_ttl = "62m"
eligibility_recheck_ttl = "3m"
fresh_auth_ttl = "4m"
"#;

    fn options() -> anyhow::Result<OAuthOptions> {
        let mut secrets = RuntimeSecrets::empty_for_db_url(
            "postgres://myctx_mcp:db-password@127.0.0.1/context".into(),
        );
        secrets.oidc_client_secrets = [("first", "secret-one"), ("second", "secret-two")]
            .map(|(id, secret)| (id.to_owned(), secret.into()))
            .into();
        secrets.introspection_client_secret = Some("secret-three".into());
        Ok(oauth_options(&Config::from_toml_and_secrets(
            SETTINGS, secrets,
        )?))
    }

    fn secret(value: Option<&impl AsRef<SecretText>>) -> Option<&str> {
        value.map(|secret| secret.as_ref().expose())
    }

    #[test]
    fn options_have_every_value_of_the_settings() -> anyhow::Result<()> {
        let OAuthOptions {
            public_base_url,
            mcp_resource,
            providers,
            external_as,
            sessions,
        } = options()?;
        assert_eq!(public_base_url, "https://ctx.example.com");
        assert_eq!(mcp_resource, "https://ctx.example.com/mcp");

        let [first, second, third] = providers.as_slice() else {
            anyhow::bail!("expected three providers, got {}", providers.len());
        };
        let ProviderOptions {
            id,
            display_name,
            issuer,
            client_id,
            client_auth,
            client_secret,
            scopes,
            registration,
            groups_claim,
            allowed_groups,
            backchannel_logout,
            rp_initiated_logout,
            internal_url,
            forward_public_host,
        } = first;
        assert_eq!(id.as_str(), "first");
        assert_eq!(display_name, "First");
        assert_eq!(issuer.as_str(), "https://first.example.com/auth");
        assert_eq!(client_id, "first-client");
        assert_eq!(*client_auth, options::ClientAuthMethod::ClientSecretBasic);
        assert_eq!(secret(client_secret.as_ref()), Some("secret-one"));
        assert_eq!(scopes, &["openid", "roles"]);
        assert_eq!(*registration, ProviderRegistrationMode::Group);
        assert_eq!(groups_claim, "realm_access.roles");
        assert_eq!(allowed_groups, &["family"]);
        assert!(*backchannel_logout);
        assert!(!*rp_initiated_logout);
        assert_eq!(
            internal_url.as_ref().map(url::Url::as_str),
            Some("http://127.0.0.1:8085/")
        );
        assert!(*forward_public_host);

        // No two of these switches are the same for all providers.
        let switches = [second, third].map(|p| {
            [
                p.backchannel_logout,
                p.rp_initiated_logout,
                p.forward_public_host,
            ]
        });
        assert_eq!(switches, [[false, true, false], [true, false, false]]);

        // Each provider gets its own secret, and one without a secret gets none.
        assert_eq!(second.id.as_str(), "second");
        assert_eq!(
            second.client_auth,
            options::ClientAuthMethod::ClientSecretPost
        );
        assert_eq!(secret(second.client_secret.as_ref()), Some("secret-two"));
        assert_eq!(third.client_auth, options::ClientAuthMethod::None);
        assert_eq!(secret(third.client_secret.as_ref()), None);

        let ExternalAsOptions {
            provider_id,
            required_scopes,
            default_scopes,
            introspect,
            introspection_url,
            introspection_client_id,
            introspection_client_secret,
        } = external_as;
        assert_eq!(provider_id.as_str(), "second");
        assert_eq!(required_scopes, ["openid", "vault:read"]);
        assert_eq!(default_scopes.to_guc_value(), "context:read");
        assert!(introspect);
        assert_eq!(
            introspection_url.as_ref().map(url::Url::as_str),
            Some("https://second.example.com/introspect")
        );
        assert_eq!(introspection_client_id.as_deref(), Some("resource-server"));
        assert_eq!(
            secret(introspection_client_secret.as_ref()),
            Some("secret-three")
        );

        assert_eq!(
            sessions,
            SessionOptions {
                idle_ttl: Duration::from_secs(61 * 60),
                absolute_ttl: Duration::from_secs(62 * 60),
                eligibility_recheck_ttl: Duration::from_secs(3 * 60),
                fresh_auth_ttl: Duration::from_secs(4 * 60),
            }
        );
        Ok(())
    }

    #[test]
    fn debug_output_has_no_secret() -> anyhow::Result<()> {
        let output = format!("{:?}", options()?);
        assert!(output.contains("first-client"));
        ["secret-one", "secret-two", "secret-three", "db-password"]
            .into_iter()
            .for_each(|secret| assert!(!output.contains(secret), "{output}"));
        Ok(())
    }
}
