//! Turns the settings of embeddings into the options of `myctx-search` and `myctx-embeddings`.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result};
use myctx_embeddings::{
    BgeM3Provider, EmbeddingProvider, EmbeddingToken, ProviderPlace, TokenFile,
};
use myctx_search::options::{EmbeddingMode, SearchOptions};
use myctx_types::EmbeddingProfile;

use crate::{Config, read_secret_file};

pub fn search_options(config: &Config) -> SearchOptions {
    SearchOptions {
        mode: match config.embeddings.mode {
            crate::EmbeddingMode::Off => EmbeddingMode::Off,
            crate::EmbeddingMode::Fallback => EmbeddingMode::Fallback,
            crate::EmbeddingMode::Hybrid => EmbeddingMode::Hybrid,
        },
        profiles: embedding_profiles(&config.secrets.embedding_profiles),
        limits_embeddings: config.quotas.limits_embeddings(),
    }
}

/// The owner commands read only the profiles, without the other settings.
pub fn embedding_profiles(
    profiles: &BTreeMap<EmbeddingProfile, crate::EmbeddingBackend>,
) -> BTreeMap<EmbeddingProfile, EmbeddingProvider> {
    profiles
        .iter()
        .map(|(name, backend)| (name.clone(), embedding_backend(backend)))
        .collect()
}

pub(crate) fn read_token_file(path: &Path) -> Result<EmbeddingToken> {
    let token = read_secret_file(path)
        .with_context(|| format!("failed to read the embedding token at {}", path.display()))?;
    let token = token.expose().trim();
    anyhow::ensure!(
        !token.is_empty(),
        "the embedding token at {} is empty",
        path.display()
    );
    Ok(EmbeddingToken::new(token.into()))
}

fn token_file(path: &Path) -> TokenFile {
    TokenFile {
        path: path.to_owned(),
        read: read_token_file,
    }
}

pub fn embedding_backend(backend: &crate::EmbeddingBackend) -> EmbeddingProvider {
    use crate::EmbeddingBackend as Settings;

    match backend {
        Settings::Cloudflare {
            account_id,
            token_file: path,
        } => EmbeddingProvider::Cloudflare {
            account_id: account_id.clone(),
            token_file: token_file(path),
        },
        Settings::BgeM3 {
            host,
            token_file: path,
        } => EmbeddingProvider::BgeM3 {
            provider: bge_m3_host(*host),
            token_file: token_file(path),
        },
        Settings::OpenAiCompatible {
            endpoint,
            trusted_local: _,
            model,
            dimensions,
            token_file: path,
        } => EmbeddingProvider::OpenAiCompatible {
            endpoint: endpoint.clone(),
            place: if backend.accepts_protected_inputs() {
                ProviderPlace::TrustedLocal
            } else if backend.is_loopback() {
                ProviderPlace::Local
            } else {
                ProviderPlace::Remote
            },
            model: model.clone(),
            dimensions: dimensions.into_inner(),
            token_file: path.as_deref().map(token_file),
        },
    }
}

fn bge_m3_host(host: crate::BgeM3Host) -> BgeM3Provider {
    match host {
        crate::BgeM3Host::DeepInfra => BgeM3Provider::DeepInfra,
        crate::BgeM3Host::Novita => BgeM3Provider::Novita,
        crate::BgeM3Host::OpenRouter => BgeM3Provider::OpenRouter,
        crate::BgeM3Host::OvhCloud => BgeM3Provider::OvhCloud,
        crate::BgeM3Host::SiliconFlow => BgeM3Provider::SiliconFlow,
    }
}

#[cfg(test)]
mod tests {
    use myctx_embeddings::CloudflareAccountId;
    use rstest::rstest;

    use super::*;
    use crate::tests::test_config;
    use crate::{EmbeddingBackend as Settings, EmbeddingDimensions, RuntimeSecrets};

    const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";

    fn options(mode: &str) -> Result<SearchOptions> {
        let mut secrets = RuntimeSecrets::empty_for_db_url(
            "postgres://myctx_mcp:pw@127.0.0.1:5432/context".into(),
        );
        secrets.embedding_profiles = [
            (
                "default".parse()?,
                Settings::Cloudflare {
                    account_id: CloudflareAccountId::try_new(ACCOUNT.into())?,
                    token_file: "/keys/cloudflare".into(),
                },
            ),
            (
                "hosted".parse()?,
                Settings::BgeM3 {
                    host: crate::BgeM3Host::Novita,
                    token_file: "/keys/novita".into(),
                },
            ),
            (
                "own".parse()?,
                Settings::OpenAiCompatible {
                    endpoint: "https://encoder.example.com/v1".parse()?,
                    trusted_local: false,
                    model: "green".into(),
                    dimensions: EmbeddingDimensions::try_new(384)?,
                    token_file: Some("/keys/own".into()),
                },
            ),
        ]
        .into();
        let settings = format!("[embeddings]\nmode = \"{mode}\"");
        Ok(search_options(&test_config("", &settings, secrets)?))
    }

    #[test]
    fn every_setting_of_the_profiles_arrives() -> Result<()> {
        let SearchOptions {
            mode,
            profiles,
            limits_embeddings,
        } = options("hybrid")?;
        assert!(!limits_embeddings);
        assert_eq!(mode, EmbeddingMode::Hybrid);
        assert_eq!(profiles.len(), 3);

        let EmbeddingProvider::Cloudflare {
            account_id,
            token_file,
        } = &profiles["default"]
        else {
            anyhow::bail!("another service");
        };
        assert_eq!(account_id.as_ref().expose(), ACCOUNT);
        assert_eq!(token_file.path, Path::new("/keys/cloudflare"));

        let EmbeddingProvider::BgeM3 {
            provider,
            token_file,
        } = &profiles["hosted"]
        else {
            anyhow::bail!("another service");
        };
        assert_eq!(*provider, BgeM3Provider::Novita);
        assert_eq!(token_file.path, Path::new("/keys/novita"));

        let EmbeddingProvider::OpenAiCompatible {
            endpoint,
            place,
            model,
            dimensions,
            token_file,
        } = &profiles["own"]
        else {
            anyhow::bail!("another service");
        };
        assert_eq!(endpoint.as_str(), "https://encoder.example.com/v1");
        assert_eq!(*place, ProviderPlace::Remote);
        assert_eq!((model.as_str(), *dimensions), ("green", 384));
        assert_eq!(
            token_file.as_ref().map(|token| token.path.as_path()),
            Some(Path::new("/keys/own"))
        );
        Ok(())
    }

    #[rstest]
    #[case("off", EmbeddingMode::Off)]
    #[case("fallback", EmbeddingMode::Fallback)]
    #[case("hybrid", EmbeddingMode::Hybrid)]
    fn every_mode_arrives(#[case] name: &str, #[case] expected: EmbeddingMode) -> Result<()> {
        assert_eq!(options(name)?.mode, expected);
        Ok(())
    }

    #[rstest]
    #[case::none("", false)]
    #[case::server("[quotas.server]\nembedding_bytes = 5", true)]
    #[case::everybody("[quotas.per_user]\nembedding_bytes = 0", true)]
    #[case::one_person("[quotas.users.alice]\nembedding_bytes = 0", true)]
    #[case::files("[quotas.users.alice]\nfile_bytes = 0", false)]
    #[case::documents("[quotas.server]\ndocuments = 1", false)]
    fn a_limit_for_anybody_counts(#[case] settings: &str, #[case] expected: bool) -> Result<()> {
        let secrets = RuntimeSecrets::empty_for_db_url(
            "postgres://myctx_mcp:pw@127.0.0.1:5432/context".into(),
        );
        let config = test_config("", settings, secrets)?;
        assert_eq!(search_options(&config).limits_embeddings, expected);
        Ok(())
    }

    /// Both crates name the services: one reads the names, the other writes them to the log.
    #[test]
    fn every_host_keeps_its_name() {
        crate::BgeM3Host::ALL
            .into_iter()
            .for_each(|host| assert_eq!(bge_m3_host(host).name(), host.name()));
    }

    #[rstest]
    #[case::remote("https://encoder.example.com/v1", false, ProviderPlace::Remote)]
    // The settings refuse this one. Even so, its texts would not count as staying here.
    #[case::remote_and_trusted("https://encoder.example.com/v1", true, ProviderPlace::Remote)]
    #[case::local("http://127.0.0.1:8080/v1", false, ProviderPlace::Local)]
    #[case::trusted("http://localhost:8080/v1", true, ProviderPlace::TrustedLocal)]
    fn only_a_trusted_encoder_on_this_machine_gets_protected_texts(
        #[case] endpoint: &str,
        #[case] trusted_local: bool,
        #[case] expected: ProviderPlace,
    ) -> Result<()> {
        let backend = embedding_backend(&Settings::OpenAiCompatible {
            endpoint: endpoint.parse().context("endpoint")?,
            trusted_local,
            model: "green".into(),
            dimensions: EmbeddingDimensions::try_new(384)?,
            token_file: None,
        });
        assert!(
            matches!(&backend, EmbeddingProvider::OpenAiCompatible { place, .. } if *place == expected)
        );
        assert_eq!(
            backend.accepts_protected_inputs(),
            expected == ProviderPlace::TrustedLocal
        );
        Ok(())
    }

    #[test]
    fn debug_output_has_no_secret() -> Result<()> {
        let shown = format!("{:?}", options("hybrid")?);
        assert!(shown.contains("/keys/cloudflare"), "{shown}");
        assert!(!shown.contains(ACCOUNT), "{shown}");
        Ok(())
    }
}
