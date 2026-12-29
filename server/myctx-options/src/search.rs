//! Turns the settings of embeddings into the options of `myctx-search`.

use std::collections::BTreeMap;

use myctx_config::Config;
use myctx_search::options::{
    BgeM3Host, EmbeddingBackend, EmbeddingMode, EncoderPlace, SearchOptions,
};
use myctx_types::EmbeddingProfile;
use secrecy::SecretString;

pub fn search_options(config: &Config) -> SearchOptions {
    SearchOptions {
        mode: match config.embeddings.mode {
            myctx_config::EmbeddingMode::Off => EmbeddingMode::Off,
            myctx_config::EmbeddingMode::Fallback => EmbeddingMode::Fallback,
            myctx_config::EmbeddingMode::Hybrid => EmbeddingMode::Hybrid,
        },
        profiles: embedding_profiles(&config.secrets.embedding_profiles),
    }
}

/// The owner commands read only the profiles, without the other settings.
pub fn embedding_profiles(
    profiles: &BTreeMap<EmbeddingProfile, myctx_config::EmbeddingBackend>,
) -> BTreeMap<EmbeddingProfile, EmbeddingBackend> {
    profiles
        .iter()
        .map(|(name, backend)| (name.clone(), embedding_backend(backend)))
        .collect()
}

pub fn embedding_backend(backend: &myctx_config::EmbeddingBackend) -> EmbeddingBackend {
    use myctx_config::EmbeddingBackend as Settings;

    match backend {
        Settings::Cloudflare {
            account_id,
            token_file,
        } => EmbeddingBackend::Cloudflare {
            account_id: SecretString::from(account_id.as_str()),
            token_file: token_file.clone(),
        },
        Settings::BgeM3 { host, token_file } => EmbeddingBackend::BgeM3 {
            host: bge_m3_host(*host),
            token_file: token_file.clone(),
        },
        Settings::OpenAiCompatible {
            endpoint,
            trusted_local: _,
            model,
            dimensions,
            token_file,
        } => EmbeddingBackend::OpenAiCompatible {
            endpoint: endpoint.clone(),
            place: if backend.accepts_protected_inputs() {
                EncoderPlace::TrustedLocal
            } else if backend.is_loopback() {
                EncoderPlace::Local
            } else {
                EncoderPlace::Remote
            },
            model: model.clone(),
            dimensions: *dimensions,
            token_file: token_file.clone(),
        },
    }
}

fn bge_m3_host(host: myctx_config::BgeM3Host) -> BgeM3Host {
    match host {
        myctx_config::BgeM3Host::DeepInfra => BgeM3Host::DeepInfra,
        myctx_config::BgeM3Host::Novita => BgeM3Host::Novita,
        myctx_config::BgeM3Host::OpenRouter => BgeM3Host::OpenRouter,
        myctx_config::BgeM3Host::OvhCloud => BgeM3Host::OvhCloud,
        myctx_config::BgeM3Host::SiliconFlow => BgeM3Host::SiliconFlow,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use anyhow::{Context as _, Result};
    use myctx_config::{EmbeddingBackend as Settings, RuntimeSecrets};
    use rstest::rstest;
    use secrecy::ExposeSecret as _;

    use super::*;
    use crate::test_config;

    const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";

    fn options(mode: &str) -> Result<SearchOptions> {
        let mut secrets =
            RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1:5432/context");
        secrets.embedding_profiles = [
            (
                "default".parse()?,
                Settings::Cloudflare {
                    account_id: ACCOUNT.into(),
                    token_file: "/keys/cloudflare".into(),
                },
            ),
            (
                "hosted".parse()?,
                Settings::BgeM3 {
                    host: myctx_config::BgeM3Host::Novita,
                    token_file: "/keys/novita".into(),
                },
            ),
            (
                "own".parse()?,
                Settings::OpenAiCompatible {
                    endpoint: "https://encoder.example.com/v1".parse()?,
                    trusted_local: false,
                    model: "green".into(),
                    dimensions: 384,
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
        let SearchOptions { mode, profiles } = options("hybrid")?;
        assert_eq!(mode, EmbeddingMode::Hybrid);
        assert_eq!(profiles.len(), 3);

        let EmbeddingBackend::Cloudflare {
            account_id,
            token_file,
        } = &profiles["default"]
        else {
            anyhow::bail!("another service");
        };
        assert_eq!(account_id.expose_secret(), ACCOUNT);
        assert_eq!(token_file, Path::new("/keys/cloudflare"));

        let EmbeddingBackend::BgeM3 { host, token_file } = &profiles["hosted"] else {
            anyhow::bail!("another service");
        };
        assert_eq!(*host, BgeM3Host::Novita);
        assert_eq!(token_file, Path::new("/keys/novita"));

        let EmbeddingBackend::OpenAiCompatible {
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
        assert_eq!(*place, EncoderPlace::Remote);
        assert_eq!((model.as_str(), *dimensions), ("green", 384));
        assert_eq!(token_file.as_deref(), Some(Path::new("/keys/own")));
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

    /// Both crates name the services: one reads the names, the other writes them to the log.
    #[test]
    fn every_host_keeps_its_name() {
        myctx_config::BgeM3Host::ALL
            .into_iter()
            .for_each(|host| assert_eq!(bge_m3_host(host).name(), host.name()));
    }

    #[rstest]
    #[case::remote("https://encoder.example.com/v1", false, EncoderPlace::Remote)]
    // The settings refuse this one. Even so, its texts would not count as staying here.
    #[case::remote_and_trusted("https://encoder.example.com/v1", true, EncoderPlace::Remote)]
    #[case::local("http://127.0.0.1:8080/v1", false, EncoderPlace::Local)]
    #[case::trusted("http://localhost:8080/v1", true, EncoderPlace::TrustedLocal)]
    fn only_a_trusted_encoder_on_this_machine_gets_protected_texts(
        #[case] endpoint: &str,
        #[case] trusted_local: bool,
        #[case] expected: EncoderPlace,
    ) -> Result<()> {
        let backend = embedding_backend(&Settings::OpenAiCompatible {
            endpoint: endpoint.parse().context("endpoint")?,
            trusted_local,
            model: "green".into(),
            dimensions: 384,
            token_file: None,
        });
        assert!(
            matches!(&backend, EmbeddingBackend::OpenAiCompatible { place, .. } if *place == expected)
        );
        assert_eq!(
            backend.accepts_protected_inputs(),
            expected == EncoderPlace::TrustedLocal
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
