use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use myctx_embeddings::{
    BgeM3Provider, CloudflareAccountId, EmbeddingDimensions, EmbeddingProvider, EmbeddingToken,
    Endpoint, ModelName,
};
use myctx_search::options::EmbeddingMode;
use myctx_types::EmbeddingProfile;
use serde::Deserialize;

use crate::secret_file::read_secret_file;

#[derive(Debug, Clone, Copy, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct EmbeddingsConfig {
    pub mode: EmbeddingMode,
}

/// A provider without its token, so that commands that ask it nothing need no access to the file.
#[derive(Debug)]
pub struct EmbeddingSettings {
    pub provider: EmbeddingProvider,
    token_file: Option<PathBuf>,
}

impl EmbeddingSettings {
    /// Reads the file with the token, if the provider has one.
    pub fn load_provider(&self) -> Result<EmbeddingProvider> {
        let provider = self.provider.clone();
        Ok(match &self.token_file {
            Some(path) => provider.with_token(read_token(path)?),
            None => provider,
        })
    }
}

/// The owner commands read only these, without the other settings.
pub fn embedding_settings_from_env() -> Result<BTreeMap<EmbeddingProfile, EmbeddingSettings>> {
    embedding_settings(&|key| std::env::var(key).ok())
}

/// While embeddings are off, a wrong setting is still an error, but nobody needs the tokens.
pub(crate) fn embedding_profiles(
    mode: EmbeddingMode,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<BTreeMap<EmbeddingProfile, EmbeddingProvider>> {
    let settings = embedding_settings(lookup)?;
    if mode == EmbeddingMode::Off {
        return Ok(BTreeMap::new());
    }
    settings
        .into_iter()
        .map(|(name, settings)| {
            let provider = settings
                .load_provider()
                .with_context(|| format!("invalid embedding profile {name}"))?;
            Ok((name, provider))
        })
        .collect()
}

fn embedding_settings(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<BTreeMap<EmbeddingProfile, EmbeddingSettings>> {
    let mut profiles = BTreeMap::new();
    if let Some(settings) = load(lookup)? {
        profiles.insert("default".parse()?, settings);
    }
    if let Some(names) = lookup("MYCTX_EMBEDDING_PROFILES") {
        names.split(',').map(str::trim).try_for_each(|name| {
            let name = EmbeddingProfile::try_new(name)?;
            anyhow::ensure!(
                name.as_str() != "default" && !profiles.contains_key(&name),
                "invalid or duplicate embedding profile"
            );
            let prefix = format!("MYCTX_PROFILE_{}_", name.as_str().to_ascii_uppercase());
            let settings =
                load(&|key| lookup(&format!("{prefix}{}", key.trim_start_matches("MYCTX_"))))
                    .with_context(|| format!("invalid embedding profile {name}"))?
                    .with_context(|| format!("missing settings for embedding profile {name}"))?;
            profiles.insert(name, settings);
            anyhow::Ok(())
        })?;
    }
    Ok(profiles)
}

fn read_token(path: &Path) -> Result<EmbeddingToken> {
    read_secret_file(path)
        .map_err(anyhow::Error::from)
        .and_then(|token| Ok(EmbeddingToken::try_new(token.expose().trim().into())?))
        .context("failed to read the file with the embedding token")
}

fn token_file(setting: &str, path: String) -> Result<PathBuf> {
    let path = PathBuf::from(path);
    anyhow::ensure!(path.is_absolute(), "{setting} must be an absolute path");
    Ok(path)
}

fn load(lookup: &impl Fn(&str) -> Option<String>) -> Result<Option<EmbeddingSettings>> {
    let account = lookup("MYCTX_CLOUDFLARE_ACCOUNT_ID");
    let file = lookup("MYCTX_WORKERS_AI_TOKEN_FILE");
    let local_url = lookup("MYCTX_LOCAL_EMBEDDING_URL");
    let url = lookup("MYCTX_EMBEDDING_URL");
    anyhow::ensure!(
        local_url.is_none() || url.is_none(),
        "configure only one embedding URL"
    );
    let has_url = local_url.is_some() || url.is_some();
    let model = lookup("MYCTX_EMBEDDING_MODEL");
    let dimensions = lookup("MYCTX_EMBEDDING_DIMENSIONS");
    let key = lookup("MYCTX_EMBEDDING_TOKEN_FILE");
    let (provider, token_file) = if let Some(name) = lookup("MYCTX_EMBEDDING_PROVIDER") {
        anyhow::ensure!(
            account.is_none() && file.is_none() && !has_url,
            "configure only one embedding provider"
        );
        anyhow::ensure!(
            model.is_none() && dimensions.is_none(),
            "MYCTX_EMBEDDING_PROVIDER sets the model and its dimensions"
        );
        let provider = EmbeddingProvider::BgeM3 {
            provider: name.parse().ok().with_context(|| {
                format!(
                    "unknown MYCTX_EMBEDDING_PROVIDER, use one of: {}",
                    BgeM3Provider::NAMES.join(", ")
                )
            })?,
            token: None,
        };
        let file = token_file(
            "MYCTX_EMBEDDING_TOKEN_FILE",
            key.context("missing MYCTX_EMBEDDING_TOKEN_FILE")?,
        )?;
        (provider, Some(file))
    } else if has_url || model.is_some() || dimensions.is_some() || key.is_some() {
        anyhow::ensure!(
            account.is_none() && file.is_none(),
            "configure only one embedding provider"
        );
        let endpoint = match local_url {
            Some(url) => url
                .parse()
                .map_err(anyhow::Error::from)
                .and_then(|url| Ok(Endpoint::trusted_local(url)?))
                .context("invalid MYCTX_LOCAL_EMBEDDING_URL")?,
            None => url
                .context("missing MYCTX_EMBEDDING_URL")?
                .parse()
                .map_err(anyhow::Error::from)
                .and_then(|url| Ok(Endpoint::new(url)?))
                .context("invalid MYCTX_EMBEDDING_URL")?,
        };
        let provider = EmbeddingProvider::OpenAiCompatible {
            endpoint,
            model: model
                .and_then(|name| ModelName::try_new(name).ok())
                .context("missing MYCTX_EMBEDDING_MODEL")?,
            dimensions: dimensions
                .context("missing MYCTX_EMBEDDING_DIMENSIONS")?
                .parse()
                .map_err(anyhow::Error::from)
                .and_then(|number| Ok(EmbeddingDimensions::try_new(number)?))
                .context("invalid MYCTX_EMBEDDING_DIMENSIONS")?,
            token: None,
        };
        (
            provider,
            key.map(|path| token_file("MYCTX_EMBEDDING_TOKEN_FILE", path))
                .transpose()?,
        )
    } else if account.is_some() || file.is_some() {
        let account_id = account.context("missing MYCTX_CLOUDFLARE_ACCOUNT_ID")?;
        let provider = EmbeddingProvider::Cloudflare {
            account_id: CloudflareAccountId::try_new(account_id.into())
                .context("invalid MYCTX_CLOUDFLARE_ACCOUNT_ID")?,
            token: None,
        };
        let file = token_file(
            "MYCTX_WORKERS_AI_TOKEN_FILE",
            file.context("missing MYCTX_WORKERS_AI_TOKEN_FILE")?,
        )?;
        (provider, Some(file))
    } else {
        return Ok(None);
    };
    Ok(Some(EmbeddingSettings {
        provider,
        token_file,
    }))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    /// Reads the settings of a provider of one's own, with these besides.
    fn own(settings: &[(&str, &str)]) -> Result<Option<EmbeddingSettings>> {
        load(&|key| {
            settings
                .iter()
                .chain(&[
                    ("MYCTX_EMBEDDING_MODEL", "local"),
                    ("MYCTX_EMBEDDING_DIMENSIONS", "384"),
                ])
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        })
    }

    const LOCAL: &str = "http://127.0.0.1:8080/v1/embeddings";

    #[rstest]
    #[case::empty(&[("MYCTX_EMBEDDING_URL", "")], "invalid MYCTX_EMBEDDING_URL: relative URL without a base")]
    #[case::empty_local(&[("MYCTX_LOCAL_EMBEDDING_URL", "")], "invalid MYCTX_LOCAL_EMBEDDING_URL: relative URL without a base")]
    #[case::twice(&[("MYCTX_EMBEDDING_URL", LOCAL), ("MYCTX_WORKERS_AI_TOKEN_FILE", "/secret")], "configure only one embedding provider")]
    #[case::two_urls(&[("MYCTX_EMBEDDING_URL", LOCAL), ("MYCTX_LOCAL_EMBEDDING_URL", LOCAL)], "configure only one embedding URL")]
    #[case::unsafe_url(&[("MYCTX_EMBEDDING_URL", "http://example.com")], "invalid MYCTX_EMBEDDING_URL: must be HTTPS or loopback HTTP, without credentials, query or fragment")]
    #[case::not_local(&[("MYCTX_LOCAL_EMBEDDING_URL", "https://example.com")], "invalid MYCTX_LOCAL_EMBEDDING_URL: must be a loopback endpoint")]
    #[case::no_model(&[("MYCTX_EMBEDDING_URL", LOCAL), ("MYCTX_EMBEDDING_MODEL", " ")], "missing MYCTX_EMBEDDING_MODEL")]
    #[case::dimensions(&[("MYCTX_EMBEDDING_URL", LOCAL), ("MYCTX_EMBEDDING_DIMENSIONS", "1")], "invalid MYCTX_EMBEDDING_DIMENSIONS: must be between 2 and 4096, not 1.")]
    #[case::relative(&[("MYCTX_EMBEDDING_URL", LOCAL), ("MYCTX_EMBEDDING_TOKEN_FILE", "token")], "MYCTX_EMBEDDING_TOKEN_FILE must be an absolute path")]
    fn a_wrong_setting_is_refused(#[case] settings: &[(&str, &str)], #[case] expected: &str) {
        let error = own(settings).err().map(|error| format!("{error:#}"));
        assert_eq!(error.as_deref(), Some(expected));
    }

    #[rstest]
    #[case(
        "0123456789abcdef0123456789abcdef",
        "token",
        "MYCTX_WORKERS_AI_TOKEN_FILE must be an absolute path"
    )]
    #[case(
        "boat 7341",
        "/token",
        "invalid MYCTX_CLOUDFLARE_ACCOUNT_ID: must have 32 characters, each 0 to 9 or a to f"
    )]
    fn a_wrong_setting_for_cloudflare_is_refused(
        #[case] account: &str,
        #[case] file: &str,
        #[case] expected: &str,
    ) {
        let loaded = load(&|key| match key {
            "MYCTX_CLOUDFLARE_ACCOUNT_ID" => Some(account.into()),
            "MYCTX_WORKERS_AI_TOKEN_FILE" => Some(file.into()),
            _ => None,
        });
        let error = loaded.err().map(|error| format!("{error:#}"));
        assert_eq!(error.as_deref(), Some(expected));
    }

    /// It must not look as if there were no provider at all.
    #[test]
    fn a_setting_alone_is_refused() {
        [
            ("MYCTX_EMBEDDING_MODEL", "local"),
            ("MYCTX_EMBEDDING_DIMENSIONS", "384"),
            ("MYCTX_EMBEDDING_TOKEN_FILE", "/token"),
            (
                "MYCTX_CLOUDFLARE_ACCOUNT_ID",
                "0123456789abcdef0123456789abcdef",
            ),
            ("MYCTX_WORKERS_AI_TOKEN_FILE", "/token"),
        ]
        .into_iter()
        .for_each(|(name, value)| {
            assert!(
                load(&|key| (key == name).then(|| value.into())).is_err(),
                "{name}"
            );
        });
    }

    #[rstest]
    #[case("MYCTX_EMBEDDING_URL", false)]
    #[case("MYCTX_LOCAL_EMBEDDING_URL", true)]
    fn protected_inputs_require_a_designated_local_provider(
        #[case] name: &str,
        #[case] trusted: bool,
    ) -> Result<()> {
        let EmbeddingSettings {
            provider,
            token_file,
        } = own(&[(name, LOCAL), ("MYCTX_EMBEDDING_TOKEN_FILE", "/keys/own")])?
            .context("provider")?;
        assert_eq!(provider.accepts_protected_inputs(), trusted);
        assert_eq!((provider.model(), provider.dimensions()), ("local", 384));
        assert_eq!(token_file.as_deref(), Some(Path::new("/keys/own")));
        Ok(())
    }

    #[test]
    fn a_provider_of_bge_m3_needs_only_a_key() -> Result<()> {
        let load = |name: &str, extra: &[(&str, &str)]| {
            load(&|k| {
                [("MYCTX_EMBEDDING_PROVIDER", name)]
                    .iter()
                    .chain(extra)
                    .find(|(key, _)| *key == k)
                    .map(|(_, value)| (*value).to_owned())
            })
        };
        let key = ("MYCTX_EMBEDDING_TOKEN_FILE", "/token");
        let settings = load("novita", &[key])?.context("provider")?;
        assert_eq!(settings.provider.name(), "novita");
        assert_eq!(settings.token_file.as_deref(), Some(Path::new("/token")));
        assert_eq!(
            load("unknown", &[key]).err().map(|error| error.to_string()),
            Some(
                "unknown MYCTX_EMBEDDING_PROVIDER, use one of: \
                 deepinfra, novita, openrouter, ovhcloud, siliconflow"
                    .to_owned()
            )
        );
        assert!(load("novita", &[]).is_err());
        [
            ("MYCTX_EMBEDDING_URL", "https://host.example/v1"),
            ("MYCTX_EMBEDDING_MODEL", "other"),
            ("MYCTX_EMBEDDING_DIMENSIONS", "384"),
            ("MYCTX_WORKERS_AI_TOKEN_FILE", "/token"),
        ]
        .into_iter()
        .for_each(|conflict| assert!(load("novita", &[key, conflict]).is_err()));
        Ok(())
    }

    #[test]
    fn profiles_do_not_inherit_credentials_or_local_trust() -> Result<()> {
        let load = |names: &str| {
            embedding_settings(&|k| {
                Some(
                    match k {
                        "MYCTX_EMBEDDING_PROFILES" => names,
                        "MYCTX_LOCAL_EMBEDDING_URL" => "http://localhost/v1",
                        "MYCTX_EMBEDDING_MODEL" => "v1",
                        "MYCTX_EMBEDDING_TOKEN_FILE" => "/token",
                        "MYCTX_EMBEDDING_DIMENSIONS" => "384",
                        "MYCTX_PROFILE_GREEN_EMBEDDING_URL" => "https://encoder.example.com/v1",
                        "MYCTX_PROFILE_GREEN_EMBEDDING_MODEL" => "v2",
                        "MYCTX_PROFILE_GREEN_EMBEDDING_DIMENSIONS" => "768",
                        _ => return None,
                    }
                    .into(),
                )
            })
        };
        let profiles = load("green")?;
        assert!(profiles["default"].provider.accepts_protected_inputs());
        assert!(!profiles["green"].provider.accepts_protected_inputs());
        assert!(profiles["green"].token_file.is_none());
        ["green,green", "default", "green,missing", "Green", ""]
            .into_iter()
            .for_each(|invalid| {
                assert!(load(invalid).is_err());
            });
        Ok(())
    }

    #[test]
    fn only_search_mode_belongs_in_toml() -> anyhow::Result<()> {
        assert_eq!(
            toml::from_str::<EmbeddingsConfig>("")?.mode,
            EmbeddingMode::Off
        );
        assert_eq!(
            toml::from_str::<EmbeddingsConfig>("mode='fallback'")?.mode,
            EmbeddingMode::Fallback
        );
        [
            "mode='auto'",
            "user_ids=[]",
            "token_file='path'",
            "include_circles=true",
        ]
        .into_iter()
        .for_each(|input| {
            assert!(toml::from_str::<EmbeddingsConfig>(input).is_err());
        });
        Ok(())
    }
}
