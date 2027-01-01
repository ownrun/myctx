use std::collections::BTreeMap;

use anyhow::{Context, Result};
use myctx_embeddings::{
    BgeM3Provider, CloudflareAccountId, EmbeddingDimensions, EmbeddingProvider, EmbeddingToken,
    Endpoint, ModelName,
};
use myctx_search::options::EmbeddingMode;
use myctx_secret::SecretText;
use myctx_types::EmbeddingProfile;
use serde::Deserialize;
use serde::de::IgnoredAny;
use url::Url;

#[derive(Debug, Clone, Default)]
pub struct EmbeddingsConfig {
    pub mode: EmbeddingMode,
    pub profiles: BTreeMap<EmbeddingProfile, EmbeddingProvider>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawEmbeddingsConfig {
    mode: EmbeddingMode,
    profiles: BTreeMap<EmbeddingProfile, RawProvider>,
}

impl RawEmbeddingsConfig {
    pub(crate) fn has_token(&self) -> bool {
        self.profiles
            .values()
            .any(|provider| !matches!(provider, RawProvider::Compatible { token: None, .. }))
    }
}

/// A secret such as `7341` without quotes is a number. The error of `serde` would repeat it, so this takes any value
/// and refuses it later.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum SecretSetting {
    Text(SecretText),
    Other(IgnoredAny),
}

impl SecretSetting {
    fn into_text(self) -> Result<SecretText> {
        match self {
            Self::Text(text) => Ok(text),
            Self::Other(_) => anyhow::bail!("must be a text in quotes"),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "provider", rename_all = "kebab-case", deny_unknown_fields)]
enum RawProvider {
    BgeM3 {
        host: String,
        token: SecretSetting,
    },
    Cloudflare {
        account_id: SecretSetting,
        token: SecretSetting,
    },
    /// Speaks the API of OpenAI.
    Compatible {
        url: String,
        model: String,
        dimensions: usize,
        token: Option<SecretSetting>,
        /// It may get protected texts.
        #[serde(default)]
        trusted_local: bool,
    },
}

impl RawProvider {
    fn resolve(self) -> Result<EmbeddingProvider> {
        let checked = |token: SecretSetting| {
            token
                .into_text()
                .and_then(|token| Ok(EmbeddingToken::try_new(token)?))
                .context("invalid token")
        };
        Ok(match self {
            Self::BgeM3 { host, token } => EmbeddingProvider::BgeM3 {
                // Without the value, because it can be the token in the wrong place.
                provider: host.parse().ok().with_context(|| {
                    format!(
                        "unknown host, use one of: {}",
                        BgeM3Provider::NAMES.join(", ")
                    )
                })?,
                token: Some(checked(token)?),
            },
            Self::Cloudflare { account_id, token } => EmbeddingProvider::Cloudflare {
                account_id: account_id
                    .into_text()
                    .and_then(|id| Ok(CloudflareAccountId::try_new(id)?))
                    .context("invalid account_id")?,
                token: Some(checked(token)?),
            },
            Self::Compatible {
                url,
                model,
                dimensions,
                token,
                trusted_local,
            } => {
                let url = Url::parse(&url).context("invalid url")?;
                let endpoint = if trusted_local {
                    Endpoint::trusted_local(url)
                } else {
                    Endpoint::new(url)
                };
                EmbeddingProvider::OpenAiCompatible {
                    endpoint: endpoint.context("invalid url")?,
                    model: ModelName::try_new(model).context("invalid model")?,
                    dimensions: EmbeddingDimensions::try_new(dimensions)
                        .context("invalid dimensions")?,
                    token: token.map(checked).transpose()?,
                }
            }
        })
    }
}

/// While embeddings are off, a wrong setting is still an error.
pub(crate) fn resolve_raw_embeddings(raw: RawEmbeddingsConfig) -> Result<EmbeddingsConfig> {
    let profiles = raw
        .profiles
        .into_iter()
        .map(|(name, provider)| {
            let provider = provider
                .resolve()
                .with_context(|| format!("[embeddings.profiles.{name}]"))?;
            Ok((name, provider))
        })
        .collect::<Result<_>>()?;
    Ok(EmbeddingsConfig {
        mode: raw.mode,
        profiles,
    })
}

/// Until v0.2.0 these were variables. Ignoring one would turn off the search by meaning without a word.
pub(crate) fn refuse_old_variables(lookup_var: impl Fn(&str) -> Option<String>) -> Result<()> {
    let found = [
        "MYCTX_EMBEDDING_PROVIDER",
        "MYCTX_EMBEDDING_TOKEN_FILE",
        "MYCTX_EMBEDDING_URL",
        "MYCTX_LOCAL_EMBEDDING_URL",
        "MYCTX_EMBEDDING_MODEL",
        "MYCTX_EMBEDDING_DIMENSIONS",
        "MYCTX_CLOUDFLARE_ACCOUNT_ID",
        "MYCTX_WORKERS_AI_TOKEN_FILE",
        "MYCTX_EMBEDDING_PROFILES",
    ]
    .into_iter()
    .find(|name| lookup_var(name).is_some_and(|value| !value.trim().is_empty()));
    if let Some(name) = found {
        anyhow::bail!(
            "{name} is no longer read. Move the provider and its token to [embeddings.profiles.default] in config.toml and remove the variable. The changelog has an example"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    fn load(toml: &str) -> Result<EmbeddingsConfig> {
        resolve_raw_embeddings(crate::parse_toml(toml)?)
    }

    fn default_profile(settings: &str) -> Result<EmbeddingProvider> {
        load(&format!("[profiles.default]\n{settings}"))?
            .profiles
            .remove("default")
            .context("no profile")
    }

    const OWN: &str = "provider='compatible'\nmodel='local'\ndimensions=384\n";

    #[rstest]
    #[case::empty("url=''", "invalid url: relative URL without a base")]
    #[case::unsafe_url(
        "url='http://example.com'",
        "invalid url: must be HTTPS or loopback HTTP, without credentials, query or fragment"
    )]
    #[case::not_local(
        "url='https://example.com'\ntrusted_local=true",
        "invalid url: must be a loopback endpoint"
    )]
    #[case::empty_token("url='http://127.0.0.1/v1'\ntoken=''", "invalid token: it is empty")]
    fn a_wrong_setting_is_refused(#[case] settings: &str, #[case] reason: &str) -> Result<()> {
        let error = default_profile(&format!("{OWN}{settings}"));
        let error = error.err().context("it was accepted")?;
        assert_eq!(
            format!("{error:#}"),
            format!("[embeddings.profiles.default]: {reason}")
        );
        Ok(())
    }

    #[rstest]
    #[case::no_provider("token='DEMO-token'", "missing field `provider`")]
    #[case::no_token("provider='bge-m3'\nhost='novita'", "missing field `token`")]
    #[case::other_field(
        "provider='bge-m3'\nhost='novita'\ntoken='DEMO-token'\nmodel='other'",
        "unknown field `model`"
    )]
    #[case::host(
        "provider='bge-m3'\nhost='DEMO-token'\ntoken='DEMO-token'",
        "unknown host, use one of: deepinfra, novita, openrouter, ovhcloud, siliconflow"
    )]
    #[case::line_break(
        "provider='bge-m3'\nhost='novita'\ntoken=\"DEMO-token\\nDEMO-other\"",
        "such as a line break"
    )]
    #[case::token_is_a_number(
        "provider='bge-m3'\nhost='novita'\ntoken=7341",
        "invalid token: must be a text in quotes"
    )]
    #[case::account(
        "provider='cloudflare'\naccount_id='DEMO boat'\ntoken='DEMO-token'",
        "invalid account_id: must have 32 characters, each 0 to 9 or a to f"
    )]
    #[case::dimensions(
        "provider='compatible'\nurl='http://127.0.0.1/v1'\nmodel='local'\ndimensions=1",
        "invalid dimensions: must be between 2 and 4096, not 1."
    )]
    #[case::model(
        "provider='compatible'\nurl='http://127.0.0.1/v1'\nmodel=' '\ndimensions=384",
        "invalid model"
    )]
    fn an_error_says_what_is_wrong_without_the_token(
        #[case] settings: &str,
        #[case] reason: &str,
    ) -> Result<()> {
        let error = default_profile(settings).err().context("it was accepted")?;
        let shown = format!("{error:#}");
        assert!(shown.contains(reason), "{shown}");
        assert!(
            !shown.contains("DEMO") && !shown.contains("7341"),
            "{shown}"
        );
        Ok(())
    }

    #[rstest]
    #[case("", false)]
    #[case("trusted_local=true", true)]
    fn protected_inputs_require_a_designated_local_provider(
        #[case] setting: &str,
        #[case] trusted: bool,
    ) -> Result<()> {
        let provider = default_profile(&format!("{OWN}url='http://127.0.0.1/v1'\n{setting}"))?;
        assert_eq!(provider.accepts_protected_inputs(), trusted);
        assert_eq!((provider.model(), provider.dimensions()), ("local", 384));
        Ok(())
    }

    #[test]
    fn each_profile_has_only_its_own_settings() -> Result<()> {
        let config = load(
            "mode='hybrid'
            [profiles.default]
            provider='compatible'
            url='http://localhost/v1'
            model='v1'
            dimensions=384
            token='DEMO-token'
            trusted_local=true
            [profiles.green]
            provider='compatible'
            url='https://encoder.example.com/v1'
            model='v2'
            dimensions=768
            [profiles.hosted]
            provider='bge-m3'
            host='novita'
            token='DEMO-other'",
        )?;
        assert_eq!(config.mode, EmbeddingMode::Hybrid);
        assert!(config.profiles["default"].accepts_protected_inputs());
        assert!(!config.profiles["green"].accepts_protected_inputs());
        assert_eq!(config.profiles["hosted"].name(), "novita");
        let tokens = |name: &str| {
            let shown = format!("{:?}", config.profiles[name]);
            assert!(!shown.contains("DEMO"), "{shown}");
            shown.matches("EmbeddingToken([REDACTED])").count()
        };
        assert_eq!(
            [tokens("default"), tokens("green"), tokens("hosted")],
            [1, 0, 1]
        );
        assert!(load("[profiles.Green]\nprovider='bge-m3'").is_err());
        Ok(())
    }

    #[test]
    fn without_settings_embeddings_are_off() -> Result<()> {
        let config = load("")?;
        assert_eq!(config.mode, EmbeddingMode::Off);
        assert!(config.profiles.is_empty());
        ["mode='auto'", "user_ids=[]", "include_circles=true"]
            .into_iter()
            .for_each(|input| assert!(load(input).is_err(), "{input}"));
        Ok(())
    }

    #[rstest]
    #[case("MYCTX_EMBEDDING_TOKEN_FILE", "/token", true)]
    #[case("MYCTX_EMBEDDING_PROFILES", "green", true)]
    // Compose sets a variable without a value to an empty one.
    #[case("MYCTX_EMBEDDING_URL", "", false)]
    #[case("MYCTX_MAIN_KEY_FILE", "/key", false)]
    fn an_old_variable_is_refused(#[case] name: &str, #[case] value: &str, #[case] refused: bool) {
        let checked = refuse_old_variables(|asked| (asked == name).then(|| value.to_owned()));
        assert_eq!(checked.is_err(), refused);
    }
}
