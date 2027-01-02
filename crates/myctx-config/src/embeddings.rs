use std::collections::BTreeMap;

use anyhow::{Context, Result};
use myctx_embeddings::{
    BgeM3Provider, CloudflareAccountId, EmbeddingDimensions, EmbeddingProvider, EmbeddingToken,
    Endpoint, ModelName,
};
use myctx_search::options::EmbeddingMode;
use myctx_types::EmbeddingProfile;
use serde::{Deserialize, Deserializer};
use url::Url;

use crate::secrets::SecretSetting;

#[derive(Debug, Clone, Default)]
pub struct EmbeddingsConfig {
    pub mode: EmbeddingMode,
    pub profiles: BTreeMap<EmbeddingProfile, EmbeddingProvider>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawEmbeddingsConfig {
    mode: EmbeddingMode,
    #[serde(deserialize_with = "profiles_by_name")]
    profiles: BTreeMap<EmbeddingProfile, RawProvider>,
}

fn profiles_by_name<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<EmbeddingProfile, RawProvider>, D::Error> {
    crate::entered::by_name(
        deserializer,
        "a table of profiles",
        "two profiles have the same name after trimming whitespace",
    )
}

impl RawEmbeddingsConfig {
    pub(crate) fn visit_secrets(&mut self, visit: &mut impl FnMut(String, &mut SecretSetting)) {
        self.profiles.iter_mut().for_each(|(name, provider)| {
            let token = match provider {
                RawProvider::Cloudflare { account_id, token } => {
                    visit(format!("embeddings.profiles.{name}.account_id"), account_id);
                    Some(token)
                }
                RawProvider::BgeM3 { token, .. } => Some(token),
                RawProvider::Compatible { token, .. } => token.as_mut(),
            };
            if let Some(token) = token {
                visit(format!("embeddings.profiles.{name}.token"), token);
            }
        });
    }
}

// The reader takes the tag from the table before Serde reads the fields, so each field keeps its place.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename = "provider", rename_all = "kebab-case", deny_unknown_fields)]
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
        /// It keeps all texts on this machine.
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
                token: checked(token)?,
            },
            Self::Cloudflare { account_id, token } => EmbeddingProvider::Cloudflare {
                account_id: account_id
                    .into_text()
                    .and_then(|id| Ok(CloudflareAccountId::try_new(id)?))
                    .context("invalid account_id")?,
                token: checked(token)?,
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

    #[test]
    fn a_positional_provider_still_reads_exactly_its_fields() -> Result<()> {
        let config = load("[profiles]\ndefault = ['bge-m3', 'novita', 'DEMO-token']")?;
        assert_eq!(config.profiles["default"].name(), "novita");
        assert!(load("[profiles]\ndefault = ['bge-m3', 'novita', 'DEMO-token', true]").is_err());
        Ok(())
    }

    #[rstest]
    #[case::unknown(
        "provider='bge-m3'\nhost='novita'\ntoken='DEMO-token'\n  DEMO-setting=true",
        "line 5, column 3: profiles.default: unknown field, expected one of: host, token"
    )]
    #[case::other_provider(
        "host='DEMO-host'\nprovider='cloudflare'\ntoken='DEMO-token'",
        "line 2, column 1: profiles.default: unknown field, expected one of: account_id, token"
    )]
    #[case::host(
        "provider='bge-m3'\nhost = 7341\ntoken='DEMO-token'",
        "line 3, column 8: profiles.default.host: has a value of the wrong kind, expected a string"
    )]
    #[case::provider_last(
        "model='local'\ndimensions = 'DEMO-value'\nurl='https://a.example'\nprovider='compatible'",
        "line 3, column 14: profiles.default.dimensions: has a value of the wrong kind, expected usize"
    )]
    #[case::unknown_provider(
        "token='DEMO-token'\nprovider = 'DEMO-provider'",
        "line 3, column 12: profiles.default.provider: must be one of: bge-m3, cloudflare, compatible"
    )]
    fn provider_errors_point_to_the_key_or_value(
        #[case] settings: &str,
        #[case] expected: &str,
    ) -> Result<()> {
        let error = default_profile(settings).err().context("it was accepted")?;
        assert_eq!(format!("{error:#}"), expected);
        Ok(())
    }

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
    #[case::no_token("provider='bge-m3'\nhost='novita'", "invalid token: it is missing")]
    #[case::other_field(
        "provider='bge-m3'\nhost='novita'\ntoken='DEMO-token'\nDEMO-setting='other'",
        "unknown field, expected one of: host, token"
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
    fn only_a_provider_that_was_designated_is_trusted(
        #[case] setting: &str,
        #[case] trusted: bool,
    ) -> Result<()> {
        let provider = default_profile(&format!("{OWN}url='http://127.0.0.1/v1'\n{setting}"))?;
        assert_eq!(provider.is_trusted_local(), trusted);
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
        assert!(config.profiles["default"].is_trusted_local());
        assert!(!config.profiles["green"].is_trusted_local());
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
}
