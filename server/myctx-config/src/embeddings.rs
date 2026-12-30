use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use myctx_secret::SecretText;
use myctx_types::EmbeddingProfile;
use serde::Deserialize;

use crate::limits::EmbeddingDimensions;

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EmbeddingMode {
    #[default]
    Off,
    Fallback,
    Hybrid,
}

#[derive(Debug, Clone, Copy, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct EmbeddingsConfig {
    pub mode: EmbeddingMode,
}

/// Services that run the BGE-M3 model behind the OpenAI request format. Their
/// vectors match the ones from Workers AI, so changing host keeps the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BgeM3Host {
    DeepInfra,
    Novita,
    /// Passes requests on to other hosts of the model.
    OpenRouter,
    OvhCloud,
    SiliconFlow,
}

impl BgeM3Host {
    pub(crate) const ALL: [Self; 5] = [
        Self::DeepInfra,
        Self::Novita,
        Self::OpenRouter,
        Self::OvhCloud,
        Self::SiliconFlow,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::DeepInfra => "deepinfra",
            Self::Novita => "novita",
            Self::OpenRouter => "openrouter",
            Self::OvhCloud => "ovhcloud",
            Self::SiliconFlow => "siliconflow",
        }
    }

    fn parse(name: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|host| host.name() == name)
            .with_context(|| {
                format!(
                    "unknown MYCTX_EMBEDDING_PROVIDER, use one of: {}",
                    Self::ALL.map(Self::name).join(", ")
                )
            })
    }
}

/// Deployment-only credentials. Tokens are read from owner-only files on demand.
#[derive(Debug, Clone)]
pub enum EmbeddingBackend {
    Cloudflare {
        account_id: SecretText,
        token_file: PathBuf,
    },
    BgeM3 {
        host: BgeM3Host,
        token_file: PathBuf,
    },
    OpenAiCompatible {
        endpoint: url::Url,
        trusted_local: bool,
        model: String,
        dimensions: EmbeddingDimensions,
        token_file: Option<PathBuf>,
    },
}

fn loopback(endpoint: &url::Url) -> bool {
    match endpoint.host() {
        Some(url::Host::Domain("localhost")) => true,
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    }
}

impl EmbeddingBackend {
    pub(crate) fn accepts_protected_inputs(&self) -> bool {
        matches!(self, Self::OpenAiCompatible { trusted_local: true, endpoint, .. } if loopback(endpoint))
    }

    pub(crate) fn is_loopback(&self) -> bool {
        matches!(self, Self::OpenAiCompatible { endpoint, .. } if loopback(endpoint))
    }

    pub fn token_file(&self) -> Option<&Path> {
        match self {
            Self::Cloudflare { token_file, .. } | Self::BgeM3 { token_file, .. } => {
                Some(token_file)
            }
            Self::OpenAiCompatible { token_file, .. } => token_file.as_deref(),
        }
    }

    pub fn profiles_from_env() -> Result<BTreeMap<EmbeddingProfile, Self>> {
        Self::profiles(&|key| std::env::var(key).ok())
    }

    pub(crate) fn profiles(
        lookup: &impl Fn(&str) -> Option<String>,
    ) -> Result<BTreeMap<EmbeddingProfile, Self>> {
        let mut profiles = BTreeMap::new();
        if let Some(backend) = Self::load(lookup)? {
            profiles.insert("default".parse()?, backend);
        }
        if let Some(names) = lookup("MYCTX_EMBEDDING_PROFILES") {
            names.split(',').map(str::trim).try_for_each(|name| {
                let name = EmbeddingProfile::try_new(name)?;
                anyhow::ensure!(
                    name.as_str() != "default" && !profiles.contains_key(&name),
                    "invalid or duplicate embedding profile"
                );
                let prefix = format!("MYCTX_PROFILE_{}_", name.as_str().to_ascii_uppercase());
                let backend = Self::load(&|key| {
                    lookup(&format!("{prefix}{}", key.trim_start_matches("MYCTX_")))
                })
                .with_context(|| format!("invalid embedding profile {name}"))?
                .with_context(|| format!("missing settings for embedding profile {name}"))?;
                profiles.insert(name, backend);
                anyhow::Ok(())
            })?;
        }
        Ok(profiles)
    }

    fn load(lookup: &impl Fn(&str) -> Option<String>) -> Result<Option<Self>> {
        let account = lookup("MYCTX_CLOUDFLARE_ACCOUNT_ID").map(SecretText::from);
        let file = lookup("MYCTX_WORKERS_AI_TOKEN_FILE");
        let local_url = lookup("MYCTX_LOCAL_EMBEDDING_URL");
        let trusted_local = local_url.is_some();
        let endpoint = lookup("MYCTX_EMBEDDING_URL");
        anyhow::ensure!(
            !trusted_local || endpoint.is_none(),
            "configure only one embedding URL"
        );
        let endpoint = endpoint.or(local_url);
        let model = lookup("MYCTX_EMBEDDING_MODEL");
        let dimensions = lookup("MYCTX_EMBEDDING_DIMENSIONS");
        let key = lookup("MYCTX_EMBEDDING_TOKEN_FILE");
        let backend = if let Some(host) = lookup("MYCTX_EMBEDDING_PROVIDER") {
            anyhow::ensure!(
                account.is_none() && file.is_none() && endpoint.is_none(),
                "configure only one embedding provider"
            );
            anyhow::ensure!(
                model.is_none() && dimensions.is_none(),
                "MYCTX_EMBEDDING_PROVIDER sets the model and its dimensions"
            );
            Self::BgeM3 {
                host: BgeM3Host::parse(&host)?,
                token_file: key.context("missing MYCTX_EMBEDDING_TOKEN_FILE")?.into(),
            }
        } else if endpoint.is_some() || model.is_some() || dimensions.is_some() || key.is_some() {
            anyhow::ensure!(
                account.is_none() && file.is_none(),
                "configure only one embedding provider"
            );
            let endpoint = url::Url::parse(&endpoint.context("missing MYCTX_EMBEDDING_URL")?)?;
            let local = loopback(&endpoint);
            anyhow::ensure!(
                !trusted_local || local,
                "MYCTX_LOCAL_EMBEDDING_URL must be a loopback endpoint"
            );
            anyhow::ensure!(
                (endpoint.scheme() == "https" || (endpoint.scheme() == "http" && local))
                    && endpoint.username().is_empty()
                    && endpoint.password().is_none()
                    && endpoint.query().is_none()
                    && endpoint.fragment().is_none(),
                "embedding endpoint requires HTTPS or loopback HTTP without credentials, query or fragment"
            );
            let model = model
                .filter(|s| !s.trim().is_empty())
                .context("missing MYCTX_EMBEDDING_MODEL")?;
            let dimensions = dimensions
                .context("missing MYCTX_EMBEDDING_DIMENSIONS")?
                .parse()
                .map_err(anyhow::Error::from)
                .and_then(|number| Ok(EmbeddingDimensions::try_new(number)?))
                .context("invalid MYCTX_EMBEDDING_DIMENSIONS")?;
            Self::OpenAiCompatible {
                endpoint,
                trusted_local,
                model,
                dimensions,
                token_file: key.map(PathBuf::from),
            }
        } else if account.is_some() || file.is_some() {
            let account_id = account.context("missing MYCTX_CLOUDFLARE_ACCOUNT_ID")?;
            anyhow::ensure!(
                account_id.expose().len() == 32
                    && account_id.expose().bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid MYCTX_CLOUDFLARE_ACCOUNT_ID"
            );
            Self::Cloudflare {
                account_id,
                token_file: file.context("missing MYCTX_WORKERS_AI_TOKEN_FILE")?.into(),
            }
        } else {
            return Ok(None);
        };
        anyhow::ensure!(
            backend.token_file().is_none_or(Path::is_absolute),
            "embedding token file must have an absolute path"
        );
        Ok(Some(backend))
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[test]
    fn compatible_backend_requires_a_single_safe_destination() {
        let load = |url: &str, extra: Option<&str>| {
            EmbeddingBackend::load(&|k| match k {
                "MYCTX_EMBEDDING_URL" => Some(url.into()),
                "MYCTX_EMBEDDING_MODEL" => Some("local".into()),
                "MYCTX_EMBEDDING_DIMENSIONS" => Some("384".into()),
                "MYCTX_WORKERS_AI_TOKEN_FILE" => extra.map(str::to_owned),
                _ => None,
            })
        };
        let local = "http://127.0.0.1:8080/v1/embeddings";
        assert!(matches!(
            load(local, None),
            Ok(Some(EmbeddingBackend::OpenAiCompatible { dimensions, .. })) if dimensions.into_inner() == 384
        ));
        assert!(load(local, Some("/secret")).is_err());
        [
            "http://example.com",
            "https://user:pass@example.com",
            "https://example.com/?token=x",
        ]
        .into_iter()
        .for_each(|url| {
            assert!(load(url, None).is_err());
        });
    }

    #[rstest]
    #[case("1", Some("must be between 2 and 4096, not 1."))]
    #[case("2", None)]
    #[case("4096", None)]
    #[case("4097", Some("must be between 2 and 4096, not 4097."))]
    fn the_dimensions_have_a_limit(#[case] entered: &str, #[case] refused: Option<&str>) {
        let loaded = EmbeddingBackend::load(&|k| match k {
            "MYCTX_EMBEDDING_URL" => Some("http://127.0.0.1:8080/v1/embeddings".into()),
            "MYCTX_EMBEDDING_MODEL" => Some("local".into()),
            "MYCTX_EMBEDDING_DIMENSIONS" => Some(entered.into()),
            _ => None,
        });
        let error = loaded.err().map(|error| format!("{error:#}"));
        let expected = refused.map(|text| format!("invalid MYCTX_EMBEDDING_DIMENSIONS: {text}"));
        assert_eq!(error, expected);
    }

    #[test]
    fn protected_inputs_require_a_designated_local_provider() -> anyhow::Result<()> {
        let load = |regular: Option<&str>, local: Option<&str>| {
            EmbeddingBackend::load(&|key| match key {
                "MYCTX_EMBEDDING_URL" => regular.map(str::to_owned),
                "MYCTX_LOCAL_EMBEDDING_URL" => local.map(str::to_owned),
                "MYCTX_EMBEDDING_MODEL" => Some("test".into()),
                "MYCTX_EMBEDDING_DIMENSIONS" => Some("384".into()),
                _ => None,
            })
        };
        let url = Some("http://127.0.0.1:8081/embeddings");
        assert!(
            !load(url, None)?
                .context("ordinary")?
                .accepts_protected_inputs()
        );
        assert!(
            load(None, url)?
                .context("local")?
                .accepts_protected_inputs()
        );
        assert!(load(url, url).is_err());
        assert!(load(None, Some("https://host.example/v1")).is_err());
        Ok(())
    }

    #[test]
    fn named_hosts_need_only_a_key() -> Result<()> {
        let load = |name: &str, extra: &[(&str, &str)]| {
            EmbeddingBackend::load(&|k| {
                [("MYCTX_EMBEDDING_PROVIDER", name)]
                    .iter()
                    .chain(extra)
                    .find(|(key, _)| *key == k)
                    .map(|(_, value)| (*value).to_owned())
            })
        };
        let key = ("MYCTX_EMBEDDING_TOKEN_FILE", "/token");
        BgeM3Host::ALL.into_iter().try_for_each(|expected| {
            let backend = load(expected.name(), &[key])?.context("host")?;
            assert!(matches!(&backend, EmbeddingBackend::BgeM3 { host, .. } if *host == expected));
            assert!(!backend.accepts_protected_inputs() && !backend.is_loopback());
            anyhow::Ok(())
        })?;
        assert!(load("unknown", &[key]).is_err());
        assert!(load("novita", &[]).is_err());
        assert!(load("novita", &[("MYCTX_EMBEDDING_TOKEN_FILE", "token")]).is_err());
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
            EmbeddingBackend::profiles(&|k| {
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
        assert!(profiles["default"].accepts_protected_inputs());
        assert!(!profiles["green"].accepts_protected_inputs());
        assert!(profiles["green"].token_file().is_none());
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
