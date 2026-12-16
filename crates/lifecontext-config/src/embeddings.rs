use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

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

/// Deployment-only credentials. Tokens are read from owner-only files on demand.
#[derive(Clone)]
pub enum EmbeddingBackend {
    Cloudflare {
        account_id: String,
        token_file: PathBuf,
    },
    OpenAiCompatible {
        endpoint: url::Url,
        model: String,
        dimensions: usize,
        token_file: Option<PathBuf>,
    },
}

impl EmbeddingBackend {
    pub fn token_file(&self) -> Option<&Path> {
        match self {
            Self::Cloudflare { token_file, .. } => Some(token_file),
            Self::OpenAiCompatible { token_file, .. } => token_file.as_deref(),
        }
    }

    pub(crate) fn load(lookup: &impl Fn(&str) -> Option<String>) -> Result<Option<Self>> {
        let account = lookup("LIFECONTEXT_CLOUDFLARE_ACCOUNT_ID");
        let file = lookup("LIFECONTEXT_WORKERS_AI_TOKEN_FILE");
        let endpoint = lookup("LIFECONTEXT_EMBEDDING_URL");
        let model = lookup("LIFECONTEXT_EMBEDDING_MODEL");
        let dimensions = lookup("LIFECONTEXT_EMBEDDING_DIMENSIONS");
        let key = lookup("LIFECONTEXT_EMBEDDING_TOKEN_FILE");
        let backend = if endpoint.is_some()
            || model.is_some()
            || dimensions.is_some()
            || key.is_some()
        {
            ensure!(
                account.is_none() && file.is_none(),
                "configure only one embedding provider"
            );
            let endpoint =
                url::Url::parse(&endpoint.context("missing LIFECONTEXT_EMBEDDING_URL")?)?;
            let local = match endpoint.host() {
                Some(url::Host::Domain("localhost")) => true,
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                _ => false,
            };
            ensure!(
                (endpoint.scheme() == "https" || (endpoint.scheme() == "http" && local))
                    && endpoint.username().is_empty()
                    && endpoint.password().is_none()
                    && endpoint.query().is_none()
                    && endpoint.fragment().is_none(),
                "embedding endpoint requires HTTPS or loopback HTTP without credentials, query or fragment"
            );
            let model = model
                .filter(|s| !s.trim().is_empty())
                .context("missing LIFECONTEXT_EMBEDDING_MODEL")?;
            let dimensions = dimensions
                .context("missing LIFECONTEXT_EMBEDDING_DIMENSIONS")?
                .parse()?;
            ensure!(
                (2..=4096).contains(&dimensions),
                "invalid embedding dimensions"
            );
            Self::OpenAiCompatible {
                endpoint,
                model,
                dimensions,
                token_file: key.map(PathBuf::from),
            }
        } else if account.is_some() || file.is_some() {
            let account_id = account.context("missing LIFECONTEXT_CLOUDFLARE_ACCOUNT_ID")?;
            ensure!(
                account_id.len() == 32 && account_id.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid LIFECONTEXT_CLOUDFLARE_ACCOUNT_ID"
            );
            Self::Cloudflare {
                account_id,
                token_file: file
                    .context("missing LIFECONTEXT_WORKERS_AI_TOKEN_FILE")?
                    .into(),
            }
        } else {
            return Ok(None);
        };
        ensure!(
            backend.token_file().is_none_or(Path::is_absolute),
            "embedding token file must have an absolute path"
        );
        Ok(Some(backend))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatible_backend_requires_a_single_safe_destination() {
        let load = |url: &str, extra: Option<&str>| {
            EmbeddingBackend::load(&|k| match k {
                "LIFECONTEXT_EMBEDDING_URL" => Some(url.into()),
                "LIFECONTEXT_EMBEDDING_MODEL" => Some("local".into()),
                "LIFECONTEXT_EMBEDDING_DIMENSIONS" => Some("384".into()),
                "LIFECONTEXT_WORKERS_AI_TOKEN_FILE" => extra.map(str::to_owned),
                _ => None,
            })
        };
        let local = "http://127.0.0.1:8080/v1/embeddings";
        assert!(matches!(
            load(local, None),
            Ok(Some(EmbeddingBackend::OpenAiCompatible {
                dimensions: 384,
                ..
            }))
        ));
        assert!(load(local, Some("/secret")).is_err());
        for url in [
            "http://example.com",
            "https://user:pass@example.com",
            "https://example.com/?token=x",
        ] {
            assert!(load(url, None).is_err());
        }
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
        for input in [
            "mode='auto'",
            "user_ids=[]",
            "token_file='path'",
            "include_circles=true",
        ] {
            assert!(toml::from_str::<EmbeddingsConfig>(input).is_err());
        }
        Ok(())
    }
}
