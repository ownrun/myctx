//! Which providers there are, and which model each of them runs.

use myctx_types::{EmbeddingModelKey, EmbeddingModelKeyError};
use reqwest::Url;
use sha2::{Digest as _, Sha256};
use strum::VariantArray;

use crate::credentials::{CloudflareAccountId, TokenFile};

pub(crate) const BGE_M3_AT_CLOUDFLARE: &str = "@cf/baai/bge-m3";

/// Runs the BGE-M3 model behind the OpenAI request format. The vectors match the
/// ones from Workers AI, so changing the provider keeps the index.
///
/// People write the names in their settings, so they must not change.
///
/// Before you add one, run `myctx embeddings check` with it, because its vectors have to match. Then add it to
/// `docs/research/embedding-hosts.md` and `docs/server-installation.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, VariantArray)]
pub enum BgeM3Provider {
    DeepInfra,
    Novita,
    /// Passes requests on to other companies that run the model.
    OpenRouter,
    OvhCloud,
    SiliconFlow,
}

impl BgeM3Provider {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    /// Its name in the settings, in logs and in the output of commands.
    pub fn name(self) -> &'static str {
        match self {
            Self::DeepInfra => "deepinfra",
            Self::Novita => "novita",
            Self::OpenRouter => "openrouter",
            Self::OvhCloud => "ovhcloud",
            Self::SiliconFlow => "siliconflow",
        }
    }

    /// The endpoint and the name that the model has there.
    pub(crate) fn endpoint(self) -> (&'static str, &'static str) {
        match self {
            Self::DeepInfra => (
                "https://api.deepinfra.com/v1/openai/embeddings",
                "BAAI/bge-m3",
            ),
            Self::Novita => ("https://api.novita.ai/openai/v1/embeddings", "baai/bge-m3"),
            Self::OpenRouter => ("https://openrouter.ai/api/v1/embeddings", "baai/bge-m3"),
            Self::OvhCloud => (
                "https://oai.endpoints.kepler.ai.cloud.ovh.net/v1/embeddings",
                "bge-m3",
            ),
            Self::SiliconFlow => ("https://api.siliconflow.com/v1/embeddings", "BAAI/bge-m3"),
        }
    }
}

/// Where a provider of one's own runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderPlace {
    Remote,
    /// On the machine of the server. Requests to it never go through a proxy.
    Local,
    /// Also on the machine of the server, and the administrator lets it have protected texts.
    TrustedLocal,
}

/// Turns texts into vectors.
#[derive(Debug, Clone)]
pub enum EmbeddingProvider {
    Cloudflare {
        account_id: CloudflareAccountId,
        token_file: TokenFile,
    },
    BgeM3 {
        provider: BgeM3Provider,
        token_file: TokenFile,
    },
    OpenAiCompatible {
        endpoint: Url,
        place: ProviderPlace,
        model: String,
        dimensions: usize,
        token_file: Option<TokenFile>,
    },
}

impl EmbeddingProvider {
    /// Its name in logs and in the output of commands.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Cloudflare { .. } => "cloudflare",
            Self::BgeM3 { provider, .. } => provider.name(),
            Self::OpenAiCompatible { .. } => "compatible",
        }
    }

    /// The name that the model has at this provider.
    pub fn model(&self) -> &str {
        match self {
            Self::Cloudflare { .. } => BGE_M3_AT_CLOUDFLARE,
            Self::BgeM3 { provider, .. } => provider.endpoint().1,
            Self::OpenAiCompatible { model, .. } => model,
        }
    }

    /// How many numbers each vector has.
    pub fn dimensions(&self) -> usize {
        match self {
            Self::Cloudflare { .. } | Self::BgeM3 { .. } => 1024,
            Self::OpenAiCompatible { dimensions, .. } => *dimensions,
        }
    }

    /// Saved vectors are only valid for the same key. If it changes, everything has to be indexed again.
    pub fn model_key(&self) -> Result<EmbeddingModelKey, EmbeddingModelKeyError> {
        // `v1` also stands for the way in which the caller makes the texts. It has to change with them.
        match self {
            // All providers of the same model share its vectors.
            Self::Cloudflare { .. } | Self::BgeM3 { .. } => {
                EmbeddingModelKey::try_new("cloudflare/bge-m3/v1")
            }
            Self::OpenAiCompatible {
                endpoint,
                model,
                dimensions,
                ..
            } => {
                let mut digest = Sha256::new();
                digest.update(endpoint.as_str());
                digest.update([0]);
                digest.update(model);
                EmbeddingModelKey::try_new(format!(
                    "compatible/v1/{dimensions}/{}",
                    hex::encode(digest.finalize())
                ))
            }
        }
    }

    pub fn accepts_protected_inputs(&self) -> bool {
        self.place() == ProviderPlace::TrustedLocal
    }

    pub(crate) fn is_local(&self) -> bool {
        self.place() != ProviderPlace::Remote
    }

    fn place(&self) -> ProviderPlace {
        match self {
            Self::Cloudflare { .. } | Self::BgeM3 { .. } => ProviderPlace::Remote,
            Self::OpenAiCompatible { place, .. } => *place,
        }
    }

    pub(crate) fn token_file(&self) -> Option<&TokenFile> {
        match self {
            Self::Cloudflare { token_file, .. } | Self::BgeM3 { token_file, .. } => {
                Some(token_file)
            }
            Self::OpenAiCompatible { token_file, .. } => token_file.as_ref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use rstest::rstest;

    use super::*;

    fn token_file() -> TokenFile {
        TokenFile {
            path: "/token".into(),
            read: |_| anyhow::bail!("this test needs no token"),
        }
    }

    fn cloudflare() -> Result<EmbeddingProvider> {
        Ok(EmbeddingProvider::Cloudflare {
            account_id: CloudflareAccountId::try_new("0".repeat(32).into())?,
            token_file: token_file(),
        })
    }

    fn own(place: ProviderPlace) -> Result<EmbeddingProvider> {
        Ok(EmbeddingProvider::OpenAiCompatible {
            endpoint: "http://127.0.0.1:8080/v1".parse()?,
            place,
            model: "green".into(),
            dimensions: 384,
            token_file: None,
        })
    }

    #[test]
    fn the_names_in_the_settings_stay() {
        assert_eq!(
            BgeM3Provider::VARIANTS
                .iter()
                .map(|provider| provider.name())
                .collect::<Vec<_>>(),
            [
                "deepinfra",
                "novita",
                "openrouter",
                "ovhcloud",
                "siliconflow"
            ]
        );
    }

    // Never change these values. Everybody would have to index everything again.
    #[test]
    fn the_keys_of_saved_vectors_stay() -> Result<()> {
        let bge_m3 = cloudflare()?;
        assert_eq!(bge_m3.model_key()?.as_str(), "cloudflare/bge-m3/v1");
        assert_eq!(bge_m3.dimensions(), 1024);
        assert_eq!(
            EmbeddingProvider::OpenAiCompatible {
                endpoint: "http://127.0.0.1:8080/v1/embeddings".parse()?,
                place: ProviderPlace::Local,
                model: "green".into(),
                dimensions: 384,
                token_file: None,
            }
            .model_key()?
            .as_str(),
            "compatible/v1/384/91686497ee5f20095722031fd59eb5b286dac983ff350b20d6e2d52b1d7f07fd"
        );
        Ok(())
    }

    #[test]
    fn providers_of_one_model_share_its_stored_vectors() -> Result<()> {
        let cloudflare = cloudflare()?;
        BgeM3Provider::VARIANTS.iter().for_each(|&provider| {
            let other = EmbeddingProvider::BgeM3 {
                provider,
                token_file: token_file(),
            };
            assert_eq!(other.model_key(), cloudflare.model_key());
            assert_eq!(other.dimensions(), cloudflare.dimensions());
        });
        Ok(())
    }

    #[rstest]
    #[case::cloudflare(cloudflare(), (false, false))]
    #[case::hosted(
        Ok(EmbeddingProvider::BgeM3 { provider: BgeM3Provider::Novita, token_file: token_file() }),
        (false, false)
    )]
    #[case::remote(own(ProviderPlace::Remote), (false, false))]
    #[case::local(own(ProviderPlace::Local), (false, true))]
    #[case::trusted(own(ProviderPlace::TrustedLocal), (true, true))]
    fn protected_texts_and_the_proxy_depend_on_the_place(
        #[case] provider: Result<EmbeddingProvider>,
        #[case] expected: (bool, bool),
    ) -> Result<()> {
        let provider = provider?;
        assert_eq!(
            (provider.accepts_protected_inputs(), provider.is_local()),
            expected
        );
        Ok(())
    }
}
