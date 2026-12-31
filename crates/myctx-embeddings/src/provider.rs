//! Which providers there are, and which model each of them runs.

use myctx_types::{EmbeddingModelKey, EmbeddingModelKeyError, is_loopback_url};
use nutype::nutype;
use reqwest::Url;
use sha2::{Digest as _, Sha256};
use strum::{EnumString, IntoStaticStr, VariantNames};

use crate::credentials::{CloudflareAccountId, EmbeddingToken};

pub(crate) const BGE_M3_AT_CLOUDFLARE: &str = "@cf/baai/bge-m3";

/// Runs BGE-M3 behind the OpenAI request format. The vectors match the ones from Workers AI, so changing the provider
/// keeps the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumString, IntoStaticStr, VariantNames)]
#[strum(serialize_all = "lowercase")]
pub enum BgeM3Provider {
    DeepInfra,
    Novita,
    /// Passes requests on to other companies that run the model.
    OpenRouter,
    OvhCloud,
    SiliconFlow,
}

impl BgeM3Provider {
    pub const NAMES: &'static [&'static str] = <Self as VariantNames>::VARIANTS;

    pub(crate) fn address_and_model(self) -> (&'static str, &'static str) {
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

/// Where a provider of one's own answers.
#[derive(Debug, Clone)]
pub struct Endpoint {
    url: Url,
    trusted: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum EndpointError {
    #[error("must be HTTPS or loopback HTTP, without credentials, query or fragment")]
    NotPlainHttpsOrLoopback,
    #[error("must be a loopback endpoint")]
    NotLocal,
}

impl Endpoint {
    pub fn new(url: Url) -> Result<Self, EndpointError> {
        let private = url.scheme() == "https" || url.scheme() == "http" && is_loopback_url(&url);
        let only_an_address = url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none();
        if !private || !only_an_address {
            return Err(EndpointError::NotPlainHttpsOrLoopback);
        }
        Ok(Self {
            url,
            trusted: false,
        })
    }

    /// The administrator lets it have protected texts.
    pub fn trusted_local(url: Url) -> Result<Self, EndpointError> {
        if !is_loopback_url(&url) {
            return Err(EndpointError::NotLocal);
        }
        Ok(Self {
            trusted: true,
            ..Self::new(url)?
        })
    }

    pub(crate) fn url(&self) -> &Url {
        &self.url
    }
}

// Not trimmed, because it is part of the key of the model.
#[nutype(
    validate(predicate = |name| !name.trim().is_empty()),
    derive(Debug, Clone, AsRef)
)]
pub struct ModelName(String);

pub(crate) const MAX_DIMENSIONS: usize = 4096;

/// How many numbers a vector has.
#[nutype(
    validate(with = check_dimensions, error = DimensionsOutsideLimit),
    derive(Debug, Clone, Copy)
)]
pub struct EmbeddingDimensions(usize);

#[derive(Debug, thiserror::Error)]
#[error("must be between 2 and {MAX_DIMENSIONS}, not {0}.")]
pub struct DimensionsOutsideLimit(usize);

fn check_dimensions(entered: &usize) -> Result<(), DimensionsOutsideLimit> {
    if (2..=MAX_DIMENSIONS).contains(entered) {
        Ok(())
    } else {
        Err(DimensionsOutsideLimit(*entered))
    }
}

#[derive(Debug, Clone)]
pub enum EmbeddingProvider {
    Cloudflare {
        account_id: CloudflareAccountId,
        token: Option<EmbeddingToken>,
    },
    BgeM3 {
        provider: BgeM3Provider,
        token: Option<EmbeddingToken>,
    },
    OpenAiCompatible {
        endpoint: Endpoint,
        model: ModelName,
        dimensions: EmbeddingDimensions,
        token: Option<EmbeddingToken>,
    },
}

impl EmbeddingProvider {
    /// For logs and the output of commands.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Cloudflare { .. } => "cloudflare",
            Self::BgeM3 { provider, .. } => provider.into(),
            Self::OpenAiCompatible { .. } => "compatible",
        }
    }

    /// The name that the model has at this provider.
    pub fn model(&self) -> &str {
        match self {
            Self::Cloudflare { .. } => BGE_M3_AT_CLOUDFLARE,
            Self::BgeM3 { provider, .. } => provider.address_and_model().1,
            Self::OpenAiCompatible { model, .. } => model.as_ref(),
        }
    }

    pub fn dimensions(&self) -> usize {
        match self {
            Self::Cloudflare { .. } | Self::BgeM3 { .. } => 1024,
            Self::OpenAiCompatible { dimensions, .. } => dimensions.into_inner(),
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
                digest.update(endpoint.url.as_str());
                digest.update([0]);
                digest.update(model.as_ref());
                EmbeddingModelKey::try_new(format!(
                    "compatible/v1/{}/{}",
                    dimensions.into_inner(),
                    hex::encode(digest.finalize())
                ))
            }
        }
    }

    pub fn accepts_protected_inputs(&self) -> bool {
        matches!(self, Self::OpenAiCompatible { endpoint, .. } if endpoint.trusted)
    }

    pub(crate) fn is_local(&self) -> bool {
        matches!(self, Self::OpenAiCompatible { endpoint, .. } if is_loopback_url(&endpoint.url))
    }

    /// The settings make sure that a provider that needs a token gets one.
    pub fn with_token(mut self, new: EmbeddingToken) -> Self {
        let (Self::Cloudflare { token, .. }
        | Self::BgeM3 { token, .. }
        | Self::OpenAiCompatible { token, .. }) = &mut self;
        *token = Some(new);
        self
    }

    pub(crate) fn token(&self) -> Option<&EmbeddingToken> {
        let (Self::Cloudflare { token, .. }
        | Self::BgeM3 { token, .. }
        | Self::OpenAiCompatible { token, .. }) = self;
        token.as_ref()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use anyhow::Result;
    use rstest::rstest;

    use super::*;

    pub(crate) fn cloudflare() -> Result<EmbeddingProvider> {
        Ok(EmbeddingProvider::Cloudflare {
            account_id: CloudflareAccountId::try_new("0".repeat(32).into())?,
            token: None,
        })
    }

    pub(crate) fn own(url: &str) -> Result<EmbeddingProvider> {
        Ok(EmbeddingProvider::OpenAiCompatible {
            endpoint: Endpoint::new(url.parse()?)?,
            model: ModelName::try_new("green")?,
            dimensions: EmbeddingDimensions::try_new(2)?,
            token: None,
        })
    }

    // Change the keys in these two tests only together with the texts that the model gets. Everything is indexed again
    // then.
    #[test]
    fn the_key_of_bge_m3_stays() -> Result<()> {
        assert_eq!(cloudflare()?.model_key()?.as_str(), "cloudflare/bge-m3/v1");
        assert_eq!(cloudflare()?.dimensions(), 1024);
        Ok(())
    }

    #[rstest]
    #[case::path(
        "http://127.0.0.1:8080/v1/embeddings",
        "91686497ee5f20095722031fd59eb5b286dac983ff350b20d6e2d52b1d7f07fd"
    )]
    #[case::no_path(
        "https://embeddings.example.com",
        "2583d110aa288794fd0c371aae9d7d4ac64410f4c3aadc3c5aeeb212c7970259"
    )]
    #[case::slash(
        "https://embeddings.example.com/v1/",
        "c0f838fd4d8134494072e05a3bc0ffcb279f370c94b139338d881c65f497999f"
    )]
    #[case::capitals(
        "https://Embeddings.Example.COM/V1",
        "7ff40db0449004ba1e988c4d4b5bb8186287324e2661114acd47e50f5fea5326"
    )]
    #[case::port(
        "https://embeddings.example.com:443/v1",
        "7958279a55a6f03b9bf3fdf88143f377a78837c8b8a6ceacf99ad91ddd382f28"
    )]
    fn the_key_of_ones_own_model_stays(#[case] url: &str, #[case] digest: &str) -> Result<()> {
        let mut own = own(url)?;
        if let EmbeddingProvider::OpenAiCompatible { dimensions, .. } = &mut own {
            *dimensions = EmbeddingDimensions::try_new(384)?;
        }
        assert_eq!(
            own.model_key()?.as_str(),
            format!("compatible/v1/384/{digest}")
        );
        Ok(())
    }

    #[rstest]
    #[case("https://embeddings.example.com/v1", true, false)]
    #[case("http://127.0.0.1:8080/v1", true, true)]
    #[case("http://embeddings.example.com/v1", false, false)]
    #[case("ftp://localhost/v1", false, false)]
    #[case("https://user@localhost/v1", false, false)]
    #[case("https://:password@localhost/v1", false, false)]
    #[case("https://localhost/v1?token=x", false, false)]
    #[case("https://localhost/v1#x", false, false)]
    fn only_a_safe_endpoint_on_this_machine_can_be_trusted(
        #[case] url: Url,
        #[case] allowed: bool,
        #[case] trusted: bool,
    ) {
        assert_eq!(Endpoint::new(url.clone()).is_ok(), allowed);
        assert_eq!(Endpoint::trusted_local(url).is_ok(), trusted);
    }

    #[test]
    fn only_a_trusted_provider_gets_protected_texts() -> Result<()> {
        let mut provider = own("http://localhost/v1")?;
        assert!(!provider.accepts_protected_inputs());
        assert!(!cloudflare()?.accepts_protected_inputs());
        if let EmbeddingProvider::OpenAiCompatible { endpoint, .. } = &mut provider {
            *endpoint = Endpoint::trusted_local(endpoint.url.clone())?;
        }
        assert!(provider.accepts_protected_inputs());
        Ok(())
    }

    #[rstest]
    #[case(1, false)]
    #[case(2, true)]
    #[case(4096, true)]
    #[case(4097, false)]
    fn the_dimensions_have_a_limit(#[case] entered: usize, #[case] allowed: bool) {
        assert_eq!(EmbeddingDimensions::try_new(entered).is_ok(), allowed);
    }

    #[test]
    fn a_model_has_a_name() {
        assert!(ModelName::try_new(" ").is_err());
    }
}
