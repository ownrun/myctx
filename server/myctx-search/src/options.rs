//! What search needs to know. The caller reads its settings, checks them and fills in these types.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use myctx_secret::SecretText;
use myctx_types::EmbeddingProfile;
use nutype::nutype;
use reqwest::Url;

/// The default finds by words only.
#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    pub mode: EmbeddingMode,
    pub profiles: BTreeMap<EmbeddingProfile, EmbeddingBackend>,
    /// Whether anybody has a limit for embeddings. PostgreSQL knows and enforces it. Without one it is not asked.
    pub limits_embeddings: bool,
}

/// When a search also goes by meaning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EmbeddingMode {
    #[default]
    Off,
    /// Only if no word matches.
    Fallback,
    Hybrid,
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
    /// Its name in logs and in the output of commands.
    pub fn name(self) -> &'static str {
        match self {
            Self::DeepInfra => "deepinfra",
            Self::Novita => "novita",
            Self::OpenRouter => "openrouter",
            Self::OvhCloud => "ovhcloud",
            Self::SiliconFlow => "siliconflow",
        }
    }

    /// The endpoint and the name this host gives the model.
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

/// Where an encoder of one's own runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncoderPlace {
    Remote,
    /// On the machine of the server. Requests to it never go through a proxy.
    Local,
    /// Also on the machine of the server, and the administrator lets it have protected texts.
    TrustedLocal,
}

/// Of the service that turns texts into vectors.
#[nutype(derive(Debug, AsRef))]
pub struct EmbeddingToken(SecretText);

/// It is part of the address of Workers AI. It opens nothing, but it should not be in a log.
#[nutype(
    validate(predicate = |id| id.expose().len() == 32 && id.expose().bytes().all(|b| b.is_ascii_hexdigit())),
    derive(Debug, Clone, AsRef)
)]
pub struct CloudflareAccountId(SecretText);

/// A token that is read for each request, so that somebody can replace the file without a restart.
#[derive(Debug, Clone)]
pub struct TokenFile {
    pub path: PathBuf,
    /// Also checks who else may use the file, and that it has a token. This crate only calls it.
    pub read: fn(&Path) -> anyhow::Result<EmbeddingToken>,
}

/// A service that turns texts into vectors.
#[derive(Debug, Clone)]
pub enum EmbeddingBackend {
    Cloudflare {
        account_id: CloudflareAccountId,
        token_file: TokenFile,
    },
    BgeM3 {
        host: BgeM3Host,
        token_file: TokenFile,
    },
    OpenAiCompatible {
        endpoint: Url,
        place: EncoderPlace,
        model: String,
        dimensions: usize,
        token_file: Option<TokenFile>,
    },
}

impl EmbeddingBackend {
    pub fn accepts_protected_inputs(&self) -> bool {
        self.place() == EncoderPlace::TrustedLocal
    }

    pub(crate) fn is_loopback(&self) -> bool {
        self.place() != EncoderPlace::Remote
    }

    fn place(&self) -> EncoderPlace {
        match self {
            Self::Cloudflare { .. } | Self::BgeM3 { .. } => EncoderPlace::Remote,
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

    fn cloudflare() -> Result<EmbeddingBackend> {
        Ok(EmbeddingBackend::Cloudflare {
            account_id: CloudflareAccountId::try_new("0".repeat(32).into())?,
            token_file: token_file(),
        })
    }

    fn own(place: EncoderPlace) -> Result<EmbeddingBackend> {
        Ok(EmbeddingBackend::OpenAiCompatible {
            endpoint: "http://127.0.0.1:8080/v1".parse()?,
            place,
            model: "green".into(),
            dimensions: 384,
            token_file: None,
        })
    }

    #[rstest]
    #[case("0123456789abcdefABCDEF0123456789", true)]
    #[case("0123456789abcdefABCDEF012345678", false)]
    #[case("0123456789abcdefABCDEF01234567890", false)]
    // It would lead to another address.
    #[case("0123456789abcdefABCDEF01234567/.", false)]
    fn an_account_id_has_32_hex_characters(#[case] id: &str, #[case] valid: bool) {
        assert_eq!(CloudflareAccountId::try_new(id.into()).is_ok(), valid);
    }

    #[rstest]
    #[case::cloudflare(cloudflare(), (false, false))]
    #[case::hosted(
        Ok(EmbeddingBackend::BgeM3 { host: BgeM3Host::Novita, token_file: token_file() }),
        (false, false)
    )]
    #[case::remote(own(EncoderPlace::Remote), (false, false))]
    #[case::local(own(EncoderPlace::Local), (false, true))]
    #[case::trusted(own(EncoderPlace::TrustedLocal), (true, true))]
    fn protected_texts_and_the_proxy_depend_on_the_place(
        #[case] backend: Result<EmbeddingBackend>,
        #[case] expected: (bool, bool),
    ) -> Result<()> {
        let backend = backend?;
        assert_eq!(
            (backend.accepts_protected_inputs(), backend.is_loopback()),
            expected
        );
        Ok(())
    }
}
