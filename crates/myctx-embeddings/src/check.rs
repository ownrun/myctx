//! Whether a provider works and runs the model that we expect.

use std::time::{Duration, Instant};

use crate::embedding::Embedding;
use crate::error::EmbeddingError;
use crate::provider::EmbeddingProvider;

pub struct ProviderCheck {
    pub query_duration: Duration,
    /// Whether the vectors match BGE-M3. None for any other model.
    pub same_model: Option<bool>,
}

/// Distances between the fixed texts below, measured with the published
/// BGE-M3 weights. The last one changes a lot if a provider shortens long input.
const BGE_M3_DISTANCES: [f64; 3] = [0.1448, 0.6210, 0.2381];

/// Cosine distance, the measure search ranks by.
fn distance(a: &[f32], b: &[f32]) -> f64 {
    let dot = |a: &[f32], b: &[f32]| -> f64 {
        a.iter()
            .zip(b)
            .map(|(x, y)| f64::from(*x) * f64::from(*y))
            .sum()
    };
    1.0 - dot(a, b) / (dot(a, a) * dot(b, b)).sqrt()
}

fn matches_bge_m3(query: &Embedding, passages: &[Embedding]) -> bool {
    passages.len() == BGE_M3_DISTANCES.len()
        && passages
            .iter()
            .zip(BGE_M3_DISTANCES)
            .all(|(p, expected)| (distance(query.as_slice(), p.as_slice()) - expected).abs() < 0.01)
}

impl EmbeddingProvider {
    /// Sends only fixed texts.
    pub async fn check(&self) -> Result<ProviderCheck, EmbeddingError> {
        let answer = "Renewing a passport takes about six weeks.";
        let long = "7#4 ".repeat(350) + answer;
        let deadline = Duration::from_secs(15);
        let started = Instant::now();
        let query = self
            .embed(&["How long does a passport renewal take?"], deadline)
            .await?;
        let query_duration = started.elapsed();
        let texts = [answer, "Oil the bicycle chain once a month.", &long];
        let passages = self.embed(&texts, deadline).await?;
        let same_model = match self {
            Self::OpenAiCompatible { .. } => None,
            Self::Cloudflare { .. } | Self::BgeM3 { .. } => {
                Some(query.iter().all(|q| matches_bge_m3(q, &passages)))
            }
        };
        Ok(ProviderCheck {
            query_duration,
            same_model,
        })
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;

    #[test]
    fn check_rejects_other_models_and_shortened_input() -> Result<()> {
        let at = |distance: f64| {
            let cos = 1.0 - distance;
            // Twice as long, because the length must not matter.
            Embedding::try_from(vec![
                2.0 * cos as f32,
                2.0 * (1.0 - cos * cos).sqrt() as f32,
            ])
        };
        let query = at(0.0)?;
        [
            ([0.145, 0.62, 0.24], true),
            // The long passage cut at 512 tokens.
            ([0.145, 0.62, 0.628], false),
            // Averaged words instead of the first one.
            ([0.084, 0.422, 0.24], false),
        ]
        .into_iter()
        .try_for_each(|(distances, expected)| {
            let passages = distances
                .into_iter()
                .map(at)
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(matches_bge_m3(&query, &passages), expected);
            assert!(!matches_bge_m3(&query, &passages[..2]));
            anyhow::Ok(())
        })
    }
}
