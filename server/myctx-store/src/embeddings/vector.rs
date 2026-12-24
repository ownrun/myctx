use serde::Deserialize;

/// One validated passage or query vector. Never log the coordinates.
#[derive(Deserialize)]
#[serde(try_from = "Vec<f32>")]
pub(super) struct Embedding(Vec<f32>);

#[derive(Debug, thiserror::Error)]
#[error("invalid embedding")]
pub(super) struct InvalidEmbedding;

impl TryFrom<Vec<f32>> for Embedding {
    type Error = InvalidEmbedding;

    fn try_from(values: Vec<f32>) -> Result<Self, Self::Error> {
        if !(2..=4096).contains(&values.len())
            || !values.iter().all(|v| v.is_finite())
            || !values.iter().any(|v| *v != 0.0)
        {
            return Err(InvalidEmbedding);
        }
        Ok(Self(values))
    }
}

impl Embedding {
    pub(super) fn as_slice(&self) -> &[f32] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_finite_coordinates() {
        [f32::INFINITY, f32::NEG_INFINITY, f32::NAN]
            .into_iter()
            .for_each(|value| {
                let mut values = vec![1.0; 3];
                values[0] = value;
                assert!(Embedding::try_from(values).is_err());
            });
    }
}
