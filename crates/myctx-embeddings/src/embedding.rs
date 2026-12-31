use serde::Deserialize;

/// One validated passage or query vector. Never log the coordinates.
#[derive(Deserialize)]
#[serde(try_from = "Vec<f32>")]
pub struct Embedding(Vec<f32>);

#[derive(Debug, thiserror::Error)]
#[error("invalid embedding")]
pub struct InvalidEmbedding;

impl TryFrom<Vec<f32>> for Embedding {
    type Error = InvalidEmbedding;

    fn try_from(values: Vec<f32>) -> Result<Self, Self::Error> {
        if !(Self::MIN_DIMENSIONS..=Self::MAX_DIMENSIONS).contains(&values.len())
            || !values.iter().all(|v| v.is_finite())
            || !values.iter().any(|v| *v != 0.0)
        {
            return Err(InvalidEmbedding);
        }
        Ok(Self(values))
    }
}

impl Embedding {
    /// The columns for vectors and for the dimensions of a model have the same limits.
    pub const MIN_DIMENSIONS: usize = 2;
    pub const MAX_DIMENSIONS: usize = 4096;

    pub fn as_slice(&self) -> &[f32] {
        &self.0
    }

    /// Cosine distance, the measure search ranks by.
    pub(crate) fn distance(&self, other: &Self) -> f64 {
        let dot = |a: &[f32], b: &[f32]| -> f64 {
            a.iter()
                .zip(b)
                .map(|(x, y)| f64::from(*x) * f64::from(*y))
                .sum()
        };
        1.0 - dot(&self.0, &other.0) / (dot(&self.0, &self.0) * dot(&other.0, &other.0)).sqrt()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distance_ignores_length() -> Result<(), InvalidEmbedding> {
        let v = |x: f32, y: f32| Embedding::try_from(vec![x, y]);
        assert!(v(1.0, 0.0)?.distance(&v(5.0, 0.0)?).abs() < 1e-9);
        assert!((v(1.0, 0.0)?.distance(&v(0.0, 2.0)?) - 1.0).abs() < 1e-9);
        Ok(())
    }

    #[test]
    fn a_vector_has_2_to_4096_numbers() {
        [(1, false), (2, true), (4096, true), (4097, false)]
            .into_iter()
            .for_each(|(numbers, valid)| {
                let vector = Embedding::try_from(vec![1.0; numbers]);
                assert_eq!(vector.is_ok(), valid, "{numbers}");
            });
    }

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
