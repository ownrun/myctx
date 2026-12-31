//! What an answer says. It has to have one vector of the right size for each text.

use serde::Deserialize;

use crate::embedding::Embedding;
use crate::error::EmbeddingError;

#[derive(Deserialize)]
struct Reply {
    success: bool,
    result: Vectors,
}

#[derive(Deserialize)]
struct Vectors {
    data: Vec<Embedding>,
}

pub(crate) fn decode_cloudflare(
    bytes: &[u8],
    expected: usize,
    dimensions: usize,
) -> Result<Vec<Embedding>, EmbeddingError> {
    let reply: Reply = serde_json::from_slice(bytes)?;
    let data = reply.result.data;
    if !reply.success || data.len() != expected {
        return Err(EmbeddingError::Incomplete);
    }
    if data.iter().any(|v| v.as_slice().len() != dimensions) {
        return Err(EmbeddingError::WrongVectors);
    }
    Ok(data)
}

#[derive(Deserialize)]
struct IndexedReply {
    data: Vec<IndexedEmbedding>,
}

#[derive(Deserialize)]
struct IndexedEmbedding {
    index: usize,
    embedding: Embedding,
}

pub(crate) fn decode_openai(
    bytes: &[u8],
    expected: usize,
    dimensions: usize,
) -> Result<Vec<Embedding>, EmbeddingError> {
    let mut reply: IndexedReply = serde_json::from_slice(bytes)?;
    if reply.data.len() != expected {
        return Err(EmbeddingError::Incomplete);
    }
    reply.data.sort_unstable_by_key(|row| row.index);
    reply
        .data
        .into_iter()
        .enumerate()
        .map(|(n, row)| {
            (n == row.index && row.embedding.as_slice().len() == dimensions)
                .then_some(row.embedding)
                .ok_or(EmbeddingError::WrongVectors)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;

    #[test]
    fn compatible_batch_preserves_input_order_and_rejects_bad_indices() -> Result<()> {
        let data = br#"{"data":[{"index":1,"embedding":[1,2]},{"index":0,"embedding":[3,4]}]}"#;
        let batch = decode_openai(data, 2, 2)?;
        assert_eq!(batch[0].as_slice(), &[3.0, 4.0]);
        assert!(decode_openai(data, 1, 2).is_err());
        assert!(decode_openai(data, 2, 3).is_err());
        let repeated = br#"{"data":[{"index":0,"embedding":[1,2]},{"index":0,"embedding":[3,4]}]}"#;
        assert!(decode_openai(repeated, 2, 2).is_err());
        Ok(())
    }

    #[test]
    fn decoding_errors_do_not_repeat_the_response() {
        let error = decode_openai(br#"{"data":"private words"}"#, 1, 2)
            .err()
            .map(|e| format!("{:#}", anyhow::Error::from(e)));
        assert!(error.is_some_and(|e| e.contains("Data error") && !e.contains("private")));
    }

    #[test]
    fn checks_batch_shape_and_values() -> Result<()> {
        [
            (vec![1.0; 4], true),
            (vec![0.0; 4], false),
            (vec![1.0; 12], false),
        ]
        .into_iter()
        .try_for_each(|(vector, valid)| {
            let bytes = serde_json::to_vec(
                &serde_json::json!({"success":true, "result":{"data":[vector]}}),
            )?;
            assert_eq!(decode_cloudflare(&bytes, 1, 4).is_ok(), valid);
            assert!(decode_cloudflare(&bytes, 2, 4).is_err());
            anyhow::Ok(())
        })?;
        let refused = br#"{"success":false,"result":{"data":[[1,1,1,1]]}}"#;
        assert!(matches!(
            decode_cloudflare(refused, 1, 4),
            Err(EmbeddingError::Incomplete)
        ));
        Ok(())
    }
}
