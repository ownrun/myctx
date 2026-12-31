//! What comes back.

use serde::Deserialize;

use crate::embedding::Embedding;
use crate::error::EmbeddingError;
use crate::provider::EmbeddingProvider;

#[derive(Deserialize)]
struct CloudflareAnswer {
    success: bool,
    result: CloudflareVectors,
}

#[derive(Deserialize)]
struct CloudflareVectors {
    data: Vec<Embedding>,
}

#[derive(Deserialize)]
struct OpenAiAnswer {
    data: Vec<OpenAiVector>,
}

#[derive(Deserialize)]
struct OpenAiVector {
    index: usize,
    embedding: Embedding,
}

impl EmbeddingProvider {
    /// One vector for each text, in the order of the texts.
    pub(crate) fn read_answer(
        &self,
        answer: &[u8],
        texts: usize,
    ) -> Result<Vec<Embedding>, EmbeddingError> {
        let (complete, vectors): (bool, Vec<_>) = match self {
            Self::Cloudflare { .. } => {
                let answer: CloudflareAnswer = serde_json::from_slice(answer)?;
                (answer.success, answer.result.data)
            }
            Self::BgeM3 { .. } | Self::OpenAiCompatible { .. } => {
                let mut data = serde_json::from_slice::<OpenAiAnswer>(answer)?.data;
                data.sort_unstable_by_key(|vector| vector.index);
                (
                    data.iter().map(|vector| vector.index).eq(0..data.len()),
                    data.into_iter().map(|vector| vector.embedding).collect(),
                )
            }
        };
        if !complete || vectors.len() != texts {
            return Err(EmbeddingError::Failed(anyhow::anyhow!(
                "incomplete embedding response"
            )));
        }
        let expected = self.dimensions();
        match vectors.iter().find(|vector| vector.len() != expected) {
            Some(vector) => Err(EmbeddingError::Failed(anyhow::anyhow!(
                "the model gives vectors with {} dimensions, not {expected}",
                vector.len()
            ))),
            None => Ok(vectors),
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use rstest::rstest;
    use serde_json::json;

    use crate::provider::tests::{cloudflare, own};

    const INCOMPLETE: &str = "incomplete embedding response";
    const UNREADABLE: &str = "invalid embedding response (Data error at line 1 column ";

    #[rstest]
    #[case::other_order(
        r#"[{"index":1,"embedding":[1,2]},{"index":0,"embedding":[3,4]}]"#,
        None
    )]
    #[case::one_missing(r#"[{"index":0,"embedding":[1,2]}]"#, Some(INCOMPLETE))]
    #[case::one_twice(
        r#"[{"index":0,"embedding":[1,2]},{"index":0,"embedding":[3,4]}]"#,
        Some(INCOMPLETE)
    )]
    #[case::one_more(
        r#"[{"index":0,"embedding":[1,2]},{"index":1,"embedding":[3,4]},{"index":2,"embedding":[5,6]}]"#,
        Some(INCOMPLETE)
    )]
    #[case::other_size(
        r#"[{"index":0,"embedding":[1,2]},{"index":1,"embedding":[3,4,5]}]"#,
        Some("the model gives vectors with 3 dimensions, not 2")
    )]
    #[case::only_zeros(
        r#"[{"index":0,"embedding":[1,2]},{"index":1,"embedding":[0,0]}]"#,
        Some(UNREADABLE)
    )]
    #[case::infinite(
        r#"[{"index":0,"embedding":[1,2]},{"index":1,"embedding":[1,1e39]}]"#,
        Some(UNREADABLE)
    )]
    #[case::minus_infinite(
        r#"[{"index":0,"embedding":[1,2]},{"index":1,"embedding":[1,-1e39]}]"#,
        Some(UNREADABLE)
    )]
    fn each_text_has_one_good_vector(
        #[case] data: &str,
        #[case] refused: Option<&str>,
    ) -> Result<()> {
        let answer = format!(r#"{{"data":{data}}}"#);
        match own("http://localhost/v1")?.read_answer(answer.as_bytes(), 2) {
            Ok(vectors) => {
                assert_eq!(refused, None);
                let vectors: Vec<_> = vectors.iter().map(|vector| vector.as_slice()).collect();
                assert_eq!(vectors, [[3.0, 4.0], [1.0, 2.0]]);
            }
            Err(error) => {
                let error = error.to_string();
                assert!(refused.is_some_and(|r| error.starts_with(r)), "{error}");
            }
        }
        Ok(())
    }

    #[rstest]
    #[case(true)]
    #[case(false)]
    fn cloudflare_says_whether_it_worked(#[case] success: bool) -> Result<()> {
        let answer = json!({"success": success, "result": {"data": [vec![1.0; 1024]]}});
        let vectors = cloudflare()?.read_answer(answer.to_string().as_bytes(), 1);
        assert_eq!(vectors.is_ok(), success);
        Ok(())
    }
}
