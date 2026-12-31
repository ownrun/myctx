//! The commands for the models of semantic search compare and remove the vectors of documents and files.
use anyhow::Result;
use myctx_admin::embedding_models::{ModelAction, run_models};
use myctx_embeddings::{EmbeddingDimensions, EmbeddingProvider, Endpoint, ModelName};
use myctx_test_database::isolated;
use myctx_test_server::fixtures::{
    add_embedding_sources, add_vectors_without_the_last_letter, complete_vectors,
};
use myctx_types::EmbeddingProfile;
use sqlx::PgPool;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn a_model_is_ready_when_it_has_all_that_it_may_have() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let mom = db.create_user("mom").await?;
        add_embedding_sources(&db.admin, mom).await?;
        let url = "http://127.0.0.1:9/embeddings";
        let provider = |endpoint, model: &str| {
            anyhow::Ok(EmbeddingProvider::OpenAiCompatible {
                endpoint,
                model: ModelName::try_new(model)?,
                dimensions: EmbeddingDimensions::try_new(3)?,
                token_file: None,
            })
        };
        let default: EmbeddingProfile = "default".parse()?;
        let outside: EmbeddingProfile = "outside".parse()?;
        let profiles = [
            (
                default.clone(),
                provider(Endpoint::trusted_local(url.parse()?)?, "local")?,
            ),
            (
                outside.clone(),
                provider(Endpoint::new(url.parse()?)?, "outside")?,
            ),
        ]
        .into();
        let owner = PgPool::connect(&db.owner_url).await?;
        let manage = async |action| run_models(&owner, &action, &profiles).await;
        for name in [&default, &outside] {
            manage(ModelAction::Add { name: name.clone() }).await?;
        }
        let activate = || ModelAction::Activate {
            name: outside.clone(),
        };
        let refused = manage(activate()).await;
        assert!(refused.is_err_and(|e| e.to_string().contains("3 eligible sources")));

        add_vectors_without_the_last_letter(&db.admin).await?;
        let refused = manage(activate()).await;
        assert!(refused.is_err_and(|e| e.to_string().contains("1 eligible sources")));
        complete_vectors(&db.admin).await?;
        manage(activate()).await?;

        manage(ModelAction::Retire {
            name: default.clone(),
        })
        .await?;
        manage(ModelAction::Purge {
            name: default,
            yes: true,
        })
        .await?;
        let left: Vec<(String, i64)> = sqlx::query_as(
            "SELECT m.name::text, count(c.*) FROM context.embedding_models m
             LEFT JOIN context.record_chunks c USING (model) GROUP BY 1 ORDER BY 1",
        )
        .fetch_all(&db.admin)
        .await?;
        assert_eq!(left, [("default".to_owned(), 0), ("outside".to_owned(), 3)]);
        owner.close().await;
        Ok(())
    })
    .await
}
