//! The commands for the models of semantic search count and remove the vectors of documents and files.
use anyhow::Result;
use myctx_admin::embedding_models::{ModelAction, run_models};
use myctx_database_tests::{begin_role_tx, enroll_embeddings, isolated, store_blob};
use myctx_search::options::{EmbeddingBackend, EncoderPlace};
use myctx_types::{EmbeddingProfile, FILE_EXTRACTOR_VERSION};
use sqlx::PgPool;

use super::cli::cli_with;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn a_model_is_ready_when_it_has_all_that_it_may_have() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let mom = db.create_user("mom").await?;
        enroll_embeddings(&db.admin, mom).await?;
        // An ordinary document and file, and a sensitive one of each. Every file has one page.
        let contents = store_blob(&db.admin, "contents").await?;
        let mut tx = begin_role_tx(&db.admin, "myctx_user", mom).await?;
        sqlx::query(
            "SELECT context.add_record('document', 'mom', 'Note', p_sensitive => s, p_sealed => CASE WHEN s THEN $2 END),
                    context.add_record('file', 'mom', 'scan.pdf', p_sensitive => s, p_mime => 'application/pdf',
                                       p_checksum => $1, p_sealed => CASE WHEN s THEN $2 END)
             FROM unnest(ARRAY[false, true]) s",
        )
        .bind(contents)
        // Nobody opens it here.
        .bind([&[2_u8][..], &[0; 48]].concat())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
             SELECT id, record_id, $1, 1, 'text' FROM context.record_versions WHERE kind = 'file' AND sealed IS NULL",
        )
        .bind(FILE_EXTRACTOR_VERSION)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let backend = |place, model: &str| {
            anyhow::Ok(EmbeddingBackend::OpenAiCompatible {
                endpoint: "http://127.0.0.1:9/embeddings".parse()?,
                place,
                model: model.into(),
                dimensions: 3,
                token_file: None,
            })
        };
        let default: EmbeddingProfile = "default".parse()?;
        let outside: EmbeddingProfile = "outside".parse()?;
        let profiles = [
            (default.clone(), backend(EncoderPlace::TrustedLocal, "local")?),
            (outside.clone(), backend(EncoderPlace::Local, "outside")?),
        ]
        .into();
        let owner = PgPool::connect(&db.owner_url).await?;
        let manage = async |action| run_models(&owner, &action, &profiles).await;
        for name in [&default, &outside] {
            manage(ModelAction::Add { name: name.clone() }).await?;
        }
        let status = || cli_with(db, &[], &["embeddings", "models", "status"], None);
        // A document, and a file with a name and a page. No model may have the sensitive ones.
        let before = status()?;
        assert!(before.matches("covered=0/3 pending=3").count() == 2, "{before}");
        let activate = || ModelAction::Activate { name: outside.clone() };
        let refused = manage(activate()).await;
        assert!(refused.is_err_and(|e| e.to_string().contains("3 eligible sources")));

        // Only what a model may have is saved.
        sqlx::query(
            "INSERT INTO context.record_chunks
               (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
             SELECT v.id, v.record_id, m.model, p, p, 0, 0, 3 * p, ARRAY[1, 0, 0]::real[]
             FROM context.embedding_models m, context.record_versions v, generate_series(0, 1) p
             WHERE p = 0 OR v.kind = 'file'",
        )
        .execute(&db.admin)
        .await?;
        // Each page has four letters and vectors for three of them, so it is not ready.
        let partly = status()?;
        assert!(partly.matches("covered=2/3 pending=1").count() == 2, "{partly}");
        sqlx::query("UPDATE context.record_chunks SET end_char = 4 * page_no")
            .execute(&db.admin)
            .await?;
        let after = status()?;
        assert!(after.matches("covered=3/3 pending=0").count() == 2, "{after}");
        manage(activate()).await?;

        manage(ModelAction::Retire { name: default.clone() }).await?;
        manage(ModelAction::Purge { name: default, yes: true }).await?;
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
