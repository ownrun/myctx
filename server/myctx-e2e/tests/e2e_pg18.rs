//! End-to-end live PostgreSQL 18 + Axum HTTP integration test suite for `myctx`.
//!
//! Gated on `MYCTX_TEST_ADMIN_URL` (e.g. `postgresql://postgres:postgres@127.0.0.1:5432/postgres`).
//! Local runs may skip unavailable prerequisites. GitHub Actions requires PostgreSQL and pgvector.

#[path = "e2e_pg18/mod.rs"]
mod suite;
mod support;

use anyhow::Result;

use crate::suite::admin_and_users::{
    run_cli_users_merge_ownership_and_astra_e2e, run_migrator_and_revert_e2e, run_user_rename_e2e,
};
use crate::suite::core_flows::run_all_flows;
use crate::suite::harness::{run_configured_test, run_e2e_test};
use crate::suite::local_encrypted::run_local_encrypted_ops_e2e;
use crate::suite::multipart_uploads::run_multipart_uploads_phase2_e2e;
use crate::suite::oidc_and_jit::{
    run_console_bff_multi_provider_bcl_and_prune_e2e, run_external_as_scoped_rls_and_files_e2e,
};
use crate::suite::s3_blobs::run_s3_blob_store_phase1_e2e;
use crate::suite::s3_ops_phase3::run_s3_ops_phase3_e2e;

#[tokio::test]
async fn e2e_myctx_mcp_against_postgres_18() -> Result<()> {
    run_e2e_test("e2e_pg18", run_all_flows).await
}

#[tokio::test]
async fn e2e_migrator_and_revert_happy_path() -> Result<()> {
    run_migrator_and_revert_e2e().await
}

#[tokio::test]
async fn e2e_external_as_scoped_rls_and_file_capabilities() -> Result<()> {
    run_e2e_test(
        "e2e_external_as_scoped_rls_and_file_capabilities",
        run_external_as_scoped_rls_and_files_e2e,
    )
    .await
}

#[tokio::test]
async fn e2e_console_bff_multi_provider_bcl_and_prune() -> Result<()> {
    run_e2e_test(
        "e2e_console_bff_multi_provider_bcl_and_prune",
        run_console_bff_multi_provider_bcl_and_prune_e2e,
    )
    .await
}

#[tokio::test]
async fn e2e_cli_users_merge_ownership_and_astra() -> Result<()> {
    run_e2e_test(
        "e2e_cli_users_merge_ownership_and_astra",
        run_cli_users_merge_ownership_and_astra_e2e,
    )
    .await
}

#[tokio::test]
async fn e2e_user_rename_preserves_sessions_acls_and_sources() -> Result<()> {
    run_e2e_test(
        "e2e_user_rename_preserves_sessions_acls_and_sources",
        run_user_rename_e2e,
    )
    .await
}

#[tokio::test]
async fn e2e_s3_blob_store_phase1() -> Result<()> {
    run_e2e_test("e2e_s3_blob_store_phase1", run_s3_blob_store_phase1_e2e).await
}

#[tokio::test]
async fn e2e_multipart_uploads_phase2() -> Result<()> {
    run_e2e_test(
        "e2e_multipart_uploads_phase2",
        run_multipart_uploads_phase2_e2e,
    )
    .await
}

#[tokio::test]
async fn e2e_s3_ops_phase3() -> Result<()> {
    run_e2e_test("e2e_s3_ops_phase3", run_s3_ops_phase3_e2e).await
}

#[tokio::test]
async fn e2e_local_encrypted_ops() -> Result<()> {
    Box::pin(run_e2e_test(
        "e2e_local_encrypted_ops",
        run_local_encrypted_ops_e2e,
    ))
    .await
}

#[tokio::test]
async fn e2e_quotas() -> Result<()> {
    run_configured_test(
        "e2e_quotas",
        suite::quotas::CONFIG,
        Default::default(),
        suite::quotas::run,
    )
    .await
}

#[tokio::test]
async fn e2e_indexing_wakeups() -> Result<()> {
    run_e2e_test("e2e_indexing_wakeups", suite::semantic_search::wakeups).await
}

#[tokio::test]
async fn e2e_title_search() -> Result<()> {
    run_e2e_test("e2e_title_search", suite::semantic_search::titles).await
}

#[tokio::test]
async fn e2e_semantic_search() -> Result<()> {
    Box::pin(suite::semantic_search::run(false)).await
}

#[tokio::test]
async fn e2e_hybrid_search() -> Result<()> {
    Box::pin(suite::semantic_search::run(true)).await
}

#[tokio::test]
async fn e2e_search_workload() -> Result<()> {
    run_e2e_test("e2e_search_workload", suite::search_workload::run).await
}

#[tokio::test]
async fn e2e_filtered_search() -> Result<()> {
    run_e2e_test(
        "e2e_filtered_search",
        suite::semantic_search::filtered_search,
    )
    .await
}

#[tokio::test]
async fn e2e_stateless_workflows() -> Result<()> {
    run_e2e_test("e2e_stateless_workflows", suite::stateless::run).await
}

#[tokio::test]
async fn e2e_embedding_publication() -> Result<()> {
    run_e2e_test(
        "e2e_embedding_publication",
        suite::embedding_lease::publication,
    )
    .await
}
