//! End-to-end live PostgreSQL 18 + Axum HTTP integration test suite for `lifecontext`.
//!
//! Gated on `LIFECONTEXT_TEST_ADMIN_URL` (e.g. `postgresql://postgres:postgres@127.0.0.1:5432/context`).
//! When unset, prints a skip notice and succeeds cleanly so `cargo test --workspace` works without Postgres.

#[path = "e2e_pg18/mod.rs"]
mod suite;

use anyhow::Result;

use crate::suite::admin_and_users::{
    run_bootstrap_admin_and_migrator_e2e, run_console_admin_e2e, run_flow_16_sql_users_and_cli,
    run_user_rename_e2e, run_uuid_admin_disabled_and_cli_e2e,
};
use crate::suite::core_flows::run_all_flows;
use crate::suite::harness::run_e2e_test;
use crate::suite::multipart_uploads::run_multipart_uploads_phase2_e2e;
use crate::suite::oidc_and_jit::{run_multi_provider_jit_e2e, run_oidc_and_invite_e2e};
use crate::suite::s3_blobs::run_s3_blob_store_phase1_e2e;
use crate::suite::s3_ops_phase3::run_s3_ops_phase3_e2e;

#[tokio::test]
async fn e2e_lifecontext_mcp_against_postgres_18() -> Result<()> {
    run_e2e_test("e2e_pg18", run_all_flows).await
}

#[tokio::test]
async fn e2e_bootstrap_admin_and_migrator_happy_path() -> Result<()> {
    run_bootstrap_admin_and_migrator_e2e().await
}

#[tokio::test]
async fn e2e_sql_users_cli_and_tokens_valid_after() -> Result<()> {
    run_e2e_test("e2e_sql_users_cli", run_flow_16_sql_users_and_cli).await
}

#[tokio::test]
async fn e2e_oidc_discovery_es256_and_invite_flow() -> Result<()> {
    run_e2e_test(
        "e2e_oidc_discovery_es256_and_invite_flow",
        run_oidc_and_invite_e2e,
    )
    .await
}

#[tokio::test]
async fn e2e_console_admin_people_api() -> Result<()> {
    run_e2e_test("e2e_console_admin_people_api", run_console_admin_e2e).await
}

#[tokio::test]
async fn e2e_multi_provider_oidc_and_jit_provisioning() -> Result<()> {
    run_e2e_test(
        "e2e_multi_provider_oidc_and_jit_provisioning",
        run_multi_provider_jit_e2e,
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
async fn e2e_uuid_admin_disabled_cleanup_and_cli() -> Result<()> {
    run_e2e_test(
        "e2e_uuid_admin_disabled_cleanup_and_cli",
        run_uuid_admin_disabled_and_cli_e2e,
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
