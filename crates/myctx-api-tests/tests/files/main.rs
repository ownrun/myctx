mod multipart;
mod records;
mod s3;
mod shared;

use anyhow::Result;
use myctx_api_tests::with_server;

#[tokio::test]
async fn s3_files() -> Result<()> {
    with_server(s3::s3_files).await
}

#[tokio::test]
async fn one_copy_serves_everyone() -> Result<()> {
    with_server(shared::one_copy_serves_everyone).await
}

#[tokio::test]
async fn new_files_have_a_place() -> Result<()> {
    with_server(records::new_files_have_a_place).await
}

#[tokio::test]
async fn new_files_have_details() -> Result<()> {
    with_server(records::new_files_have_details).await
}

#[tokio::test]
async fn a_new_version_takes_no_description() -> Result<()> {
    with_server(records::a_new_version_takes_no_description).await
}

#[tokio::test]
async fn a_document_becomes_sensitive() -> Result<()> {
    with_server(records::a_document_becomes_sensitive).await
}

#[tokio::test]
async fn versions_of_a_file() -> Result<()> {
    with_server(records::versions_of_a_file).await
}

#[tokio::test]
async fn approved_replacements() -> Result<()> {
    with_server(records::approved_replacements).await
}

#[tokio::test]
async fn unidentified_apps() -> Result<()> {
    with_server(records::unidentified_apps).await
}

#[tokio::test]
async fn download_links_stop() -> Result<()> {
    with_server(records::download_links_stop).await
}

#[tokio::test]
async fn why_something_does_not_open() -> Result<()> {
    with_server(records::why_something_does_not_open).await
}

#[tokio::test]
async fn who_may_upload() -> Result<()> {
    with_server(records::who_may_upload).await
}

#[tokio::test]
async fn refused_after_storing() -> Result<()> {
    with_server(records::refused_after_storing).await
}
