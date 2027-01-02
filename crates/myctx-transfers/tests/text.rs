#![expect(clippy::disallowed_methods, reason = "a caller of the test")]

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_blobs::{BlobStore, LocalPlaintextBlobStore};
use myctx_database::access::MemberOrder;
use myctx_database::db::DbPools;
use myctx_database::records::documents::{DocumentLookup, GetDocumentParams, open_document};
use myctx_database::records::files::FileContents;
use myctx_database::{Caller, Database};
use myctx_sealing::Keys;
use myctx_test_basics::TestTempDir;
use myctx_test_database::{begin_role_tx, isolated};
use myctx_transfers::options::FileOptions;
use myctx_transfers::text::{ContentsText, NoText, OfLargeText, TextToShow, text_to_show};
use myctx_transfers::{FileStore, FileTransfers};
use myctx_types::{EffectiveScopes, RecordText, RecordUuid, TextOf, UserId};
use sqlx::PgPool;
use uuid::Uuid;

const LARGE: usize = 3 << 20;

fn options() -> FileOptions {
    FileOptions {
        max_blob_bytes: 8 << 20,
        max_direct_upload_bytes: 524_288,
        download_ttl: Duration::from_mins(5),
        upload_ttl: Duration::from_mins(10),
        max_capabilities: 100,
        max_concurrent_transfers: 1,
        upload_cutoff_bytes: 262_144,
        max_part_bytes: 64 << 20,
        multipart_session_ttl: Duration::from_hours(24),
        max_open_uploads_per_user: 8,
        multipart_strict_mime_allowlist: false,
    }
}

struct Files<'a> {
    admin: &'a PgPool,
    alice: Uuid,
    blobs: Arc<LocalPlaintextBlobStore>,
    database: Database,
    caller: Caller,
}

impl Files<'_> {
    async fn add(&self, name: &str, mime_type: &str, bytes: &[u8]) -> Result<FileContents> {
        let put = self
            .blobs
            .put(Box::pin(std::io::Cursor::new(bytes.to_vec())), 8 << 20)
            .await?;
        sqlx::query("INSERT INTO context.blobs (sha256, size_bytes, uri) VALUES ($1, $2, $3)")
            .bind(put.sha256_hex.as_str())
            .bind(i64::try_from(bytes.len())?)
            .bind(put.blob_ref.to_string())
            .execute(self.admin)
            .await?;
        let mut tx = begin_role_tx(self.admin, "myctx_request", self.alice).await?;
        let id: Uuid = sqlx::query_scalar(
            "SELECT context.add_record('file', 'alice', $1, p_mime => $2, p_checksum => $3)",
        )
        .bind(name)
        .bind(mime_type)
        .bind(put.sha256_hex.as_str())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        let params = GetDocumentParams {
            lookup: DocumentLookup::ById(RecordUuid::from_non_nil(id)?),
            body_offset: 0,
            max_body_chars: 1000,
            requested_version: None,
            member_order: MemberOrder::UsernameAsc,
            include_links: false,
        };
        let opened = open_document(&self.database, &self.caller, params).await?;
        let file = opened.record.file.context("a file")?;
        if bytes.starts_with(b"lost") {
            assert!(self.blobs.delete(&put.blob_ref).await?);
        }
        file.contents.context("its contents")
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn the_contents_come_before_the_description() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let alice = db.create_user("alice").await?;
        let root = TestTempDir::uncreated("text-to-show");
        let blobs = Arc::new(LocalPlaintextBlobStore::open(root.path().to_path_buf())?);
        let timeout = Duration::from_secs(30);
        let pools = DbPools::from_pools(db.admin.clone(), db.admin.clone(), timeout, timeout);
        let database = Database::new(pools.clone(), Keys::default(), 3);
        let transfers = FileTransfers::new(
            Arc::new(options()),
            database.clone(),
            pools,
            Keys::default(),
            FileStore::new(blobs.clone()),
        );
        let files = Files {
            admin: &db.admin,
            alice,
            blobs,
            database,
            caller: Caller::new(
                UserId::from_non_nil(alice)?,
                EffectiveScopes::console_full(),
                "test",
            ),
        };
        let note = files
            .add("note.txt", "text/plain", b"Water the plants")
            .await?;
        let scan = files
            .add("scan.pdf", "application/pdf", b"%PDF-1.4")
            .await?;
        let binary = files.add("binary.txt", "text/plain", b"a\0b").await?;
        let lost = files.add("lost.txt", "text/plain", b"lost note").await?;
        let large = files
            .add("large.txt", "text/plain", &vec![b'a'; LARGE])
            .await?;
        let start = "a".repeat(64 * 1024);

        let whole = |text: &str| (text.to_owned(), false);
        for (file, of_large, expected) in [
            (&note, OfLargeText::Nothing, Ok(whole("Water the plants"))),
            (&scan, OfLargeText::Start, Err(NoText::NoText)),
            (&binary, OfLargeText::Start, Err(NoText::NoText)),
            (&lost, OfLargeText::Start, Err(NoText::Unreadable)),
            (&large, OfLargeText::Nothing, Err(NoText::TooLarge)),
            (&large, OfLargeText::Start, Ok((start, true))),
        ] {
            let show = |wanted| text_to_show(&transfers, &files.caller, file, wanted, of_large);
            let contents = |found: &(String, bool)| -> Result<TextToShow> {
                Ok(TextToShow::Contents(ContentsText {
                    text: RecordText::try_new(found.0.clone().into())?,
                    only_the_start: found.1,
                }))
            };
            let (first, asked) = match &expected {
                Ok(found) => (contents(found)?, contents(found)?),
                Err(reason) => (
                    TextToShow::Description(Some(*reason)),
                    TextToShow::Nothing(*reason),
                ),
            };
            assert!(show(None).await? == first, "{expected:?}");
            assert!(show(Some(TextOf::Contents)).await? == asked, "{expected:?}");
            let described = show(Some(TextOf::Description)).await?;
            assert!(described == TextToShow::Description(None), "{expected:?}");
        }
        Ok(())
    })
    .await
}
