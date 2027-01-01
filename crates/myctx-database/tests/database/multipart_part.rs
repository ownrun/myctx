use std::time::Duration;

use anyhow::{Context, Result};
use myctx_database::ServiceError;
use myctx_database::transfers::multipart::part::claim_part;
use myctx_test_database::isolated;
use myctx_types::{UploadUuid, UserId};

use crate::connect;
use crate::multipart_start::reserve;

/// Also if the function of the caller forgets to look for another claim. A request that ends gives its claim back.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn a_part_has_one_claim_at_a_time() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let user = UserId::from_non_nil(db.create_user("ana").await?)?;
        let id = UploadUuid::now_v7();
        assert!(reserve(&pools, user, id, None, 1).await?);
        sqlx::query("UPDATE mcp.blob_uploads SET status = 'open', s3_upload_id = 'in-the-store'")
            .execute(&db.admin)
            .await?;
        let claim = async || claim_part(&pools, id, 1, |_| Ok::<_, ServiceError>(())).await;

        let first = claim().await?.context("upload")?;
        assert!(claim().await.is_err());
        assert!(first.claim.extend().await?);

        drop(first);
        tokio::time::timeout(Duration::from_secs(10), async {
            while claim().await.is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .context("the claim was not given back")
    })
    .await
}
