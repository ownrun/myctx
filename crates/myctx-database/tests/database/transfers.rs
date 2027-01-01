use std::time::Duration;

use anyhow::{Context, Result};
use myctx_database::TokenHash;
use myctx_database::transfers::links::{
    FileLinkKind, NewLink, claim_link, issue_link, renew_attempt,
};
use myctx_test_database::isolated;
use myctx_types::UserId;

use crate::connect;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn an_attempt_goes_on_only_while_its_lease_runs() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let token = TokenHash::from([7; 32]);
        let link = NewLink {
            token,
            owner: UserId::from_non_nil(db.create_user("ana").await?)?,
            kind: FileLinkKind::Upload,
            target: None,
            payload: (),
            lifetime: Duration::from_mins(20),
        };
        issue_link(&pools, link, 1).await?.context("link")?;
        let attempt = claim_link(&pools, token).await?.context("attempt")?;
        assert!(renew_attempt(&pools, attempt).await?);

        sqlx::query(
            "UPDATE mcp.file_links SET lease_until = clock_timestamp() - interval '1 second'",
        )
        .execute(&db.admin)
        .await?;
        assert!(!renew_attempt(&pools, attempt).await?);
        Ok(())
    })
    .await
}
