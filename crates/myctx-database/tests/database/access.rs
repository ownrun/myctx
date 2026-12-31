use anyhow::Result;
use myctx_database::Database;
use myctx_database::access::circles::list_known_users;
use myctx_sealing::Keys;
use myctx_test_database::isolated;
use myctx_types::{AuthScope, EffectiveScopes, UserId};
use sqlx::Executor as _;

use crate::{caller, connect};

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_who_may_read_documents_sees_the_other_people() -> Result<()> {
    isolated(async |db| {
        let database = Database::new(connect(db).await?, Keys::default(), 3);
        db.create_user("carol").await?;
        db.create_user("bob").await?;
        let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
        db.admin
            .execute("UPDATE context.users SET enabled = false WHERE username = 'carol'")
            .await?;
        let known = async |scope| -> Result<Vec<String>> {
            let scopes = EffectiveScopes::from_scopes([scope])?.for_background();
            let caller = caller(alice, scopes, "file-worker");
            Ok(list_known_users(&database, &caller)
                .await?
                .into_iter()
                .map(|user| user.username.into_inner())
                .collect())
        };

        assert_eq!(known(AuthScope::ContextRead).await?, ["alice", "bob"]);
        assert_eq!(known(AuthScope::VaultRead).await?, Vec::<String>::new());
        Ok(())
    })
    .await
}
