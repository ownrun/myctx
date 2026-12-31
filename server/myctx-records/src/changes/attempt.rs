//! The only code that has the rights of the person because an assistant asked. It tries the change and undoes it.
use myctx_caller::{Caller, ServiceError};
use myctx_transactions::from_sqlx;
use myctx_types::{AUDIT_ACTOR_UI, AssistantAction, EffectiveScopes};

use super::Changes;
use super::run::run_request;

/// Try what an assistant asks for with the rights of the person, and always undo it. Nothing else gets the caller or
/// the transaction. When the person allows it, [`super::answer_request`] makes the change as the person who clicked.
pub(super) async fn try_as_person(
    changes: &Changes,
    caller: &Caller,
    action: &AssistantAction,
) -> Result<(), ServiceError> {
    let user = caller.user_id();
    #[expect(clippy::disallowed_methods, reason = "it is always undone")]
    let person = Caller::new(user, EffectiveScopes::console_full(), AUDIT_ACTOR_UI);
    let mut tx = changes.pools.begin_write_tx(&person).await?;
    let tried = run_request(&mut tx, user, action, changes.trash_days).await;
    let undone = tx.rollback().await.map_err(from_sqlx);
    tried?;
    undone
}
