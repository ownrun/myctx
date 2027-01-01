//! The only code that has the rights of the person because an assistant asked. It tries the change and undoes it.
use myctx_types::{AUDIT_ACTOR_UI, EffectiveScopes};

use crate::access::assistant_action::AssistantAction;
use crate::changes::run::run_request;
use crate::{Caller, Database, ServiceError};

/// Try what an assistant asks for with the rights of the person, and always undo it. Nothing else gets the caller or
/// the transaction. When the person allows it, [`super::answer_request`] makes the change as the person who clicked.
pub(super) async fn try_as_person(
    database: &Database,
    caller: &Caller,
    action: &AssistantAction,
) -> Result<(), ServiceError> {
    let user = caller.user_id();
    #[expect(clippy::disallowed_methods, reason = "it is always undone")]
    let person = Caller::new(user, EffectiveScopes::console_full(), AUDIT_ACTOR_UI);
    let mut tx = database.pools.begin_write_tx(&person).await?;
    let tried = run_request(&mut tx, user, action, database.trash_days).await;
    let undone = tx.rollback().await;
    tried?;
    undone
}
