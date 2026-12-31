//! Accounts, and how people and assistants sign in to them.

pub mod approval_binding;
pub mod audit;
pub mod backchannel_logout;
pub mod identities;
pub mod invites;
pub mod sessions;
pub mod sign_ins;
pub mod users;

use myctx_caller::{Caller, ServiceError};

/// For what the server reads or changes for a person with its own rights. The access rules do not see an assistant there.
fn require_person(caller: &Caller) -> Result<(), ServiceError> {
    if caller.scopes().is_console_full() {
        Ok(())
    } else {
        Err(ServiceError::person_required())
    }
}
