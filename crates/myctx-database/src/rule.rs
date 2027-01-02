use myctx_types::AuthScope;
use strum::EnumString;

use crate::{ErrorCode, ServiceError};

/// Two people saved the same thing, and this one was second.
const REPLACED: &str = "It was changed or removed in the meantime. Reload it and try again.";

/// A rule of ours that somebody broke. It parses from its name, which is also the `DETAIL` of an error in our SQL.
#[derive(Debug, Clone, Copy, EnumString)]
#[strum(serialize_all = "snake_case")]
pub enum BrokenRule {
    UserDisabled,
    InviteIssuerMismatch,
    InviteEmailMismatch,
    InviteInvalidOrExpired,
    CannotModifyCoOwner,
    OtherOwners,
    OwnerAccessRequired,
    LastOwnerProtected,
    ConnectedAccountKeyReserved,
    PersonRequired,
    AssistantCannotAdd,
    AssistantCannotAsk,
    AssistantCannotChangeFiles,
    UploadOriginalChanged,
    AssistantCannotChangeFeed,
    AssistantCannotChangeMail,
    MailChangesNotExplained,
    AccountChangesNotExplained,
    OriginalNoLongerAvailable,
    SharingScopeRequired,
    VerifiedEmailExists,
    IdentityAlreadyLinked,
    LastIdentity,
    UsernameTaken,
    UsernameConflictsWithCircle,
    UserIdImmutable,
    KeyInUseInSpace,
    DocumentKeyInUse,
    VersionReplaced,
    RecordArchived,
    AttachmentKind,
    CircleArchived,
    CircleNameReserved,
    MemberNotFound,
    DataKeyReplaced,
}

impl BrokenRule {
    /// What an app hears.
    pub fn answer(self) -> ServiceError {
        let (code, message) = match self {
            Self::UserDisabled => (ErrorCode::UserDisabled, "User account is disabled."),
            Self::InviteIssuerMismatch => (
                ErrorCode::InviteIssuerMismatch,
                "This invite link is restricted to a different identity provider.",
            ),
            Self::InviteEmailMismatch => (
                ErrorCode::InviteEmailMismatch,
                "This invite link requires a matching verified email address.",
            ),
            Self::InviteInvalidOrExpired => (
                ErrorCode::InviteInvalidOrExpired,
                "Invite link is invalid, expired, revoked, or already redeemed.",
            ),
            Self::CannotModifyCoOwner => (
                ErrorCode::CannotModifyCoOwner,
                "Owners cannot demote or remove another owner; an owner can only voluntarily self-deassign.",
            ),
            Self::OtherOwners => (
                ErrorCode::CannotModifyCoOwner,
                "Another owner can still restore it, so it stays in the trash until its days are over.",
            ),
            Self::OwnerAccessRequired => (
                ErrorCode::OwnerAccessRequired,
                "This action requires owner access on the document, file or circle.",
            ),
            Self::LastOwnerProtected => (
                ErrorCode::LastOwnerProtected,
                "Cannot remove or demote the last owner; add another owner first.",
            ),
            Self::ConnectedAccountKeyReserved => (
                ErrorCode::InvalidInput,
                "`external_key` values in the `email:`, `thread:` and `paperless:` connected account formats are reserved for records imported by the owner of that connected account. Use a different key, or update the record by `id` without changing `external_key`.",
            ),
            Self::PersonRequired => return ServiceError::person_required(),
            // There is no record yet that it could ask for.
            Self::AssistantCannotAdd => (
                ErrorCode::WriteAccessDenied,
                "The person does not let this assistant add records here, and an approval cannot allow it. They can change this in the console, on the page of the assistant.",
            ),
            Self::AssistantCannotChangeFiles => (
                ErrorCode::WriteAccessDenied,
                "You need the level `edit` to change files in a connected account. Ask the person if they want to allow it.",
            ),
            Self::UploadOriginalChanged => (
                ErrorCode::WriteAccessDenied,
                "The original changed or you cannot open it now. Check the record and its permissions before uploading.",
            ),
            Self::AssistantCannotChangeFeed => (
                ErrorCode::WriteAccessDenied,
                "To skip items or show them again you need the level `edit`. Ask the person if they want to allow it.",
            ),
            Self::AssistantCannotChangeMail => (
                ErrorCode::WriteAccessDenied,
                "To change mails you need the level `edit`. Ask the person if they want to allow it.",
            ),
            Self::OriginalNoLongerAvailable => (
                ErrorCode::WriteAccessDenied,
                "Nothing moved. A saved record is in the trash or the assistant needs approval to read it. Leave that item out or ask the assistant to request access again.",
            ),
            Self::AccountChangesNotExplained => (
                ErrorCode::AccountNotAllowed,
                "Ask the person to open the page of this account in the console first. It explains what assistants can change there now.",
            ),
            Self::MailChangesNotExplained => (
                ErrorCode::AccountNotAllowed,
                "The person connected this mailbox before assistants could change mails. Ask them to open the page of this account in the console once, which explains it. Then try again.",
            ),
            Self::AssistantCannotAsk => (
                ErrorCode::WriteAccessDenied,
                "The person does not let this assistant do this, and it cannot ask for it. They can change this in the console, on the page of the assistant.",
            ),
            Self::SharingScopeRequired => {
                return ServiceError::insufficient_scope(&[AuthScope::SharingWrite]);
            }
            Self::VerifiedEmailExists => (
                ErrorCode::VerifiedEmailExists,
                "An account with this verified email already exists. Sign in with your original provider and link this identity, or ask an operator to merge accounts.",
            ),
            Self::IdentityAlreadyLinked => (
                ErrorCode::IdentityAlreadyLinked,
                "This OIDC identity is already linked to another user account.",
            ),
            Self::LastIdentity => (
                ErrorCode::LastIdentityProtected,
                "Cannot unlink your last remaining identity; link another identity first.",
            ),
            Self::UsernameTaken => (
                ErrorCode::Conflict,
                "A user with this username already exists.",
            ),
            Self::UsernameConflictsWithCircle => (
                ErrorCode::Conflict,
                "Username conflicts with an existing circle name.",
            ),
            Self::UserIdImmutable => (
                ErrorCode::InvalidInput,
                "User ID is immutable and cannot be changed.",
            ),
            Self::KeyInUseInSpace => (
                ErrorCode::ExternalKeyConflict,
                "An active document with this external_key already exists in the target space.",
            ),
            Self::DocumentKeyInUse => (
                ErrorCode::ExternalKeyConflict,
                "You already use this external_key for another document, which can be archived or moved. Update that document or choose another key.",
            ),
            Self::VersionReplaced => (ErrorCode::VersionConflict, REPLACED),
            Self::RecordArchived => (
                ErrorCode::RecordArchived,
                "It is archived. Restore it first.",
            ),
            Self::AttachmentKind => (
                ErrorCode::InvalidInput,
                "Only the relation `attachment` puts a file on a document. It goes from the document to the file.",
            ),
            Self::CircleArchived => (
                ErrorCode::InvalidInput,
                "Circle is archived; restore it before adding members or linking documents.",
            ),
            Self::CircleNameReserved => (
                ErrorCode::InvalidInput,
                "Circle name conflicts with an existing user.",
            ),
            Self::MemberNotFound => (ErrorCode::InvalidInput, "Target member does not exist."),
            // `myctx db key replace-data-key` made this rule while the server was running.
            Self::DataKeyReplaced => {
                tracing::error!("the data key was replaced, so this server must be restarted");
                return ServiceError::Unavailable(
                    "The key of this server was replaced while it was running, so nothing was saved. Its administrator has to restart it.".into(),
                );
            }
        };
        ServiceError::tool(code, message)
    }
}
