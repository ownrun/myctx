use myctx_caller::{ErrorCode, ServiceError};
use myctx_types::AuthScope;
use sqlx::postgres::PgDatabaseError;

/// Two people saved the same thing, and this one was second.
const REPLACED: &str = "It was changed or removed in the meantime. Reload it and try again.";

/// Map a `sqlx::Error` into a safe, non-leaking `ServiceError` using PostgreSQL SQLSTATE codes.
pub fn from_sqlx(err: sqlx::Error) -> ServiceError {
    match &err {
        sqlx::Error::RowNotFound => ServiceError::tool(ErrorCode::NotFound, "Resource not found."),
        sqlx::Error::Database(db_err) => {
            let code = db_err.code().unwrap_or_default();
            let constraint = db_err.constraint().unwrap_or_default();
            let pg_err = db_err.try_downcast_ref::<PgDatabaseError>();
            let detail = pg_err.and_then(|e| e.detail()).unwrap_or_default();

            match code.as_ref() {
                "57P01" | "57P02" | "57P03" | "53300" | "08006" | "08001" => {
                    tracing::error!(sqlstate = %code, "database unavailable");
                    ServiceError::Unavailable("Database unavailable. Please retry.".into())
                }
                "LC429" => detail.parse().map_or_else(
                    |_unknown| {
                        ServiceError::tool(ErrorCode::QuotaExceeded, "Usage quota exceeded.")
                    },
                    ServiceError::quota_exceeded,
                ),
                // no_data and no_data_found
                "02000" | "P0002" => ServiceError::tool(ErrorCode::NotFound, "Resource not found."),
                // insufficient_privilege (RLS WITH CHECK failure, trigger guard, or missing grant)
                "42501" => {
                    if detail == "user_disabled" {
                        ServiceError::tool(ErrorCode::UserDisabled, "User account is disabled.")
                    } else if detail == "invite_issuer_mismatch" {
                        ServiceError::tool(
                            ErrorCode::InviteIssuerMismatch,
                            "This invite link is restricted to a different identity provider.",
                        )
                    } else if detail == "invite_email_mismatch" {
                        ServiceError::tool(
                            ErrorCode::InviteEmailMismatch,
                            "This invite link requires a matching verified email address.",
                        )
                    } else if detail == "cannot_modify_co_owner" {
                        ServiceError::tool(
                            ErrorCode::CannotModifyCoOwner,
                            "Owners cannot demote or remove another owner; an owner can only voluntarily self-deassign.",
                        )
                    } else if detail == "other_owners" {
                        ServiceError::tool(
                            ErrorCode::CannotModifyCoOwner,
                            "Another owner can still restore it, so it stays in the trash until its days are over.",
                        )
                    } else if detail == "owner_access_required" {
                        ServiceError::tool(
                            ErrorCode::OwnerAccessRequired,
                            "This action requires owner access on the document, file or circle.",
                        )
                    } else if detail == "connected_account_key_reserved" {
                        ServiceError::tool(
                            ErrorCode::InvalidInput,
                            "`external_key` values in the `email:`, `thread:` and `paperless:` connected account formats are reserved for records imported by the owner of that connected account. Use a different key, or update the record by `id` without changing `external_key`.",
                        )
                    } else if detail == "person_required" {
                        ServiceError::person_required()
                    } else if detail == "assistant_cannot_add" {
                        // There is no record yet that it could ask for.
                        ServiceError::tool(
                            ErrorCode::WriteAccessDenied,
                            "The person does not let this assistant add records here, and an approval cannot allow it. They can change this in the console, on the page of the assistant.",
                        )
                    } else if detail == "assistant_cannot_ask" {
                        ServiceError::tool(
                            ErrorCode::WriteAccessDenied,
                            "The person does not let this assistant do this, and it cannot ask for it. They can change this in the console, on the page of the assistant.",
                        )
                    } else if detail == "sharing_scope_required" {
                        ServiceError::insufficient_scope(&[AuthScope::SharingWrite])
                    } else {
                        ServiceError::tool(
                            ErrorCode::SpaceAccessDenied,
                            "Space or circle does not exist, or you do not have write access to it.",
                        )
                    }
                }
                // foreign_key_violation (e.g. non-existent circle or document)
                "23503" => ServiceError::tool(
                    ErrorCode::NotFound,
                    "Referenced circle or document does not exist.",
                ),
                // unique_violation
                "23505" => {
                    if detail == "verified_email_exists" {
                        ServiceError::tool(
                            ErrorCode::VerifiedEmailExists,
                            "An account with this verified email already exists. Sign in with your original provider and link this identity, or ask an operator to merge accounts.",
                        )
                    } else if detail == "identity_already_linked"
                        || constraint == "user_identities_pkey"
                    {
                        ServiceError::tool(
                            ErrorCode::IdentityAlreadyLinked,
                            "This OIDC identity is already linked to another user account.",
                        )
                    } else if constraint == "users_pkey" || constraint == "users_username_key" {
                        ServiceError::tool(
                            ErrorCode::ExternalKeyConflict,
                            "A user with this username already exists.",
                        )
                    } else if constraint == "records_external_key" {
                        ServiceError::tool(
                            ErrorCode::ExternalKeyConflict,
                            "An active document with this external_key already exists in the target space.",
                        )
                    } else if detail == "document_key_in_use" || constraint == "record_keys_current"
                    {
                        ServiceError::tool(
                            ErrorCode::ExternalKeyConflict,
                            "You already use this external_key for another document, which can be archived or moved. Update that document or choose another key.",
                        )
                    } else if constraint == "circles_pkey" {
                        ServiceError::tool(
                            ErrorCode::ExternalKeyConflict,
                            "A circle with this name already exists.",
                        )
                    } else if constraint == "circle_members_pkey" {
                        ServiceError::tool(
                            ErrorCode::ExternalKeyConflict,
                            "Member is already in this circle.",
                        )
                    } else if constraint == "record_members_pkey" {
                        ServiceError::tool(
                            ErrorCode::ExternalKeyConflict,
                            "Member already has direct access on this document.",
                        )
                    } else if constraint == "record_circles_pkey" {
                        ServiceError::tool(
                            ErrorCode::ExternalKeyConflict,
                            "Document is already linked to this circle.",
                        )
                    } else if matches!(
                        constraint,
                        "record_versions_number" | "record_versions_current"
                    ) {
                        ServiceError::tool(ErrorCode::VersionConflict, REPLACED)
                    } else if constraint == "uq_mcp_blob_uploads_cap_hash" {
                        ServiceError::Conflict(
                            "An active upload session already exists for this upload link."
                                .to_string(),
                        )
                    } else {
                        ServiceError::Conflict("Resource already exists.".to_string())
                    }
                }
                // `myctx db key replace-data-key` made this rule while the server was running.
                "23514" if constraint == "sealed_value_data_key" => {
                    tracing::error!("the data key was replaced, so this server must be restarted");
                    ServiceError::Unavailable(
                        "The key of this server was replaced while it was running, so nothing was saved. Its administrator has to restart it.".into(),
                    )
                }
                // check_violation (including Iron Ownership and identity invariants)
                "23514" => match detail {
                    "last_owner_protected" => ServiceError::tool(
                        ErrorCode::LastOwnerProtected,
                        "Cannot remove or demote the last owner; add another owner first.",
                    ),
                    "last_identity" => ServiceError::tool(
                        ErrorCode::LastIdentityProtected,
                        "Cannot unlink your last remaining identity; link another identity first.",
                    ),
                    "username_conflicts_with_circle" => ServiceError::tool(
                        ErrorCode::ExternalKeyConflict,
                        "Username conflicts with an existing circle name.",
                    ),
                    "user_id_immutable" => ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "User ID is immutable and cannot be changed.",
                    ),
                    "invite_invalid_or_expired"
                    | "invite_not_found"
                    | "invite_expired"
                    | "invite_revoked"
                    | "invite_already_redeemed" => ServiceError::tool(
                        ErrorCode::InviteInvalidOrExpired,
                        "Invite link is invalid, expired, revoked, or already redeemed.",
                    ),
                    "invite_limit_exceeded" => ServiceError::tool(
                        ErrorCode::InviteLimitExceeded,
                        "Active invite limit exceeded; revoke existing pending invites first.",
                    ),
                    "circle_archived" => ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "Circle is archived; restore it before adding members or linking documents.",
                    ),
                    "circle_name_reserved" => ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "Circle name conflicts with an existing user.",
                    ),
                    "version_replaced" => ServiceError::tool(ErrorCode::VersionConflict, REPLACED),
                    "record_archived" => ServiceError::tool(
                        ErrorCode::RecordArchived,
                        "It is archived. Restore it first.",
                    ),
                    "attachment_kind" => ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "Only the relation `attachment` puts a file on a document. It goes from the document to the file.",
                    ),
                    "member_not_found" => {
                        ServiceError::tool(ErrorCode::InvalidInput, "Target member does not exist.")
                    }
                    // The server sent it in the wrong form.
                    "text_not_sealed" => {
                        tracing::error!(
                            "the text of a record is encrypted and should not be, or the other way round"
                        );
                        ServiceError::Database(err.into())
                    }
                    _ => ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "Input violated a database validation constraint (check space, circle, title, mime_type, or file size).",
                    ),
                },
                // invalid_text_representation / invalid_datetime_format / invalid_parameter_value
                "22P02" | "22007" | "22023" => ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "Malformed UUID, date, or parameter value.",
                ),
                // query_canceled (statement_timeout)
                "57014" => ServiceError::tool(
                    ErrorCode::QueryTimeout,
                    "The database took too long. Narrow a search by space or tag, or split a long text, and retry.",
                ),
                // lock_not_available (lock_timeout)
                "55P03" => ServiceError::tool(
                    ErrorCode::LockTimeout,
                    "Document is currently being modified by another request; please retry shortly.",
                ),
                other => {
                    tracing::error!(
                        sqlstate = %other,
                        constraint = %constraint,
                        "unmapped PostgreSQL error"
                    );
                    ServiceError::Database(err.into())
                }
            }
        }
        sqlx::Error::Io(_) | sqlx::Error::PoolClosed | sqlx::Error::Tls(_) => {
            tracing::error!(error = %err, "database unavailable");
            ServiceError::Unavailable("Database unavailable. Please retry.".into())
        }
        sqlx::Error::PoolTimedOut => {
            tracing::error!("database connection pool timed out");
            ServiceError::Unavailable("Database busy; please retry shortly.".to_string())
        }
        _ => {
            tracing::error!(error_kind = "sqlx", "unexpected database error");
            ServiceError::Database(err.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    /// PostgreSQL says why it refuses something in `DETAIL`. A name without an answer here gives a wrong reason.
    #[test]
    fn every_reason_of_the_database_has_an_answer() -> std::io::Result<()> {
        let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../database/sql/rules");
        let sql = std::fs::read_dir(rules)?
            .map(|entry| entry.map(|entry| entry.path()))
            .filter(|path| {
                path.as_ref()
                    .map_or(true, |path| path.extension() == Some("sql".as_ref()))
            })
            .map(|path| std::fs::read_to_string(path?))
            .collect::<std::io::Result<String>>()?;
        let answers = include_str!("error.rs");
        let missing: BTreeSet<_> = sql
            .split("DETAIL = '")
            .skip(1)
            .filter_map(|rest| rest.split('\'').next())
            // Its SQLSTATE says it already.
            .filter(|name| *name != "identity_not_found")
            .filter(|name| !answers.contains(&format!("\"{name}\"")))
            .collect();
        assert!(sql.contains("DETAIL = 'record_archived'"));
        assert_eq!(missing, BTreeSet::new());
        Ok(())
    }
}
