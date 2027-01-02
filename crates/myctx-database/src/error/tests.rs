//! What an app hears when PostgreSQL refuses something.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::Path;

use anyhow::{Context as _, Result};
use myctx_test_database::isolated;
use rstest::rstest;
use serde_json::json;

use super::*;

/// SQLSTATE | `DETAIL` | constraint or unique index | code | text for the app
const ANSWERS: &str = "\
42501 | - | - | space_access_denied | Space or circle does not exist, or you do not have write access to it.
42501 | something_new | - | space_access_denied | Space or circle does not exist, or you do not have write access to it.
42501 | user_disabled | - | user_disabled | User account is disabled.
42501 | invite_issuer_mismatch | - | invite_issuer_mismatch | This invite link is restricted to a different identity provider.
42501 | invite_email_mismatch | - | invite_email_mismatch | This invite link requires a matching verified email address.
42501 | cannot_modify_co_owner | - | cannot_modify_co_owner | Owners cannot demote or remove another owner; an owner can only voluntarily self-deassign.
42501 | other_owners | - | cannot_modify_co_owner | Another owner can still restore it, so it stays in the trash until its days are over.
42501 | owner_access_required | - | owner_access_required | This action requires owner access on the document, file or circle.
42501 | connected_account_key_reserved | - | invalid_input | `external_key` values in the `email:`, `thread:` and `paperless:` connected account formats are reserved for records imported by the owner of that connected account. Use a different key, or update the record by `id` without changing `external_key`.
42501 | person_required | - | person_required | Only the person can do this, in the console.
42501 | assistant_cannot_add | - | write_access_denied | The person does not let this assistant add records here, and an approval cannot allow it. They can change this in the console, on the page of the assistant.
42501 | assistant_cannot_ask | - | write_access_denied | The person does not let this assistant do this, and it cannot ask for it. They can change this in the console, on the page of the assistant.
42501 | assistant_cannot_change_files | - | write_access_denied | You need the level `edit` to change files in a connected account. Ask the person if they want to allow it.
42501 | upload_original_changed | - | write_access_denied | The original changed or you cannot open it now. Check the record and its permissions before uploading.
42501 | assistant_cannot_change_feed | - | write_access_denied | To skip items or show them again you need the level `edit`. Ask the person if they want to allow it.
42501 | assistant_cannot_change_mail | - | write_access_denied | To change mails you need the level `edit`. Ask the person if they want to allow it.
42501 | original_no_longer_available | - | write_access_denied | Nothing moved. A saved record is in the trash or the assistant needs approval to read it. Leave that item out or ask the assistant to request access again.
42501 | account_changes_not_explained | - | account_not_allowed | Ask the person to open the page of this account in the console first. It explains what assistants can change there now.
42501 | mail_changes_not_explained | - | account_not_allowed | The person connected this mailbox before assistants could change mails. Ask them to open the page of this account in the console once, which explains it. Then try again.
42501 | sharing_scope_required | - | insufficient_scope | Token lacks required scope(s): sharing:write.
23505 | - | - | conflict | Resource already exists.
23505 | - | something_new | conflict | Resource already exists.
23505 | verified_email_exists | - | verified_email_exists | An account with this verified email already exists. Sign in with your original provider and link this identity, or ask an operator to merge accounts.
23505 | identity_already_linked | - | identity_already_linked | This OIDC identity is already linked to another user account.
23505 | Key (issuer, subject) already exists. | user_identities_pkey | identity_already_linked | This OIDC identity is already linked to another user account.
23505 | - | users_pkey | conflict | A user with this username already exists.
23505 | - | users_username_key | conflict | A user with this username already exists.
23505 | - | records_external_key | external_key_conflict | An active document with this external_key already exists in the target space.
23505 | document_key_in_use | - | external_key_conflict | You already use this external_key for another document, which can be archived or moved. Update that document or choose another key.
23505 | - | record_keys_current | external_key_conflict | You already use this external_key for another document, which can be archived or moved. Update that document or choose another key.
23505 | - | record_versions_number | version_conflict | It was changed or removed in the meantime. Reload it and try again.
23505 | - | record_versions_current | version_conflict | It was changed or removed in the meantime. Reload it and try again.
23514 | - | - | invalid_input | Input violated a database validation constraint (check space, circle, title, mime_type, or file size).
23514 | Failing row contains (1). | something_new | invalid_input | Input violated a database validation constraint (check space, circle, title, mime_type, or file size).
23514 | - | sealed_value_data_key | unavailable | The key of this server was replaced while it was running, so nothing was saved. Its administrator has to restart it.
23514 | last_owner_protected | - | last_owner_protected | Cannot remove or demote the last owner; add another owner first.
23514 | last_identity | - | last_identity_protected | Cannot unlink your last remaining identity; link another identity first.
23514 | username_conflicts_with_circle | - | conflict | Username conflicts with an existing circle name.
23514 | user_id_immutable | - | invalid_input | User ID is immutable and cannot be changed.
23514 | invite_invalid_or_expired | - | invite_invalid_or_expired | Invite link is invalid, expired, revoked, or already redeemed.
23514 | circle_archived | - | invalid_input | Circle is archived; restore it before adding members or linking documents.
23514 | circle_name_reserved | - | invalid_input | Circle name conflicts with an existing user.
23514 | version_replaced | - | version_conflict | It was changed or removed in the meantime. Reload it and try again.
23514 | record_archived | - | record_archived | It is archived. Restore it first.
23514 | attachment_kind | - | invalid_input | Only the relation `attachment` puts a file on a document. It goes from the document to the file.
23514 | member_not_found | - | invalid_input | Target member does not exist.
23514 | text_not_sealed | - | internal_error | An internal server error occurred.
LC429 | documents | - | quota_exceeded | Document count quota exceeded.
LC429 | content_bytes | - | quota_exceeded | Document text quota exceeded.
LC429 | file_bytes | - | quota_exceeded | File storage quota exceeded.
LC429 | embedding_bytes | - | quota_exceeded | Usage quota exceeded.
LC429 | something_new | - | quota_exceeded | Usage quota exceeded.
02000 | identity_not_found | - | not_found | Resource not found.
P0002 | - | - | not_found | Resource not found.
23503 | - | - | not_found | Something that this refers to does not exist.
22P02 | - | - | invalid_input | Malformed UUID, date, or parameter value.
22007 | - | - | invalid_input | Malformed UUID, date, or parameter value.
22023 | - | - | invalid_input | Malformed UUID, date, or parameter value.
57014 | - | - | query_timeout | The database took too long. Narrow a search by space or tag, or split a long text, and retry.
55P03 | - | - | lock_timeout | Somebody else is changing this right now. Please retry shortly.
40P01 | - | - | lock_timeout | Somebody else is changing this right now. Please retry shortly.
53300 | - | - | unavailable | Database unavailable. Please retry.
57P01 | - | - | unavailable | Database unavailable. Please retry.
57P02 | - | - | unavailable | Database unavailable. Please retry.
57P03 | - | - | unavailable | Database unavailable. Please retry.
08001 | - | - | unavailable | Database unavailable. Please retry.
08006 | - | - | unavailable | Database unavailable. Please retry.
XX000 | - | - | internal_error | An internal server error occurred.";

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn every_refusal_keeps_its_code_and_text() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let mut conn = db.admin.acquire().await?;
        sqlx::raw_sql(
            "CREATE FUNCTION pg_temp.refuse(code text, reason text, rule text) RETURNS void LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'refused' USING ERRCODE = code, DETAIL = reason, CONSTRAINT = rule; END $$",
        )
        .execute(&mut *conn)
        .await?;
        for line in ANSWERS.lines() {
            let cells: Vec<_> = line
                .split(" | ")
                .map(|cell| if cell == "-" { "" } else { cell })
                .collect();
            let [sqlstate, detail, constraint, code, text] = cells[..] else {
                anyhow::bail!("not five cells: {line}");
            };
            let refused = sqlx::query("SELECT pg_temp.refuse($1, $2, $3)")
                .bind(sqlstate)
                .bind(detail)
                .bind(constraint)
                .execute(&mut *conn)
                .await
                .err()
                .context("PostgreSQL did not refuse it")?;
            let scopes = (code == "insufficient_scope")
                .then(|| json!({ "required_scopes": ["sharing:write"] }));
            let answer = from_sqlx(refused);
            assert_eq!(answer.code().slug(), code, "{line}");
            assert_eq!(answer.public_message(), text, "{line}");
            assert_eq!(answer.details(), scopes.as_ref(), "{line}");
            let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_class WHERE relname = $1 AND relnamespace IN ('context'::regnamespace, 'mcp'::regnamespace))")
                .bind(constraint)
                .fetch_one(&mut *conn)
                .await?;
            // `replace-data-key` makes that one, and it is no index.
            let known = !["", "something_new", "sealed_value_data_key"].contains(&constraint);
            assert_eq!(exists, known, "{line}");
        }
        for (constraint, expected) in [
            ("boats_name", "There is a boat with this name."),
            ("cars_name", "Resource already exists."),
        ] {
            let refused = sqlx::query("SELECT pg_temp.refuse('23505', '', 'boats_name')")
                .execute(&mut *conn)
                .await;
            let answer = ServiceError::Conflict("There is a boat with this name.".into());
            let answer = refused.map_err(answer_for_constraint(constraint, answer)).err();
            let shown = answer.context("PostgreSQL did not refuse it")?.to_string();
            assert_eq!(shown, expected);
        }

        // The answer does not name the constraint, so the log does, but not the value that it refused.
        let refused = sqlx::query("SELECT pg_temp.refuse('23514', 'Failing row contains (horse).', 'boats_length')")
            .execute(&mut *conn)
            .await
            .err()
            .context("PostgreSQL did not refuse it")?;
        let (mut logs, writer) = std::io::pipe()?;
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(std::sync::Arc::new(writer))
            .finish();
        tracing::subscriber::with_default(subscriber, || from_sqlx(refused));
        let mut log = String::new();
        logs.read_to_string(&mut log)?;
        assert!(log.contains("boats_length") && !log.contains("horse"), "{log}");
        Ok(())
    })
    .await
}

/// PostgreSQL says why it refuses something in `DETAIL`. A name without an answer here gives a wrong reason.
#[test]
fn every_reason_of_the_database_has_an_answer() -> std::io::Result<()> {
    let rules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../myctx-schema/sql/rules");
    let sql = std::fs::read_dir(rules)?
        .map(|entry| entry.map(|entry| entry.path()))
        .filter(|path| {
            path.as_ref()
                .map_or(true, |path| path.extension() == Some("sql".as_ref()))
        })
        .map(|path| std::fs::read_to_string(path?))
        .collect::<std::io::Result<String>>()?;
    let missing: BTreeSet<_> = sql
        .split("DETAIL = '")
        .skip(1)
        .filter_map(|rest| rest.split('\'').next())
        // The SQLSTATE of the first one says it already. The other one is a mistake of the server, not of a person.
        .filter(|name| !["identity_not_found", "text_not_sealed"].contains(name))
        .filter(|name| name.parse::<BrokenRule>().is_err())
        .collect();
    assert!(sql.contains("DETAIL = 'record_archived'"));
    assert_eq!(missing, BTreeSet::new());
    Ok(())
}

const DOWN: &str = "Database unavailable. Please retry.";
const HIDDEN: &str = "An internal server error occurred.";

/// An error that does not come from PostgreSQL: what an app hears, and what the log has.
#[rstest]
#[case::no_row(
    sqlx::Error::RowNotFound,
    ErrorCode::NotFound,
    "Resource not found.",
    ""
)]
#[case::closed(sqlx::Error::PoolClosed, ErrorCode::Unavailable, DOWN, "closed pool")]
#[case::io(
    sqlx::Error::Io(std::io::Error::other("reset")),
    ErrorCode::Unavailable,
    DOWN,
    "reset"
)]
#[case::tls(sqlx::Error::Tls("expired".into()), ErrorCode::Unavailable, DOWN, "expired")]
#[case::busy(
    sqlx::Error::PoolTimedOut,
    ErrorCode::Unavailable,
    "Database busy; please retry shortly.",
    "pool timed out"
)]
#[case::no_column(sqlx::Error::ColumnNotFound("title".into()), ErrorCode::InternalError, HIDDEN, "no such column")]
#[case::column(
    sqlx::Error::ColumnDecode { index: "title".into(), source: "horse".into() },
    ErrorCode::InternalError,
    HIDDEN,
    "title"
)]
#[case::value(sqlx::Error::Decode("horse".into()), ErrorCode::InternalError, HIDDEN, "cannot convert")]
#[case::parameter(sqlx::Error::Encode("horse".into()), ErrorCode::InternalError, HIDDEN, "cannot convert")]
#[case::other(sqlx::Error::Protocol("odd answer".into()), ErrorCode::InternalError, HIDDEN, "odd answer")]
fn the_log_says_what_the_answer_leaves_out(
    #[case] err: sqlx::Error,
    #[case] code: ErrorCode,
    #[case] answer: &str,
    #[case] logged: &str,
) -> anyhow::Result<()> {
    let (mut logs, writer) = std::io::pipe()?;
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(std::sync::Arc::new(writer))
        .finish();
    let mapped = tracing::subscriber::with_default(subscriber, || from_sqlx(err));
    assert_eq!((mapped.code(), &*mapped.public_message()), (code, answer));
    let mut log = String::new();
    logs.read_to_string(&mut log)?;
    assert!(log.contains(logged), "{log}");
    assert_eq!(log.is_empty(), logged.is_empty(), "{log}");
    let debug = format!("{mapped:?}");
    let passed_on = format!("{debug} {:#}", anyhow::Error::from(mapped));
    assert!(
        passed_on.contains(logged) || code != ErrorCode::InternalError,
        "{passed_on}"
    );
    assert!(
        !format!("{log}{passed_on}").contains("horse"),
        "{log}{passed_on}"
    );
    Ok(())
}
