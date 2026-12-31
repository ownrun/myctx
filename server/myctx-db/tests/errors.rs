//! What an app hears when PostgreSQL refuses something.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use myctx_caller::{BrokenRule, ServiceError};
use myctx_db::from_sqlx;
use myctx_schema_tests::isolated;
use serde_json::json;

/// SQLSTATE | `DETAIL` | constraint | code | text for the app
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
42501 | sharing_scope_required | - | insufficient_scope | Token lacks required scope(s): sharing:write.
23505 | - | - | conflict | Resource already exists.
23505 | - | something_new | conflict | Resource already exists.
23505 | verified_email_exists | - | verified_email_exists | An account with this verified email already exists. Sign in with your original provider and link this identity, or ask an operator to merge accounts.
23505 | identity_already_linked | - | identity_already_linked | This OIDC identity is already linked to another user account.
23505 | Key (issuer, subject) already exists. | user_identities_pkey | identity_already_linked | This OIDC identity is already linked to another user account.
23505 | - | users_pkey | external_key_conflict | A user with this username already exists.
23505 | - | users_username_key | external_key_conflict | A user with this username already exists.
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
23514 | username_conflicts_with_circle | - | external_key_conflict | Username conflicts with an existing circle name.
23514 | user_id_immutable | - | invalid_input | User ID is immutable and cannot be changed.
23514 | invite_invalid_or_expired | - | invite_invalid_or_expired | Invite link is invalid, expired, revoked, or already redeemed.
23514 | circle_archived | - | invalid_input | Circle is archived; restore it before adding members or linking documents.
23514 | circle_name_reserved | - | invalid_input | Circle name conflicts with an existing user.
23514 | version_replaced | - | version_conflict | It was changed or removed in the meantime. Reload it and try again.
23514 | record_archived | - | record_archived | It is archived. Restore it first.
23514 | attachment_kind | - | invalid_input | Only the relation `attachment` puts a file on a document. It goes from the document to the file.
23514 | member_not_found | - | invalid_input | Target member does not exist.
23514 | text_not_sealed | - | internal | -
LC429 | documents | - | quota_exceeded | Document count quota exceeded.
LC429 | content_bytes | - | quota_exceeded | Document text quota exceeded.
LC429 | file_bytes | - | quota_exceeded | File storage quota exceeded.
LC429 | embedding_bytes | - | quota_exceeded | Usage quota exceeded.
LC429 | something_new | - | quota_exceeded | Usage quota exceeded.
02000 | identity_not_found | - | not_found | Resource not found.
P0002 | - | - | not_found | Resource not found.
23503 | - | - | not_found | Referenced circle or document does not exist.
22023 | - | - | invalid_input | Malformed UUID, date, or parameter value.
57014 | - | - | query_timeout | The database took too long. Narrow a search by space or tag, or split a long text, and retry.
55P03 | - | - | lock_timeout | Document is currently being modified by another request; please retry shortly.
53300 | - | - | unavailable | Database unavailable. Please retry.
XX000 | - | - | internal | -";

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn every_refusal_keeps_its_code_and_text() -> Result<()> {
    isolated(async |db| {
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
                bail!("not five cells: {line}");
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
            let answer = match from_sqlx(refused) {
                ServiceError::Tool {
                    code,
                    message,
                    details,
                } => (code.slug(), message, details),
                ServiceError::Conflict(message) => ("conflict", message, None),
                ServiceError::Unavailable(message) => ("unavailable", message, None),
                ServiceError::Database(_) => ("internal", String::new(), None),
                other => bail!("{line}: {other:?}"),
            };
            assert_eq!(answer, (code, text.to_string(), scopes), "{line}");
        }
        Ok(())
    })
    .await
}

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
    let missing: BTreeSet<_> = sql
        .split("DETAIL = '")
        .skip(1)
        .filter_map(|rest| rest.split('\'').next())
        // Its SQLSTATE says it already.
        .filter(|name| *name != "identity_not_found")
        .filter(|name| name.parse::<BrokenRule>().is_err())
        .collect();
    assert!(sql.contains("DETAIL = 'record_archived'"));
    assert_eq!(missing, BTreeSet::new());
    Ok(())
}
