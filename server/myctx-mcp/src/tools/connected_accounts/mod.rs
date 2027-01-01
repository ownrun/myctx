mod mail;
mod paperless;

use myctx_connector_host::accounts::get_user_connected_account;
use myctx_connector_host::sync::{
    DraftFor, ImportOptions, ImportOutcome, ImportRequest, NewDraft, NoPage, TestFailure,
    account_of_item,
};
use myctx_connector_host::{
    ConnectedAccountError, ConnectedAccountRecord, ConnectedAccountsHandle, EmailFeedHit,
    EmailFeedOutcome, EmailFeedRequest, SyncAuditContext,
};
use myctx_database::connected_accounts::assistants::{MyAccount, SeesNoAccounts, my_accounts};
use myctx_database::connected_accounts::audit::{
    AuditEvent, ConnectedAccountAuditAction, ConnectedAccountAuditActor, ConnectedAccountAuditMeta,
    insert_audit_event,
};
use myctx_database::connected_accounts::drafts::ConnectedAccountDraft;
use myctx_database::records::imports::ImportLink;
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_types::{
    AccountAccess, AuditReason, AuthScope, ConnectedAccountItem, ConnectedAccountName,
    ConnectedAccountStatusFilter, ConnectedAccountUuid, ConnectorKind, DocumentTitle, ImapFolder,
    MAX_QUERY_CHARS, MailAddress, MailSubject, RecordPrefix, RecordText, SpaceName, SyncMode, Tag,
};
use rmcp::model::CallToolResult;
use serde_json::json;

use super::{ToolDeps, json_success, reject_if, require_field, require_scopes};
use crate::schema::connected_accounts::{
    ConnectedAccountSearchHit, GetConnectedItemInput, GetConnectedItemOutput, HitDetails,
    ImportConnectedItemsInput, ImportConnectedItemsOutput, ItemDetails,
    ManageConnectedAccountAction, ManageConnectedAccountInput,
    ManageConnectedAccountSetupLinkOutput, ManageConnectedAccountSyncOutput,
    ManageConnectedAccountTestOutput, ManageConnectedAccountTriageOutput, ManageMailInput,
    ManageMailOutput, ManageMailResult, NotSearched, SaveMailDraftInput, SaveMailDraftOutput,
    SetupUrl, parse_opt_imap_date_filter, validate_imap_search_term,
};
use crate::schema::records::read::MAX_GET_TEXT_CHARS;
use crate::schema::search::{
    SearchGroup, SearchHits, SearchInput, SearchPlace, SearchState, SearchedAccount,
};
use crate::schema::{parse_opt_uuid, parse_uuid};
use crate::text_for_assistant;
use crate::tools::transfers::of_store;

const WRITE: [AuthScope; 2] = [AuthScope::ContextRead, AuthScope::ContextWrite];

pub(super) fn require_connected_accounts(
    deps: &ToolDeps,
) -> Result<&ConnectedAccountsHandle, ServiceError> {
    deps.connected_accounts.as_ref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "Connected accounts are not enabled on this server.",
        )
    })
}

/// All accounts of the person, with what this assistant may do with each.
pub(super) async fn visible_accounts(
    deps: &ToolDeps,
    auth: &AuthUser,
    scopes: &[AuthScope],
) -> Result<Vec<MyAccount>, ServiceError> {
    require_connected_accounts(deps)?;
    // First why it sees none, because another sign-in does not help against that.
    let accounts = my_accounts(&deps.database, &auth.caller)
        .await?
        .map_err(|why| {
            let message = match why {
                SeesNoAccounts::Selected => {
                    "The person lets you use only some records and circles, so you cannot see or use connected accounts. Signing in again does not help."
                }
                SeesNoAccounts::Unidentified => {
                    "This server cannot identify your app, so it cannot see or use connected accounts."
                }
            };
            ServiceError::tool(ErrorCode::WriteAccessDenied, message)
        })?;
    require_scopes(auth, scopes)?;
    Ok(accounts)
}

/// The accounts that a tool may not use.
pub(super) struct Closed(Vec<MyAccount>);

impl Closed {
    /// PostgreSQL checks it too, but there such an account is only not found.
    pub(super) fn check(&self, id: ConnectedAccountUuid) -> Result<(), ServiceError> {
        match self.0.iter().find(|account| account.id == id) {
            Some(account) => Err(account_refused(account)),
            None => Ok(()),
        }
    }

    fn check_items(&self, items: &[ConnectedAccountItem]) -> Result<(), ServiceError> {
        items
            .iter()
            .try_for_each(|item| self.check(account_of_item(item).map_err(service_error)?))
    }

    /// Those that a search left out, of the kinds that it is about.
    pub(super) fn not_searched(self, of_kind: impl Fn(ConnectorKind) -> bool) -> Vec<NotSearched> {
        self.0
            .into_iter()
            .filter(|account| of_kind(account.kind))
            .map(|account| NotSearched {
                message: why_not(account.access),
                account_id: account.id,
                account_name: account.name,
                kind: account.kind,
                access: account.access,
            })
            .collect()
    }
}

/// The scopes, and which accounts are closed for this assistant.
pub(super) async fn may_use<'a>(
    deps: &'a ToolDeps,
    auth: &AuthUser,
    scopes: &[AuthScope],
) -> Result<(&'a ConnectedAccountsHandle, Closed), ServiceError> {
    let mut accounts = visible_accounts(deps, auth, scopes).await?;
    accounts.retain(|account| account.access != AccountAccess::Allow);
    Ok((require_connected_accounts(deps)?, Closed(accounts)))
}

fn why_not(access: AccountAccess) -> &'static str {
    match access {
        AccountAccess::Ask => {
            "You may not use this account yet. If you need it, ask the person with `manage_assistant` and its ID as `use_account`."
        }
        AccountAccess::Allow | AccountAccess::Deny => {
            "The person does not let you use this account, and you cannot ask for it."
        }
    }
}

pub(super) fn account_refused(account: &MyAccount) -> ServiceError {
    ServiceError::tool_with_details(
        ErrorCode::AccountNotAllowed,
        why_not(account.access),
        json!({
            "account_id": account.id,
            "account_name": account.name,
            "access": account.access,
        }),
    )
}

/// What an assistant hears if the work with a connected account failed.
pub(super) fn service_error(err: ConnectedAccountError) -> ServiceError {
    match err {
        ConnectedAccountError::Database(err) => err,
        ConnectedAccountError::Store(err) => of_store(err),
        ConnectedAccountError::Invalid(text) => ServiceError::Invalid(text),
        ConnectedAccountError::NotFound(text) => ServiceError::NotFound(text),
        ConnectedAccountError::Changed(text) => ServiceError::Conflict(text),
        ConnectedAccountError::TooLarge(text) => ServiceError::TooLarge(text),
        ConnectedAccountError::WrongFile(text) => ServiceError::Unusable(text),
        ConnectedAccountError::Failed(text) => {
            ServiceError::tool(ErrorCode::ConnectedAccountFailed, text)
        }
        ConnectedAccountError::PersonRequired => ServiceError::person_required(),
        ConnectedAccountError::Internal(err) => ServiceError::Internal(err),
    }
}

/// What an assistant hears of one mail in an answer that is no error itself. So nobody else logs its cause.
fn text_of_one(err: ConnectedAccountError) -> String {
    let err = service_error(err);
    err.log_hidden_cause();
    text_for_assistant(&err)
}

fn parse_items(items: Vec<String>) -> Result<Vec<ConnectedAccountItem>, ServiceError> {
    Ok(items
        .into_iter()
        .map(ConnectedAccountItem::try_new)
        .collect::<Result<_, _>>()?)
}

fn map_feed_hit(mut h: EmailFeedHit) -> ConnectedAccountSearchHit {
    let document = h.document.take();
    ConnectedAccountSearchHit {
        item: h.item.clone(),
        import_status: h.import_status,
        existing_document_id: h.existing_document_id,
        existing_space: h.existing_space.take().map(SpaceName::into_inner),
        date: h.date,
        details: match document {
            Some(document) => HitDetails::Scan(paperless::hit(h.subject, document)),
            None => HitDetails::Mail(mail::hit(h)),
        },
    }
}

/// What `search` looks for in one connected account.
pub(super) fn account_request(
    account: &MyAccount,
    input: &SearchInput,
    limit: usize,
) -> Result<EmailFeedRequest, ServiceError> {
    let request = EmailFeedRequest {
        connected_account_id: Some(account.id),
        query: validate_imap_search_term(input.query.as_deref(), "query", MAX_QUERY_CHARS)?,
        status: input
            .status
            .and_then(ConnectedAccountStatusFilter::into_status),
        cursor: input.cursor.clone(),
        limit,
        // Who asks for one mailbox wants to see what is new in it.
        refresh: input.account_id.is_some(),
        ..EmailFeedRequest::default()
    };
    if place_of(account.kind) != Some(SearchPlace::Mail) {
        return Ok(request);
    }
    Ok(EmailFeedRequest {
        folder: ImapFolder::try_optional(input.folder.as_deref())?
            .map(|folder| folder.as_part())
            .transpose()?,
        from: validate_imap_search_term(input.from.as_deref(), "from", 254)?,
        since: parse_opt_imap_date_filter(input.since.as_deref(), "since")?,
        before: parse_opt_imap_date_filter(input.before.as_deref(), "before")?,
        ..request
    })
}

/// Where `search` looks for an account. A password manager has a tool of its own.
pub(super) fn place_of(kind: ConnectorKind) -> Option<SearchPlace> {
    match kind {
        ConnectorKind::Imap => Some(SearchPlace::Mail),
        ConnectorKind::Paperless => Some(SearchPlace::ConnectedFiles),
        ConnectorKind::Bitwarden => None,
    }
}

/// `waited`: the search asked others first, so this one can have more time alone.
pub(super) fn account_group(
    account: MyAccount,
    place: SearchPlace,
    found: Result<EmailFeedOutcome, NoPage>,
    waited: bool,
) -> SearchGroup {
    let searched = SearchedAccount {
        account_id: account.id,
        account_name: account.name,
        folder: None,
    };
    let found = match found {
        Ok(found) => found,
        Err(why) => {
            let (state, error) = match (why, waited) {
                (NoPage::Late, true) => (
                    SearchState::TimedOut,
                    "It did not answer in time. Try it alone with `account_id`.",
                ),
                (NoPage::Late, false) => (
                    SearchState::TimedOut,
                    "It did not answer in time. Try again later.",
                ),
                (NoPage::Gone, _) => (
                    SearchState::Failed,
                    "It was removed or closed for you during the search. See `orient`.",
                ),
            };
            return SearchGroup::without_hits(place, searched, state, error.to_owned());
        }
    };
    let status = found.connected_accounts.into_iter().next();
    let (folder, error) = status.map(|status| (status.folder, status.error)).unzip();
    let searched = SearchedAccount {
        folder: folder.flatten(),
        ..searched
    };
    if let Some(error) = error.flatten() {
        return SearchGroup::without_hits(place, searched, SearchState::Failed, error);
    }
    SearchGroup {
        hits: SearchHits::Items(found.messages.into_iter().map(map_feed_hit).collect()),
        next_cursor: found.next_cursor,
        ..SearchGroup::of(place, Some(searched))
    }
}

pub(super) fn closed_group(account: MyAccount, place: SearchPlace) -> SearchGroup {
    let why = why_not(account.access).to_owned();
    let account = SearchedAccount {
        account_id: account.id,
        account_name: account.name,
        folder: None,
    };
    SearchGroup::without_hits(place, account, SearchState::NotAllowed, why)
}

pub async fn get_connected_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetConnectedItemInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &[AuthScope::ContextRead]).await?;
    let item = ConnectedAccountItem::try_new(input.item)?;
    closed.check(account_of_item(&item).map_err(service_error)?)?;
    let whole_thread = input.thread == Some(true);
    let max_text_chars = input.max_text_chars.unwrap_or(match whole_thread {
        true => MAX_GET_TEXT_CHARS,
        false => 8_000,
    });
    if !(100..=MAX_GET_TEXT_CHARS).contains(&max_text_chars) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "`max_text_chars` must be between 100 and {MAX_GET_TEXT_CHARS}, not {max_text_chars}."
            ),
        ));
    }

    if whole_thread {
        let time = deps.options.slow_search_time;
        let thread = enabled
            .sync
            .read_thread(auth, &item, max_text_chars as usize, time)
            .await
            .map_err(service_error)?;
        return json_success(&mail::thread(thread));
    }
    let outcome = enabled
        .sync
        .preview_item(auth, &item, max_text_chars as usize)
        .await
        .map_err(service_error)?;
    let mut preview = outcome.preview;
    json_success(&GetConnectedItemOutput {
        account_id: outcome.connected_account_id,
        account_name: outcome.connected_account_name,
        kind: outcome.kind,
        text: std::mem::take(&mut preview.text),
        text_total_chars: outcome.total_chars,
        text_truncated: outcome.truncated,
        import_status: outcome.import_status,
        existing_document_id: outcome.existing_document_id,
        existing_space: outcome.existing_space.map(SpaceName::into_inner),
        details: match outcome.kind {
            ConnectorKind::Imap | ConnectorKind::Bitwarden => {
                ItemDetails::Mail(mail::item(preview))
            }
            ConnectorKind::Paperless => {
                ItemDetails::Scan(paperless::item(preview, outcome.saves_files)?)
            }
        },
    })
}

pub async fn import_connected_items(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ImportConnectedItemsInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &WRITE).await?;
    let items = parse_items(input.items)?;
    closed.check_items(&items)?;
    let space = SpaceName::try_optional(input.space.as_deref())?;
    let title = input.title.map(DocumentTitle::try_new).transpose()?;
    let tags = match input.tags.as_deref() {
        None => Vec::new(),
        Some(raw) => Tag::normalize_document_tags(raw)?,
    };
    let link_to_id = parse_opt_uuid(input.link_to_id.as_deref(), "link_to_id")?;
    let link = ImportLink::parse(
        link_to_id,
        input.link_relation.as_deref(),
        input.link_note.as_deref(),
    )?;
    let reason = AuditReason::try_new(input.reason)?;
    let options = ImportOptions {
        space,
        prefix: input
            .prefix
            .map(RecordPrefix::try_new)
            .transpose()?
            .unwrap_or_default(),
        title,
        tags,
        link,
        reason,
    };

    let audit_ctx = SyncAuditContext {
        actor: ConnectedAccountAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
    };
    reject_if(
        input.attachment_indices.is_some() && input.save_files == Some(false),
        "`attachment_indices` does not go with `save_files: false`.",
    )?;
    let outcome = enabled
        .sync
        .import_item(
            auth,
            ImportRequest {
                items,
                options,
                files: input.save_files,
                only_files: input.attachment_indices,
            },
            audit_ctx,
        )
        .await
        .map_err(service_error)?;
    json_success(&map_import(outcome))
}

fn map_import(outcome: ImportOutcome) -> ImportConnectedItemsOutput {
    let (external_uri, pdf_saved) = outcome
        .original
        .map(|original| (original.external_uri, original.file_saved))
        .unzip();
    ImportConnectedItemsOutput {
        kind: outcome.kind,
        outcome: outcome.outcome,
        id: outcome.document_id,
        space: outcome.space.into_inner(),
        title: outcome.title,
        external_key: outcome.external_key,
        external_uri,
        pdf_saved,
        file_ids: outcome.file_ids,
        attachments_not_allowed: outcome.attachments_not_allowed,
        link_added: outcome.link_added,
        messages_imported: outcome.messages_imported,
    }
}

pub async fn manage_mail(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageMailInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &WRITE).await?;
    let items = parse_items(input.items)?;
    closed.check_items(&items)?;
    let reason = AuditReason::try_new(input.reason)?;
    let auth = AuthUser {
        caller: auth.caller.with_reason(reason.into_inner()),
        ..auth.clone()
    };
    let changed = enabled
        .sync
        .change_mails(&auth, input.action, &items, deps.options.slow_search_time)
        .await
        .map_err(service_error)?;
    json_success(&ManageMailOutput {
        results: items
            .into_iter()
            .zip(changed)
            .map(|(item, one)| ManageMailResult {
                item,
                result: one.state,
                new_item: one.new_item,
                error: one.error.map(text_of_one),
            })
            .collect(),
    })
}

pub async fn save_mail_draft(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SaveMailDraftInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &WRITE).await?;
    let account_id = parse_opt_uuid(input.account_id.as_deref(), "account_id")?;
    let item = input.reply_to_item.map(ConnectedAccountItem::try_new);
    let is_for = match (account_id, item.transpose()?) {
        (Some(id), None) => {
            closed.check(id)?;
            DraftFor::Account(id)
        }
        (None, Some(item)) => {
            closed.check(account_of_item(&item).map_err(service_error)?)?;
            DraftFor::AnswerTo(item)
        }
        _ => {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "Pass either `account_id` or `reply_to_item`.",
            ));
        }
    };
    let addresses = |list: Option<Vec<String>>| {
        let list = list.unwrap_or_default().into_iter();
        list.map(MailAddress::try_new).collect::<Result<_, _>>()
    };
    let draft = NewDraft {
        is_for,
        to: addresses(input.to)?,
        cc: addresses(input.cc)?,
        subject: input.subject.map(MailSubject::try_new).transpose()?,
        text: RecordText::try_entered(input.text)?,
    };
    let reason = AuditReason::try_new(input.reason)?;
    let auth = AuthUser {
        caller: auth.caller.with_reason(reason.into_inner()),
        ..auth.clone()
    };
    let saved = enabled
        .sync
        .save_draft(&auth, draft, deps.options.slow_search_time)
        .await
        .map_err(service_error)?;
    json_success(&SaveMailDraftOutput {
        account_name: saved.account_name,
        folder: saved.folder,
        from: saved.from,
        to: saved.to,
        cc: saved.cc,
        subject: saved.subject,
        result: saved.state,
        error: saved.error.map(text_of_one),
    })
}

pub async fn manage_connected_account(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageConnectedAccountInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &WRITE).await?;
    // These two take only `items`, and say so. Another answer would send the assistant to ask for the account.
    let only_items = matches!(
        input.action,
        ManageConnectedAccountAction::Dismiss | ManageConnectedAccountAction::Undismiss
    );
    if !only_items && let Some(id) = parse_opt_uuid(input.account_id.as_deref(), "account_id")? {
        closed.check(id)?;
    }

    match input.action {
        ManageConnectedAccountAction::SetupLink => {
            manage_connected_account_setup_link(deps, enabled, auth, input).await
        }
        ManageConnectedAccountAction::Sync => {
            manage_connected_account_sync(deps, enabled, auth, input).await
        }
        ManageConnectedAccountAction::Test => {
            manage_connected_account_test(deps, enabled, auth, input).await
        }
        ManageConnectedAccountAction::Dismiss | ManageConnectedAccountAction::Undismiss => {
            manage_connected_account_triage(enabled, &closed, auth, input).await
        }
    }
}

/// What an assistant enters for a setup link.
struct Entered<'a> {
    address: Option<&'a str>,
    username: Option<&'a str>,
    sync_mode: Option<SyncMode>,
}

/// The checked address, in the field that the form of its system shows.
#[derive(Default)]
struct CheckedAddress {
    host: Option<String>,
    base_url: Option<String>,
}

async fn manage_connected_account_setup_link(
    deps: &ToolDeps,
    _enabled: &ConnectedAccountsHandle,
    auth: &AuthUser,
    input: ManageConnectedAccountInput,
) -> Result<CallToolResult, ServiceError> {
    if input.items.is_some() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`items` is only valid for `dismiss` or `undismiss`.",
        ));
    }
    let account_id = parse_opt_uuid(input.account_id.as_deref(), "account_id")?;
    let existing = match account_id {
        Some(id) => Some(with_items(deps, auth, id).await?),
        None => None,
    };

    let explicit_kind = input.kind;
    reject_if(
        explicit_kind.is_some_and(|kind| !deps.connections.has_items(kind)),
        "The person connects a password manager on the page `connected_accounts` of `orient.console_pages`.",
    )?;
    let raw_host_or_url = input
        .host_or_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Guard against indirect prompt injection phishing: edit setup links must NEVER
    // swap an existing connected account's endpoint, and the person must see only their own settings.
    reject_if(
        account_id.is_some()
            && (explicit_kind.is_some()
                || input.name.is_some()
                || input.host_or_url.is_some()
                || input.username.is_some()
                || input.sync_mode.is_some()
                || input.enabled.is_some()),
        "With `account_id`, `setup_link` takes nothing else. The person changes the settings on the page that it opens.",
    )?;

    let looks_like_paperless = raw_host_or_url.is_some_and(paperless::is_address);
    let kind = explicit_kind.or(looks_like_paperless.then_some(ConnectorKind::Paperless));
    let username = input.username.as_deref().map(str::trim);
    let entered = Entered {
        address: raw_host_or_url,
        username: username.filter(|username| !username.is_empty()),
        sync_mode: input.sync_mode,
    };
    let checked = match kind {
        Some(ConnectorKind::Paperless) => paperless::check(&deps.connections, &entered)?,
        None | Some(ConnectorKind::Imap | ConnectorKind::Bitwarden) => {
            mail::check(&deps.connections, &entered)?
        }
    };
    let shown_kind = kind.or(existing.map(|connected_account| connected_account.kind));
    let secret = match shown_kind {
        Some(ConnectorKind::Paperless) => paperless::SECRET,
        None | Some(ConnectorKind::Imap | ConnectorKind::Bitwarden) => mail::SECRET,
    };

    let name = ConnectedAccountName::try_optional(input.name.as_deref())?
        .map(ConnectedAccountName::into_inner);

    let sync_mode = input
        .sync_mode
        .or(account_id.is_none().then_some(SyncMode::Manual));

    let mode = if account_id.is_some() {
        "edit"
    } else {
        "create"
    };
    let audit_host = checked.host.clone();
    let audit_base_url = checked.base_url.clone();

    let draft = ConnectedAccountDraft {
        connected_account_id: account_id,
        kind,
        name,
        base_url: checked.base_url,
        host: checked.host,
        username: entered.username.map(str::to_owned),
        sync_mode,
        enabled: input.enabled,
    };

    let (token, expires_at) = draft.mint(&deps.database, &auth.caller).await?;
    insert_audit_event(
        &deps.database,
        &auth
            .caller
            .with_reason("Create connected account setup link"),
        &AuditEvent {
            owner_user_id: Some(auth.caller.user_id()),
            owner_role: auth.db_role.as_str(),
            connected_account_id: account_id,
            action: ConnectedAccountAuditAction::ConnectedAccountDraftCreated,
            actor: ConnectedAccountAuditActor::McpClient(auth.caller.actor()),
            auth_key_id: auth.caller.credential_id(),
            session_jti: None,
            enc_key_id: None,
            details: json!({
                "mode": mode,
                "kind": shown_kind.map(ConnectorKind::as_str),
                "host": audit_host,
                "base_url": audit_base_url,
            }),
        },
    )
    .await;

    let there = if account_id.is_some() {
        "change the settings".to_owned()
    } else {
        format!("review the pre-filled settings and enter their {secret}")
    };
    let base = &deps.options.public_base_url;
    json_success(&ManageConnectedAccountSetupLinkOutput {
        action: input.action.as_str(),
        url: SetupUrl::new(format!("{base}/?draft={}", token.as_ref().expose()).into()),
        expires_at,
        mode,
        instructions: format!(
            "Share this link with the user. It ends at `expires_at`, is single-use, and is bound to their account. They will sign in with their passkey, then {there} directly in the browser."
        ),
    })
}

/// An assistant can find a password manager too, but it only searches its list. Only the person changes one.
async fn with_items(
    deps: &ToolDeps,
    auth: &AuthUser,
    account_id: ConnectedAccountUuid,
) -> Result<ConnectedAccountRecord, ServiceError> {
    let connected_account = get_user_connected_account(&deps.connections, &auth.caller, account_id)
        .await
        .map_err(service_error)?
        .ok_or_else(|| {
            ServiceError::tool(
                ErrorCode::NotFound,
                "Connected account not found in your account.",
            )
        })?;
    reject_if(
        !deps.connections.has_items(connected_account.kind),
        "This is a password manager. Use `search_passwords`.",
    )?;
    Ok(connected_account)
}

async fn manage_connected_account_sync(
    deps: &ToolDeps,
    enabled: &ConnectedAccountsHandle,
    auth: &AuthUser,
    input: ManageConnectedAccountInput,
) -> Result<CallToolResult, ServiceError> {
    if input.kind.is_some()
        || input.name.is_some()
        || input.host_or_url.is_some()
        || input.username.is_some()
        || input.sync_mode.is_some()
        || input.enabled.is_some()
        || input.items.is_some()
    {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`action: \"sync\"` only accepts `account_id`.",
        ));
    }
    let raw_id = input.account_id.as_deref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "`account_id` is required for `action: \"sync\"`.",
        )
    })?;
    let account_id = parse_uuid(raw_id, "account_id")?;

    let src = with_items(deps, auth, account_id).await?;

    reject_if(
        !enabled.sync.can_sync(src.kind),
        format!(
            "Connected account '{}' never syncs. Use `search`, `get_connected_item`, and `import_connected_items` instead.",
            src.name
        ),
    )?;

    if src.settings.sync_mode == SyncMode::Manual {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "Connected account '{}' is configured for on-demand (manual) mode and does not bulk-sync. Use `search`, `get_connected_item`, and `import_connected_items` instead. The person can turn on automatic sync on the page `connected_accounts` of `orient.console_pages`.",
                src.name
            ),
        ));
    }

    let files = enabled.sync.sync_adds_files(src.kind, &src.settings);
    if files {
        // All of them, because a new sign-in gets exactly the scopes that the error names.
        let [read, write] = WRITE;
        require_scopes(
            auth,
            &[read, write, AuthScope::VaultRead, AuthScope::VaultWrite],
        )?;
    }
    enabled.sync.check_may_sync(auth, files).await?;
    let outcome = enabled
        .sync
        .sync_connected_account_record_with_audit(
            &src,
            SyncAuditContext {
                actor: ConnectedAccountAuditActor::McpClient(auth.caller.actor()),
                auth_key_id: auth.caller.credential_id(),
                session_jti: None,
            },
        )
        .await
        .map_err(|err| {
            tracing::warn!(
                account_id = %src.id,
                owner_role = %auth.db_role,
                error = %format!("{err:#}"),
                "MCP manage_connected_account(sync) failed"
            );
            ServiceError::tool(
                ErrorCode::InternalError,
                format!(
                    "Sync failed for {:?}. Check /?tab=connected-accounts for error details.",
                    src.name
                ),
            )
        })?;

    json_success(&ManageConnectedAccountSyncOutput {
        action: input.action.as_str(),
        account_id: outcome.connected_account_id,
        account_name: outcome.connected_account_name,
        target_space: outcome.owner_role.into_inner(),
        fetched_messages: outcome.fetched_messages,
        imported_documents: outcome.imported_documents,
        attached_files: outcome.attached_files,
        skipped_filtered: outcome.skipped_filtered,
        skipped_oversized: outcome.skipped_oversized,
    })
}

async fn manage_connected_account_test(
    deps: &ToolDeps,
    enabled: &ConnectedAccountsHandle,
    auth: &AuthUser,
    input: ManageConnectedAccountInput,
) -> Result<CallToolResult, ServiceError> {
    reject_if(
        input.kind.is_some()
            || input.name.is_some()
            || input.host_or_url.is_some()
            || input.username.is_some()
            || input.sync_mode.is_some()
            || input.enabled.is_some()
            || input.items.is_some(),
        "`action: \"test\"` only accepts `account_id`.",
    )?;
    let raw_id = require_field(
        input.account_id,
        "`account_id` is required for `action: \"test\"`.",
    )?;
    let account_id = parse_uuid(&raw_id, "account_id")?;
    with_items(deps, auth, account_id).await?;
    let audit = ConnectedAccountAuditMeta {
        actor: ConnectedAccountAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
        enc_key_id: None,
    };
    let tested = enabled
        .sync
        .test_connected_account(auth, account_id, audit)
        .await
        // The answer of the other server does not belong in a chat.
        .map_err(|TestFailure { error, short }| {
            tracing::warn!(%account_id, error = %format!("{error:#}"), "testing a connected account failed");
            ServiceError::tool(ErrorCode::ConnectedAccountFailed, short)
        })?;
    json_success(&ManageConnectedAccountTestOutput {
        action: input.action.as_str(),
        account_id,
        folders: tested.folders,
        document_count: tested.document_count,
    })
}

async fn manage_connected_account_triage(
    enabled: &ConnectedAccountsHandle,
    closed: &Closed,
    auth: &AuthUser,
    input: ManageConnectedAccountInput,
) -> Result<CallToolResult, ServiceError> {
    let action = input.action.as_str();
    reject_if(
        input.account_id.is_some()
            || input.kind.is_some()
            || input.name.is_some()
            || input.host_or_url.is_some()
            || input.username.is_some()
            || input.sync_mode.is_some()
            || input.enabled.is_some(),
        format!("`action: \"{action}\"` only accepts `items`."),
    )?;
    let items = require_field(
        input.items,
        format!("`items` is required for `action: \"{action}\"`."),
    )?;
    let items = parse_items(items)?;
    closed.check_items(&items)?;
    let audit_meta = ConnectedAccountAuditMeta {
        actor: ConnectedAccountAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
        enc_key_id: None,
    };
    let import_statuses = enabled
        .sync
        .set_dismissed(
            auth,
            &items,
            input.action == ManageConnectedAccountAction::Dismiss,
            audit_meta,
        )
        .await
        .map_err(service_error)?;
    json_success(&ManageConnectedAccountTriageOutput {
        action,
        import_statuses,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use rstest::rstest;

    use super::*;

    #[test]
    fn an_assistant_hears_why_the_work_with_an_account_failed() {
        let text = || "test".to_owned();
        let of_database = ServiceError::LimitReached(text());
        [
            (
                ConnectedAccountError::Database(of_database),
                "too_many_requests",
                "test",
            ),
            (
                ConnectedAccountError::Store(myctx_types::BlobError::NotFound(text())),
                "not_found",
                "test",
            ),
            (
                ConnectedAccountError::Invalid(text()),
                "invalid_input",
                "test",
            ),
            (ConnectedAccountError::NotFound(text()), "not_found", "test"),
            (ConnectedAccountError::Changed(text()), "conflict", "test"),
            (
                ConnectedAccountError::TooLarge(text()),
                "invalid_input",
                "test",
            ),
            (
                ConnectedAccountError::WrongFile(text()),
                "invalid_input",
                "test",
            ),
            (
                ConnectedAccountError::Failed(text()),
                "connected_account_failed",
                "test",
            ),
            (
                ConnectedAccountError::PersonRequired,
                "person_required",
                "Only the person can do this, in the console.",
            ),
            (
                ConnectedAccountError::Internal(anyhow::anyhow!("a secret cause")),
                "internal_error",
                "An internal server error occurred.",
            ),
        ]
        .into_iter()
        .for_each(|(err, code, heard)| {
            let err = service_error(err);
            assert_eq!(
                (err.code().slug(), text_for_assistant(&err).as_str()),
                (code, heard)
            );
        });
    }

    #[test]
    fn the_cause_for_one_mail_is_only_in_the_log() -> anyhow::Result<()> {
        let (mut logs, writer) = std::io::pipe()?;
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(std::sync::Arc::new(writer))
            .finish();
        let failed = ConnectedAccountError::Internal(anyhow::anyhow!("the task stopped"));
        let heard = tracing::subscriber::with_default(subscriber, || text_of_one(failed));
        let mut log = String::new();
        logs.read_to_string(&mut log)?;
        assert_eq!(heard, "An internal server error occurred.");
        assert!(log.contains("the task stopped"), "{log}");
        Ok(())
    }

    #[rstest]
    #[case::small("https://paperless.example", true)]
    #[case::mixed("Https://paperless.example", true)]
    #[case::without_tls("HTTP://paperless.example", true)]
    #[case::other_scheme("imap://mail.example", false)]
    #[case::a_host("https.example", false)]
    fn only_an_address_of_a_web_server_is_for_paperless(
        #[case] entered: &str,
        #[case] expected: bool,
    ) {
        assert_eq!(paperless::is_address(entered), expected);
    }

    fn mailbox() -> anyhow::Result<MyAccount> {
        Ok(MyAccount {
            id: ConnectedAccountUuid::now_v7(),
            name: ConnectedAccountName::try_new("Gmail")?,
            kind: ConnectorKind::Imap,
            access: AccountAccess::Allow,
        })
    }

    #[test]
    fn only_a_search_in_one_account_does_not_use_the_cache() -> anyhow::Result<()> {
        let account = mailbox()?;
        let mut input = SearchInput::default();
        assert!(!account_request(&account, &input, 10)?.refresh);
        input.account_id = Some(account.id.to_string());
        assert!(account_request(&account, &input, 10)?.refresh);
        Ok(())
    }

    #[rstest]
    #[case::that_waited(NoPage::Late, true, "timed_out", "Try it alone")]
    #[case::with_all_the_time(NoPage::Late, false, "timed_out", "Try again later")]
    #[case::removed(NoPage::Gone, true, "failed", "was removed")]
    fn an_account_without_a_page_says_why(
        #[case] why: NoPage,
        #[case] waited: bool,
        #[case] state: &str,
        #[case] says: &str,
    ) -> anyhow::Result<()> {
        let account = mailbox()?;
        let group = account_group(account.clone(), SearchPlace::Mail, Err(why), waited);
        let mut group = serde_json::to_value(group)?;
        let error = group["error"].take();
        assert!(
            error.as_str().is_some_and(|error| error.contains(says)),
            "{error}"
        );
        assert_eq!(
            group,
            json!({
                "in": "mail", "account_id": account.id, "account_name": "Gmail",
                "state": state, "error": null, "hits": []
            })
        );
        Ok(())
    }
}
