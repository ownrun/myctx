use anyhow::Context as _;
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_plugins::store::{
    AuditEvent, LoginChange, PluginAuditAction, PluginAuditActor, PluginAuditMeta, PluginChange,
    get_user_plugin, insert_audit_event,
};
use myctx_plugins::sync::old_items::{ThreadMessages, mail_item, mail_of, scan_item, scan_of};
use myctx_plugins::sync::{Asked, ImportOptions, ImportOutcome, ImportRequest, Query, TestFailure};
use myctx_plugins::{
    EmailFeedHit, EmailFeedRequest, EmailImportStatus, EmailThreadMember, Named, PluginDraft,
    PluginsHandle, SyncAuditContext,
};
use myctx_records::imports::ImportLink;
use myctx_types::{
    AuditReason, AuthScope, DocumentTitle, ImapFolder, ImapMessageFetchRef, MAX_QUERY_CHARS,
    PaperlessDocId, PluginKind, PluginName, RecordPrefix, SpaceName, SyncMode, Tag,
};
use rmcp::model::CallToolResult;
use serde_json::json;

use super::{ToolDeps, json_success, reject_if, require_field, require_scopes};
use crate::schema::plugins::{
    EmailAttachmentSummary, EmailSearchThreadMember, GetPluginItemInput, GetPluginItemOutput,
    ImportPluginItemsInput, ImportPluginItemsOutput, ManagePluginAction, ManagePluginInput,
    ManagePluginSetupLinkOutput, ManagePluginSyncOutput, ManagePluginTestOutput,
    ManagePluginTriageOutput, ManagePluginUpdateOutput, PluginSearchHit, SearchPluginItemsInput,
    SearchPluginItemsOutput, SearchPluginStatus, parse_opt_imap_date_filter,
    validate_imap_search_term,
};
use crate::schema::records::read::MAX_GET_BODY_CHARS;
use crate::schema::{parse_opt_uuid, parse_uuid};

fn require_plugins(deps: &ToolDeps) -> Result<&PluginsHandle, ServiceError> {
    deps.plugins.as_ref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "Plugins are not enabled on this server.",
        )
    })
}

/// Every message of a mailbox has a folder and a number.
fn map_thread_members(members: Vec<EmailThreadMember>) -> Vec<EmailSearchThreadMember> {
    members
        .into_iter()
        .filter_map(|m| {
            Some(EmailSearchThreadMember {
                uid: m.uid?,
                uidvalidity: m.uidvalidity?,
                folder: m.folder?,
                from: m.from,
                subject: m.subject,
                date: m.date,
                has_attachments: m.has_attachments,
                external_key: m.external_key,
                import_status: m.import_status,
                existing_document_id: m.existing_document_id,
                existing_space: m.existing_space.map(SpaceName::into_inner),
                matched: m.matched,
            })
        })
        .collect()
}

fn map_feed_hit(h: EmailFeedHit) -> PluginSearchHit {
    let date = h.date;
    match h.kind {
        PluginKind::Imap => PluginSearchHit {
            plugin_id: h.plugin_id,
            plugin_name: h.plugin_name,
            kind: PluginKind::Imap,
            external_key: h.external_key,
            import_status: h.import_status,
            existing_document_id: h.existing_document_id,
            existing_space: h.existing_space.map(SpaceName::into_inner),
            date,
            folder: h.folder,
            uidvalidity: h.uidvalidity,
            uid: h.uid,
            from: Some(h.from),
            subject: Some(h.subject),
            message_id: h.message_id,
            size_bytes: Some(h.size_bytes),
            unseen: Some(h.unseen),
            has_attachments: Some(h.has_attachments),
            thread_id: h.thread_id,
            thread_count: Some(h.thread_count),
            thread_participants: h.thread_participants,
            thread_messages: map_thread_members(h.thread_messages),
            paperless_document_id: None,
            title: None,
            correspondent: None,
            document_type: None,
            paperless_tags: None,
            original_file_name: None,
            external_uri: None,
            archive_serial_number: None,
        },
        PluginKind::Paperless => PluginSearchHit {
            plugin_id: h.plugin_id,
            plugin_name: h.plugin_name,
            kind: PluginKind::Paperless,
            external_key: h.external_key,
            import_status: h.import_status,
            existing_document_id: h.existing_document_id,
            existing_space: h.existing_space.map(SpaceName::into_inner),
            date,
            folder: None,
            uidvalidity: None,
            uid: None,
            from: None,
            subject: None,
            message_id: None,
            size_bytes: None,
            unseen: None,
            has_attachments: None,
            thread_id: None,
            thread_count: None,
            thread_participants: Vec::new(),
            thread_messages: Vec::new(),
            paperless_document_id: h.doc_id.map(PaperlessDocId::get),
            title: Some(h.subject),
            correspondent: h.correspondent,
            document_type: h.document_type,
            paperless_tags: h.paperless_tags,
            original_file_name: h.original_file_name,
            external_uri: h.external_uri,
            archive_serial_number: h.archive_serial_number,
        },
    }
}

pub async fn search_plugin_items(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchPluginItemsInput,
) -> Result<CallToolResult, ServiceError> {
    let enabled = require_plugins(deps)?;
    require_scopes(auth, &[AuthScope::SourcesRead])?;
    let plugin_id = parse_opt_uuid(input.plugin_id.as_deref(), "plugin_id")?;
    let kind = input.kind;
    let folder = ImapFolder::try_optional(input.folder.as_deref())?;
    let query = validate_imap_search_term(input.query.as_deref(), "query", MAX_QUERY_CHARS)?;
    let from = validate_imap_search_term(input.from.as_deref(), "from", 254)?;
    let since = parse_opt_imap_date_filter(input.since.as_deref(), "since")?;
    let before = parse_opt_imap_date_filter(input.before.as_deref(), "before")?;
    if let (Some(s), Some(b)) = (since, before)
        && s >= b
    {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`since` must be earlier than `before`.",
        ));
    }
    let status_filter = input
        .status
        .and_then(myctx_types::PluginStatusFilter::into_status);
    let limit = input.limit.unwrap_or(15);
    if !(1..=30).contains(&limit) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`limit` must be between 1 and 30.",
        ));
    }

    let has_imap_only_filters =
        folder.is_some() || from.is_some() || since.is_some() || before.is_some();
    if has_imap_only_filters && kind == Some(PluginKind::Paperless) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`folder`, `from`, `since`, and `before` are only valid for IMAP plugins.",
        ));
    }

    if let Some(sid) = plugin_id {
        let src = get_user_plugin(&deps.connections, &auth.caller, sid)
            .await?
            .ok_or_else(|| {
                ServiceError::tool(ErrorCode::NotFound, "Plugin not found in your account.")
            })?;

        if has_imap_only_filters && src.kind == PluginKind::Paperless {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "`folder`, `from`, `since`, and `before` are only valid for IMAP plugins.",
            ));
        }

        if kind.is_some_and(|k| k != src.kind) {
            return json_success(&SearchPluginItemsOutput {
                plugin_id: Some(src.id),
                plugin_name: Some(src.name),
                folder: None,
                uidvalidity: None,
                total_matches: Some(0),
                returned: 0,
                has_more: false,
                next_before_uid: None,
                plugins: Vec::new(),
                documents: Vec::new(),
            });
        }

        if src.kind == PluginKind::Imap {
            let req = Query {
                folder,
                text: query,
                from,
                subject: None,
                since,
                before,
                before_uid: input.before_uid,
                unseen_only: false,
                limit: limit as usize,
            };
            let outcome = enabled
                .sync
                .search_plugin(auth, sid, PluginKind::Imap, req)
                .await?;
            let pre_filter_hit_count = outcome.messages.len();
            let pre_filter_new_count = outcome
                .messages
                .iter()
                .filter(|h| h.import_status == EmailImportStatus::New)
                .count();

            let documents: Vec<PluginSearchHit> = outcome
                .messages
                .into_iter()
                .filter(|h| status_filter.is_none_or(|st| h.import_status == st))
                .map(map_feed_hit)
                .collect();
            let returned = documents.len();
            let plugins = vec![SearchPluginStatus {
                plugin_id: outcome.plugin_id,
                plugin_name: outcome.plugin_name.clone(),
                kind: PluginKind::Imap,
                folder: outcome.folder.clone(),
                uidvalidity: outcome.uidvalidity,
                ok: true,
                error: None,
                hit_count: pre_filter_hit_count,
                new_count: pre_filter_new_count,
            }];

            return json_success(&SearchPluginItemsOutput {
                plugin_id: Some(outcome.plugin_id),
                plugin_name: Some(outcome.plugin_name),
                folder: outcome.folder,
                uidvalidity: outcome.uidvalidity,
                total_matches: Some(outcome.total_matches),
                returned,
                has_more: outcome.next_before_uid.is_some(),
                next_before_uid: outcome.next_before_uid,
                plugins,
                documents,
            });
        }
    }

    reject_if(
        input.before_uid.is_some(),
        "`before_uid` is only valid with the `plugin_id` of a mailbox.",
    )?;
    let effective_kind = if has_imap_only_filters {
        Some(PluginKind::Imap)
    } else {
        kind
    };
    let feed_req = EmailFeedRequest {
        plugin_id,
        kind: effective_kind,
        folder,
        query,
        from,
        subject: None,
        since,
        before,
        unseen_only: false,
        limit: limit as usize,
        refresh: false,
    };

    let outcome = enabled.sync.fetch_plugins_feed(auth, &feed_req).await?;
    let plugins: Vec<SearchPluginStatus> = outcome
        .plugins
        .into_iter()
        .map(|s| SearchPluginStatus {
            plugin_id: s.plugin_id,
            plugin_name: s.plugin_name,
            kind: s.kind,
            folder: s.folder,
            uidvalidity: s.uidvalidity,
            ok: s.ok,
            error: s.error,
            hit_count: s.hit_count,
            new_count: s.new_count,
        })
        .collect();
    let documents: Vec<PluginSearchHit> = outcome
        .messages
        .into_iter()
        .filter(|h| status_filter.is_none_or(|st| h.import_status == st))
        .map(map_feed_hit)
        .collect();
    let returned = documents.len();

    json_success(&SearchPluginItemsOutput {
        plugin_id,
        plugin_name: None,
        folder: None,
        uidvalidity: None,
        total_matches: None,
        returned,
        has_more: outcome.has_more,
        next_before_uid: None,
        plugins,
        documents,
    })
}

pub async fn get_plugin_item(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetPluginItemInput,
) -> Result<CallToolResult, ServiceError> {
    let enabled = require_plugins(deps)?;
    require_scopes(auth, &[AuthScope::SourcesRead])?;
    let plugin_id = parse_uuid(&input.plugin_id, "plugin_id")?;
    let max_body_chars = input.max_body_chars.unwrap_or(8_000);
    if !(100..=MAX_GET_BODY_CHARS).contains(&max_body_chars) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("`max_body_chars` must be between 100 and {MAX_GET_BODY_CHARS}."),
        ));
    }

    let src = get_user_plugin(&deps.connections, &auth.caller, plugin_id)
        .await?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Plugin not found in your account.")
        })?;

    match src.kind {
        PluginKind::Imap => {
            if input.paperless_document_id.is_some() {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`paperless_document_id` is only valid for Paperless plugins; pass `folder`, `uid`, and `uidvalidity` for IMAP.",
                ));
            }
            let raw_folder = input.folder.as_deref().ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`folder` is required for IMAP plugins.",
                )
            })?;
            let uid = input.uid.ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`uid` is required for IMAP plugins.",
                )
            })?;
            let uidvalidity = input.uidvalidity.ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`uidvalidity` is required for IMAP plugins.",
                )
            })?;
            let message = ImapMessageFetchRef::try_new(raw_folder, uid, uidvalidity)?;

            let outcome = enabled
                .sync
                .preview_item(
                    auth,
                    plugin_id,
                    PluginKind::Imap,
                    &mail_item(&message)?,
                    max_body_chars as usize,
                )
                .await?;
            let mail = outcome.preview;
            let place = mail_of(&mail.item)?;

            let attachments = mail
                .files
                .into_iter()
                .enumerate()
                .map(|(index, a)| EmailAttachmentSummary {
                    index,
                    filename: a.filename,
                    mime_type: a.mime_type,
                    size_bytes: a.size_bytes,
                    importable: a.importable,
                })
                .collect();

            json_success(&GetPluginItemOutput {
                plugin_id: outcome.plugin_id,
                plugin_name: outcome.plugin_name,
                kind: PluginKind::Imap,
                external_key: mail.key,
                body: mail.text,
                body_total_chars: outcome.total_chars,
                body_truncated: outcome.truncated,
                import_status: outcome.import_status,
                existing_document_id: outcome.existing_document_id,
                existing_space: outcome.existing_space.map(SpaceName::into_inner),
                folder: Some(place.folder),
                uid: Some(place.uid),
                uidvalidity: Some(place.uidvalidity),
                from: Some(mail.from),
                to: mail.to,
                subject: Some(mail.title),
                date: mail.date,
                message_id: mail.message_id,
                attachments: Some(attachments),
                paperless_document_id: None,
                title: None,
                correspondent: None,
                document_type: None,
                tags: None,
                created: None,
                archive_serial_number: None,
                original_file_name: None,
                external_uri: None,
                default_save_pdf: None,
            })
        }
        PluginKind::Paperless => {
            if input.folder.is_some() || input.uid.is_some() || input.uidvalidity.is_some() {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`folder`, `uid`, and `uidvalidity` are only valid for IMAP plugins; pass `paperless_document_id` for Paperless.",
                ));
            }
            let doc_id = input.paperless_document_id.ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`paperless_document_id` is required for Paperless plugins.",
                )
            })?;
            let scan = scan_item(validate_paperless_doc_id(doc_id)?)?;

            let outcome = enabled
                .sync
                .preview_item(
                    auth,
                    plugin_id,
                    PluginKind::Paperless,
                    &scan,
                    max_body_chars as usize,
                )
                .await?;
            let scan = outcome.preview;
            let document = scan
                .document
                .context("a scan has no details of its document")
                .map_err(ServiceError::Internal)?;

            json_success(&GetPluginItemOutput {
                plugin_id: outcome.plugin_id,
                plugin_name: outcome.plugin_name,
                kind: PluginKind::Paperless,
                external_key: scan.key,
                body: scan.text,
                body_total_chars: outcome.total_chars,
                body_truncated: outcome.truncated,
                import_status: outcome.import_status,
                existing_document_id: outcome.existing_document_id,
                existing_space: outcome.existing_space.map(SpaceName::into_inner),
                folder: None,
                uid: None,
                uidvalidity: None,
                from: None,
                to: None,
                subject: None,
                date: None,
                message_id: None,
                attachments: None,
                paperless_document_id: Some(scan_of(&scan.item)?.get()),
                title: Some(scan.title),
                correspondent: document.correspondent,
                document_type: document.document_type,
                tags: Some(document.tags),
                created: scan.date,
                archive_serial_number: document.archive_serial_number,
                original_file_name: document.original_file_name,
                external_uri: Some(document.external_uri),
                default_save_pdf: Some(outcome.saves_files),
            })
        }
    }
}

fn validate_paperless_doc_id(doc_id: u64) -> Result<PaperlessDocId, ServiceError> {
    PaperlessDocId::try_new(doc_id).map_err(|_only_reason| {
        ServiceError::BadRequest(
            "Invalid `doc_id`: must be between 1 and 999999999999.".to_string(),
        )
    })
}

pub async fn import_plugin_items(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ImportPluginItemsInput,
) -> Result<CallToolResult, ServiceError> {
    let enabled = require_plugins(deps)?;
    require_scopes(
        auth,
        &[
            AuthScope::SourcesRead,
            AuthScope::SourcesWrite,
            AuthScope::ContextRead,
            AuthScope::ContextWrite,
        ],
    )?;
    let plugin_id = parse_uuid(&input.plugin_id, "plugin_id")?;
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

    let src = get_user_plugin(&deps.connections, &auth.caller, plugin_id)
        .await?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Plugin not found in your account.")
        })?;

    let audit_ctx = SyncAuditContext {
        actor: PluginAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
    };

    reject_if(
        input.attachment_indices.is_some()
            && (src.kind != PluginKind::Imap
                || input.thread_messages.is_some()
                || input.save_attachments == Some(false)),
        "`attachment_indices` is only valid for one email, and not with `save_attachments: false`.",
    )?;
    let asked = match src.kind {
        PluginKind::Imap => {
            if input.paperless_document_id.is_some() {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`paperless_document_id` is only valid for Paperless plugins.",
                ));
            }
            if let Some(raw_messages) = input.thread_messages {
                if input.folder.is_some() || input.uid.is_some() || input.uidvalidity.is_some() {
                    return Err(ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "`thread_messages` is mutually exclusive with `folder`, `uid`, and `uidvalidity`.",
                    ));
                }
                if !(1..=myctx_types::MAX_THREAD_IMPORT_MESSAGES).contains(&raw_messages.len()) {
                    return Err(ServiceError::BadRequest(format!(
                        "Provide between 1 and {} email references.",
                        myctx_types::MAX_THREAD_IMPORT_MESSAGES
                    )));
                }
                let refs: Vec<ImapMessageFetchRef> = raw_messages
                    .iter()
                    .map(|m| ImapMessageFetchRef::try_new(&m.folder, m.uid, m.uidvalidity))
                    .collect::<Result<_, _>>()?;
                ThreadMessages::from_refs(refs)?.asked()?
            } else {
                let raw_folder = input.folder.as_deref().ok_or_else(|| {
                    ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "Provide `folder`, `uid`, and `uidvalidity` (or `thread_messages`) for IMAP plugins.",
                    )
                })?;
                let uid = input.uid.ok_or_else(|| {
                    ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "`uid` is required for single IMAP email import.",
                    )
                })?;
                let uidvalidity = input.uidvalidity.ok_or_else(|| {
                    ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "`uidvalidity` is required for single IMAP email import.",
                    )
                })?;
                Asked::One(mail_item(&ImapMessageFetchRef::try_new(
                    raw_folder,
                    uid,
                    uidvalidity,
                )?)?)
            }
        }
        PluginKind::Paperless => {
            if input.folder.is_some()
                || input.uid.is_some()
                || input.uidvalidity.is_some()
                || input.thread_messages.is_some()
            {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`folder`, `uid`, `uidvalidity`, and `thread_messages` are only valid for IMAP plugins; pass `paperless_document_id` for Paperless.",
                ));
            }
            let doc_id = input.paperless_document_id.ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`paperless_document_id` is required for Paperless plugins.",
                )
            })?;
            Asked::One(scan_item(validate_paperless_doc_id(doc_id)?)?)
        }
    };
    let outcome = enabled
        .sync
        .import_item(
            auth,
            ImportRequest {
                plugin_id,
                kind: src.kind,
                asked,
                options,
                files: input.save_attachments,
                only_files: input.attachment_indices,
            },
            audit_ctx,
        )
        .await?;
    json_success(&map_import(src.kind, outcome))
}

fn map_import(kind: PluginKind, outcome: ImportOutcome) -> ImportPluginItemsOutput {
    let (external_uri, pdf_saved) = outcome
        .original
        .map(|original| (original.external_uri, original.file_saved))
        .unzip();
    ImportPluginItemsOutput {
        kind,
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

pub async fn manage_plugin(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManagePluginInput,
) -> Result<CallToolResult, ServiceError> {
    let enabled = require_plugins(deps)?;
    require_scopes(auth, &[AuthScope::SourcesRead, AuthScope::SourcesWrite])?;

    match input.action {
        ManagePluginAction::SetupLink => manage_plugin_setup_link(deps, enabled, auth, input).await,
        ManagePluginAction::Sync => manage_plugin_sync(deps, enabled, auth, input).await,
        ManagePluginAction::Test => manage_plugin_test(deps, enabled, auth, input).await,
        ManagePluginAction::Update => manage_plugin_update(deps, enabled, auth, input).await,
        ManagePluginAction::Dismiss | ManagePluginAction::Undismiss => {
            manage_plugin_triage(enabled, auth, input).await
        }
    }
}

async fn manage_plugin_setup_link(
    deps: &ToolDeps,
    _enabled: &PluginsHandle,
    auth: &AuthUser,
    input: ManagePluginInput,
) -> Result<CallToolResult, ServiceError> {
    if input.external_key.is_some() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`external_key` is only valid for `dismiss` or `undismiss`.",
        ));
    }
    let plugin_id = parse_opt_uuid(input.plugin_id.as_deref(), "plugin_id")?;
    let existing = if let Some(id) = plugin_id {
        let owned = get_user_plugin(&deps.connections, &auth.caller, id).await?;
        match owned {
            Some(src) => Some(src),
            None => {
                return Err(ServiceError::tool(
                    ErrorCode::NotFound,
                    "Plugin not found in your account.",
                ));
            }
        }
    } else {
        None
    };

    let explicit_kind = input.kind;
    let raw_host_or_url = input
        .host_or_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Guard against indirect prompt injection phishing: edit setup links must NEVER
    // swap an existing plugin's kind or endpoint.
    if plugin_id.is_some() && (explicit_kind.is_some() || raw_host_or_url.is_some()) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Edit setup links cannot modify `kind` or `host_or_url`; ask the user to edit endpoints directly in /?tab=plugins.",
        ));
    }

    let effective_kind = match (explicit_kind, raw_host_or_url) {
        (Some(k), _) => Some(k),
        (None, Some(ep))
            if ep.starts_with("https://")
                || ep.starts_with("http://")
                || ep.starts_with("HTTPS://")
                || ep.starts_with("HTTP://") =>
        {
            Some(PluginKind::Paperless)
        }
        _ => None,
    };

    let (host, base_url) = match (effective_kind, raw_host_or_url) {
        (Some(PluginKind::Paperless), Some(ep)) => (
            None,
            deps.connections
                .check_settings(PluginKind::Paperless, json!({ "base_url": ep }))?
                .saved["base_url"]
                .as_str()
                .map(str::to_owned),
        ),
        (_, Some(ep)) => {
            let norm = ep.to_ascii_lowercase();
            if norm.len() > 253
                || norm
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@'))
            {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "Invalid `host_or_url`: for IMAP pass a hostname without scheme or path; for Paperless pass `kind: \"paperless\"` with an `http(s)://` URL.",
                ));
            }
            (Some(norm), None)
        }
        (_, None) => (None, None),
    };

    let is_paperless = effective_kind == Some(PluginKind::Paperless)
        || existing
            .as_ref()
            .is_some_and(|s| s.kind == PluginKind::Paperless);

    let username = match input.username {
        Some(raw) if !raw.trim().is_empty() => {
            if is_paperless {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`username` is only valid for IMAP plugins.",
                ));
            }
            let trimmed = raw.trim().to_string();
            if trimmed.len() > 254 || trimmed.chars().any(char::is_control) {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`username` is invalid or too long.",
                ));
            }
            Some(trimmed)
        }
        _ => None,
    };

    let name = PluginName::try_optional(input.name.as_deref())?.map(PluginName::into_inner);

    let sync_mode = match input.sync_mode {
        Some(parsed) => {
            if is_paperless && parsed == SyncMode::Auto {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "Paperless servers operate on-demand (`manual`) only.",
                ));
            }
            Some(parsed)
        }
        None if plugin_id.is_none() => Some(SyncMode::Manual),
        None => None,
    };

    let mode = if plugin_id.is_some() {
        "edit"
    } else {
        "create"
    };
    let audit_host = host.clone();
    let audit_base_url = base_url.clone();

    let draft = PluginDraft {
        plugin_id,
        kind: effective_kind,
        name,
        base_url,
        host,
        username,
        sync_mode,
        enabled: input.enabled,
        ..Default::default()
    };

    let (token, expires_at) = draft.mint(&deps.connections, auth.caller.user_id()).await?;
    insert_audit_event(
        &deps.connections,
        &auth.caller.with_reason("Create plugin setup link"),
        &AuditEvent {
            owner_user_id: Some(auth.caller.user_id()),
            owner_role: auth.db_role.as_str(),
            plugin_id,
            action: PluginAuditAction::PluginDraftCreated,
            actor: PluginAuditActor::McpClient(auth.caller.actor()),
            auth_key_id: auth.caller.credential_id(),
            session_jti: None,
            enc_key_id: None,
            details: json!({
                "mode": mode,
                "kind": effective_kind.map(PluginKind::as_str),
                "host": audit_host,
                "base_url": audit_base_url,
            }),
        },
    )
    .await;

    let base = &deps.options.public_base_url;
    let secret_label = if is_paperless {
        "API token"
    } else {
        "password"
    };
    json_success(&ManagePluginSetupLinkOutput {
        action: input.action.as_str(),
        url: format!("{base}/?draft={token}"),
        expires_at,
        mode,
        instructions: format!(
            "Share this link with the user. It expires in 15 minutes, is single-use, and is bound to their account. They will sign in with their Passkey, review the pre-filled settings, and enter their {secret_label} directly in the browser."
        ),
    })
}

/// A sync creates documents, and files if the plugin saves them.
fn require_sync_scopes(auth: &AuthUser, files: bool) -> Result<(), ServiceError> {
    let mut required = vec![
        AuthScope::SourcesRead,
        AuthScope::SourcesWrite,
        AuthScope::ContextRead,
        AuthScope::ContextWrite,
    ];
    if files {
        required.extend([AuthScope::VaultRead, AuthScope::VaultWrite]);
    }
    require_scopes(auth, &required)
}

async fn manage_plugin_sync(
    deps: &ToolDeps,
    enabled: &PluginsHandle,
    auth: &AuthUser,
    input: ManagePluginInput,
) -> Result<CallToolResult, ServiceError> {
    if input.kind.is_some()
        || input.name.is_some()
        || input.host_or_url.is_some()
        || input.username.is_some()
        || input.sync_mode.is_some()
        || input.enabled.is_some()
        || input.external_key.is_some()
    {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`action: \"sync\"` only accepts `plugin_id`.",
        ));
    }
    let raw_id = input.plugin_id.as_deref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "`plugin_id` is required for `action: \"sync\"`.",
        )
    })?;
    let plugin_id = parse_uuid(raw_id, "plugin_id")?;

    let src = get_user_plugin(&deps.connections, &auth.caller, plugin_id)
        .await?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Plugin not found in your account.")
        })?;

    if src.kind == PluginKind::Paperless {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "Plugin '{}' is a Paperless server and operates on-demand. Use `search_plugin_items`, `get_plugin_item`, and `import_plugin_items` instead.",
                src.name
            ),
        ));
    }

    if src.settings.sync_mode == SyncMode::Manual {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "Plugin '{}' is configured for on-demand (manual) mode and does not bulk-sync. Use `search_plugin_items`, `get_plugin_item`, and `import_plugin_items` (or switch to `auto` via `manage_plugin(action: \"update\", sync_mode: \"auto\")`).",
                src.name
            ),
        ));
    }

    let files = enabled.sync.sync_adds_files(src.kind, &src.settings);
    require_sync_scopes(auth, files)?;
    enabled.sync.check_may_sync(auth, files).await?;
    let outcome = enabled
        .sync
        .sync_plugin_record_with_audit(
            &src,
            SyncAuditContext {
                actor: PluginAuditActor::McpClient(auth.caller.actor()),
                auth_key_id: auth.caller.credential_id(),
                session_jti: None,
            },
        )
        .await
        .map_err(|err| {
            tracing::warn!(
                plugin_id = %src.id,
                owner_role = %auth.db_role,
                error = %format!("{err:#}"),
                "MCP manage_plugin(sync) failed"
            );
            ServiceError::tool(
                ErrorCode::InternalError,
                format!(
                    "Sync failed for {:?}. Check /?tab=plugins for error details.",
                    src.name
                ),
            )
        })?;

    json_success(&ManagePluginSyncOutput {
        action: input.action.as_str(),
        plugin_id: outcome.plugin_id,
        plugin_name: outcome.plugin_name,
        target_space: outcome.owner_role.into_inner(),
        fetched_messages: outcome.fetched_messages,
        imported_documents: outcome.imported_documents,
        attached_files: outcome.attached_files,
        skipped_filtered: outcome.skipped_filtered,
        skipped_oversized: outcome.skipped_oversized,
    })
}

async fn manage_plugin_test(
    deps: &ToolDeps,
    enabled: &PluginsHandle,
    auth: &AuthUser,
    input: ManagePluginInput,
) -> Result<CallToolResult, ServiceError> {
    reject_if(
        input.kind.is_some()
            || input.name.is_some()
            || input.host_or_url.is_some()
            || input.username.is_some()
            || input.sync_mode.is_some()
            || input.enabled.is_some()
            || input.external_key.is_some(),
        "`action: \"test\"` only accepts `plugin_id`.",
    )?;
    let raw_id = require_field(
        input.plugin_id,
        "`plugin_id` is required for `action: \"test\"`.",
    )?;
    let plugin_id = parse_uuid(&raw_id, "plugin_id")?;
    get_user_plugin(&deps.connections, &auth.caller, plugin_id)
        .await?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Plugin not found in your account.")
        })?;
    let audit = PluginAuditMeta {
        actor: PluginAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
        enc_key_id: None,
    };
    let tested = enabled
        .sync
        .test_plugin(auth, plugin_id, audit)
        .await
        // The answer of the other server does not belong in a chat.
        .map_err(|TestFailure { error, short }| {
            tracing::warn!(%plugin_id, error = %format!("{error:#}"), "testing a plugin failed");
            ServiceError::BadGateway(short.to_owned())
        })?;
    json_success(&ManagePluginTestOutput {
        action: input.action.as_str(),
        plugin_id,
        folders: tested.folders,
        document_count: tested.document_count,
    })
}

async fn manage_plugin_update(
    deps: &ToolDeps,
    enabled: &PluginsHandle,
    auth: &AuthUser,
    input: ManagePluginInput,
) -> Result<CallToolResult, ServiceError> {
    if input.kind.is_some()
        || input.host_or_url.is_some()
        || input.username.is_some()
        || input.external_key.is_some()
    {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`action: \"update\"` only accepts `plugin_id`, `name`, `sync_mode`, and `enabled`.",
        ));
    }
    let raw_id = input.plugin_id.as_deref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "`plugin_id` is required for `action: \"update\"`.",
        )
    })?;
    let plugin_id = parse_uuid(raw_id, "plugin_id")?;

    let parsed_name = input.name.map(PluginName::try_new).transpose()?;
    let parsed_sync_mode = input.sync_mode;
    if parsed_name.is_none() && parsed_sync_mode.is_none() && input.enabled.is_none() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Provide at least one of `name`, `sync_mode`, or `enabled` for `action: \"update\"`.",
        ));
    }

    let src = get_user_plugin(&deps.connections, &auth.caller, plugin_id)
        .await?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Plugin not found in your account.")
        })?;

    if src.kind == PluginKind::Paperless && parsed_sync_mode == Some(SyncMode::Auto) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Paperless servers operate on-demand (`manual`) only and do not support `sync_mode: \"auto\"`.",
        ));
    }

    let new_name = parsed_name.unwrap_or_else(|| src.name.clone());
    let mut new_settings = src.settings.clone();
    if let Some(mode) = parsed_sync_mode {
        new_settings.set_sync_mode(mode);
    }
    let new_enabled = input.enabled.unwrap_or(src.enabled);
    let starts_sync = parsed_sync_mode == Some(SyncMode::Auto) || input.enabled == Some(true);
    if starts_sync && new_enabled && new_settings.sync_mode == SyncMode::Auto {
        let files = enabled.sync.sync_adds_files(src.kind, &new_settings);
        require_sync_scopes(auth, files)?;
        enabled.sync.check_may_sync(auth, files).await?;
    }

    let login = LoginChange::Keep {
        // `plugin_username` logs the cause.
        account: enabled.sync.plugin_username(&src).map_err(|_logged| {
            ServiceError::tool(
                ErrorCode::InternalError,
                "Unable to unlock saved mailbox credentials; re-enter them in /?tab=plugins.",
            )
        })?,
    };

    let key_id = enabled.sync.key_id();
    let audit_meta = PluginAuditMeta {
        actor: PluginAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
        enc_key_id: key_id.as_deref(),
    };

    let (updated, _) = enabled
        .sync
        .update_plugin(
            auth,
            plugin_id,
            PluginChange {
                name: new_name,
                kind: src.kind,
                settings: new_settings,
                login,
                enabled: new_enabled,
            },
            parsed_sync_mode.is_none(),
            audit_meta,
        )
        .await
        .map_err(|err| match err {
            ServiceError::NotFound(_) => {
                ServiceError::tool(ErrorCode::NotFound, "Plugin not found in your account.")
            }
            other => other,
        })?;

    json_success(&ManagePluginUpdateOutput {
        action: input.action.as_str(),
        plugin_id: updated.id,
        kind: updated.kind,
        name: updated.name,
        sync_mode: updated.settings.sync_mode,
        enabled: updated.enabled,
    })
}

async fn manage_plugin_triage(
    enabled: &PluginsHandle,
    auth: &AuthUser,
    input: ManagePluginInput,
) -> Result<CallToolResult, ServiceError> {
    let action = input.action;
    if input.kind.is_some()
        || input.name.is_some()
        || input.host_or_url.is_some()
        || input.username.is_some()
        || input.sync_mode.is_some()
        || input.enabled.is_some()
    {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "`action: \"{}\"` only accepts `plugin_id` and `external_key`.",
                action.as_str()
            ),
        ));
    }
    let raw_id = input.plugin_id.as_deref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "`plugin_id` is required for `action: \"{}\"`.",
                action.as_str()
            ),
        )
    })?;
    let plugin_id = parse_uuid(raw_id, "plugin_id")?;
    let external_key = input
        .external_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ServiceError::tool(
                ErrorCode::InvalidInput,
                format!(
                    "`external_key` is required for `action: \"{}\"`.",
                    action.as_str()
                ),
            )
        })?;

    let audit_meta = PluginAuditMeta {
        actor: PluginAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
        enc_key_id: None,
    };

    let (external_key, status) = enabled
        .sync
        .set_dismissed(
            auth,
            plugin_id,
            None,
            &Named::Key(external_key.to_owned()),
            action == ManagePluginAction::Dismiss,
            audit_meta,
        )
        .await?;

    json_success(&ManagePluginTriageOutput {
        action: action.as_str(),
        plugin_id,
        external_key,
        import_status: status,
    })
}
