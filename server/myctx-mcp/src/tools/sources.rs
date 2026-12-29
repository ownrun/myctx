use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_records::imports::ImportLink;
use myctx_sources::store::{
    AuditEvent, CredentialUpdate, SourceAuditAction, SourceAuditActor, SourceAuditMeta,
    SourceChange, SourceConfig, SourceKind, SyncMode, TriageTarget, get_user_source,
    insert_audit_event, validate_paperless_doc_id,
};
use myctx_sources::sync::{
    ConnectionTest, ImportOptions, ThreadMessages, sanitize_feed_source_error,
    sanitize_paperless_feed_error,
};
use myctx_sources::{
    EmailFeedHit, EmailFeedRequest, EmailImportStatus, EmailThreadMember, ImapMessageFetchRef,
    ImapSearchRequest, ImportEmailRequest, ImportEmailThreadRequest, ImportPaperlessRequest,
    SourceDraft, SourcesHandle, SyncAuditContext, service_error, validate_and_normalize_base_url,
};
use myctx_types::{
    AuditReason, AuthScope, DocumentTitle, ImapFolder, MAX_QUERY_CHARS, RecordPrefix, SourceName,
    SpaceName, Tag,
};
use rmcp::model::CallToolResult;
use serde_json::json;

use super::{ToolDeps, json_success, reject_if, require_field, require_scopes};
use crate::schema::records::read::MAX_GET_BODY_CHARS;
use crate::schema::sources::{
    EmailAttachmentSummary, EmailSearchThreadMember, GetSourceDocumentInput,
    GetSourceDocumentOutput, ImportSourceDocumentInput, ImportSourceDocumentOutput,
    ManageSourceAction, ManageSourceInput, ManageSourceSetupLinkOutput, ManageSourceSyncOutput,
    ManageSourceTestOutput, ManageSourceTriageOutput, ManageSourceUpdateOutput, SearchSourceStatus,
    SearchSourcesInput, SearchSourcesOutput, SourceSearchHit, parse_opt_imap_date_filter,
    validate_imap_search_term,
};
use crate::schema::{parse_opt_uuid, parse_uuid};

fn require_sources(deps: &ToolDeps) -> Result<&SourcesHandle, ServiceError> {
    deps.sources.as_ref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "Data sources are not enabled on this server.",
        )
    })
}

fn map_thread_member(m: EmailThreadMember) -> EmailSearchThreadMember {
    EmailSearchThreadMember {
        uid: m.uid,
        uidvalidity: m.uidvalidity,
        folder: m.folder,
        from: m.from,
        subject: m.subject,
        date: m.date,
        has_attachments: m.has_attachments,
        external_key: m.external_key,
        import_status: m.import_status,
        existing_document_id: m.existing_document_id,
        existing_space: m.existing_space.map(SpaceName::into_inner),
        matched: m.matched,
    }
}

fn map_feed_hit(h: EmailFeedHit) -> SourceSearchHit {
    let date = h.date;
    match h.kind {
        SourceKind::Imap => SourceSearchHit {
            source_id: h.source_id,
            source_name: h.source_name,
            kind: SourceKind::Imap,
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
            thread_messages: h
                .thread_messages
                .into_iter()
                .map(map_thread_member)
                .collect(),
            paperless_document_id: None,
            title: None,
            correspondent: None,
            document_type: None,
            paperless_tags: None,
            original_file_name: None,
            external_uri: None,
            archive_serial_number: None,
        },
        SourceKind::Paperless => SourceSearchHit {
            source_id: h.source_id,
            source_name: h.source_name,
            kind: SourceKind::Paperless,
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
            paperless_document_id: h.doc_id.map(myctx_types::PaperlessDocId::get),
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

pub async fn search_sources(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchSourcesInput,
) -> Result<CallToolResult, ServiceError> {
    let enabled = require_sources(deps)?;
    require_scopes(auth, &[AuthScope::SourcesRead])?;
    let source_id = parse_opt_uuid(input.source_id.as_deref(), "source_id")?;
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
        .and_then(myctx_types::SourceStatusFilter::into_status);
    let limit = input.limit.unwrap_or(15);
    if !(1..=30).contains(&limit) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`limit` must be between 1 and 30.",
        ));
    }

    let has_imap_only_filters =
        folder.is_some() || from.is_some() || since.is_some() || before.is_some();
    if has_imap_only_filters && kind == Some(SourceKind::Paperless) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`folder`, `from`, `since`, and `before` are only valid for IMAP sources.",
        ));
    }

    if let Some(sid) = source_id {
        let src = get_user_source(&deps.connections, &auth.caller, sid)
            .await?
            .ok_or_else(|| {
                ServiceError::tool(ErrorCode::NotFound, "Source not found in your account.")
            })?;

        if has_imap_only_filters && src.kind == SourceKind::Paperless {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "`folder`, `from`, `since`, and `before` are only valid for IMAP sources.",
            ));
        }

        if kind.is_some_and(|k| k != src.kind) {
            return json_success(&SearchSourcesOutput {
                source_id: Some(src.id),
                source_name: Some(src.name),
                folder: None,
                uidvalidity: None,
                total_matches: Some(0),
                returned: 0,
                has_more: false,
                next_before_uid: None,
                sources: Vec::new(),
                documents: Vec::new(),
            });
        }

        if src.kind == SourceKind::Imap {
            let req = ImapSearchRequest {
                folder,
                query,
                from,
                subject: None,
                since,
                before,
                before_uid: input.before_uid,
                unseen_only: false,
                limit: limit as usize,
            };
            let outcome = enabled.sync.search_source_emails(auth, sid, &req).await?;
            let pre_filter_hit_count = outcome.messages.len();
            let pre_filter_new_count = outcome
                .messages
                .iter()
                .filter(|h| h.import_status == EmailImportStatus::New)
                .count();

            let documents: Vec<SourceSearchHit> = outcome
                .messages
                .into_iter()
                .filter(|h| status_filter.is_none_or(|st| h.import_status == st))
                .map(|h| SourceSearchHit {
                    source_id: outcome.source_id,
                    source_name: outcome.source_name.clone(),
                    kind: SourceKind::Imap,
                    external_key: h.external_key,
                    import_status: h.import_status,
                    existing_document_id: h.existing_document_id,
                    existing_space: h.existing_space.map(SpaceName::into_inner),
                    date: h.date,
                    folder: Some(outcome.folder.clone()),
                    uidvalidity: outcome.uidvalidity,
                    uid: Some(h.uid),
                    from: Some(h.from),
                    subject: Some(h.subject),
                    message_id: h.message_id,
                    size_bytes: Some(h.size_bytes),
                    unseen: Some(h.unseen),
                    has_attachments: Some(h.has_attachments),
                    thread_id: h.thread_id,
                    thread_count: Some(h.thread_count),
                    thread_participants: h.thread_participants,
                    thread_messages: h
                        .thread_messages
                        .into_iter()
                        .map(map_thread_member)
                        .collect(),
                    paperless_document_id: None,
                    title: None,
                    correspondent: None,
                    document_type: None,
                    paperless_tags: None,
                    original_file_name: None,
                    external_uri: None,
                    archive_serial_number: None,
                })
                .collect();
            let returned = documents.len();
            let sources = vec![SearchSourceStatus {
                source_id: outcome.source_id,
                source_name: outcome.source_name.clone(),
                kind: SourceKind::Imap,
                folder: Some(outcome.folder.clone()),
                uidvalidity: outcome.uidvalidity,
                ok: true,
                error: None,
                hit_count: pre_filter_hit_count,
                new_count: pre_filter_new_count,
            }];

            return json_success(&SearchSourcesOutput {
                source_id: Some(outcome.source_id),
                source_name: Some(outcome.source_name),
                folder: Some(outcome.folder),
                uidvalidity: outcome.uidvalidity,
                total_matches: Some(outcome.total_matches),
                returned,
                has_more: outcome.next_before_uid.is_some(),
                next_before_uid: outcome.next_before_uid,
                sources,
                documents,
            });
        }
    }

    reject_if(
        input.before_uid.is_some(),
        "`before_uid` is only valid with the `source_id` of a mailbox.",
    )?;
    let effective_kind = if has_imap_only_filters {
        Some(SourceKind::Imap)
    } else {
        kind
    };
    let feed_req = EmailFeedRequest {
        source_id,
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

    let outcome = enabled.sync.fetch_sources_feed(auth, &feed_req).await?;
    let sources: Vec<SearchSourceStatus> = outcome
        .sources
        .into_iter()
        .map(|s| SearchSourceStatus {
            source_id: s.source_id,
            source_name: s.source_name,
            kind: s.kind,
            folder: s.folder,
            uidvalidity: s.uidvalidity,
            ok: s.ok,
            error: s.error,
            hit_count: s.hit_count,
            new_count: s.new_count,
        })
        .collect();
    let documents: Vec<SourceSearchHit> = outcome
        .messages
        .into_iter()
        .filter(|h| status_filter.is_none_or(|st| h.import_status == st))
        .map(map_feed_hit)
        .collect();
    let returned = documents.len();

    json_success(&SearchSourcesOutput {
        source_id,
        source_name: None,
        folder: None,
        uidvalidity: None,
        total_matches: None,
        returned,
        has_more: outcome.has_more,
        next_before_uid: None,
        sources,
        documents,
    })
}

pub async fn get_source_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetSourceDocumentInput,
) -> Result<CallToolResult, ServiceError> {
    let enabled = require_sources(deps)?;
    require_scopes(auth, &[AuthScope::SourcesRead])?;
    let source_id = parse_uuid(&input.source_id, "source_id")?;
    let max_body_chars = input.max_body_chars.unwrap_or(8_000);
    if !(100..=MAX_GET_BODY_CHARS).contains(&max_body_chars) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("`max_body_chars` must be between 100 and {MAX_GET_BODY_CHARS}."),
        ));
    }

    let src = get_user_source(&deps.connections, &auth.caller, source_id)
        .await?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Source not found in your account.")
        })?;

    match src.kind {
        SourceKind::Imap => {
            if input.paperless_document_id.is_some() {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`paperless_document_id` is only valid for Paperless sources; pass `folder`, `uid`, and `uidvalidity` for IMAP.",
                ));
            }
            let raw_folder = input.folder.as_deref().ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`folder` is required for IMAP sources.",
                )
            })?;
            let uid = input.uid.ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`uid` is required for IMAP sources.",
                )
            })?;
            let uidvalidity = input.uidvalidity.ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`uidvalidity` is required for IMAP sources.",
                )
            })?;
            let message = ImapMessageFetchRef::try_new(raw_folder, uid, uidvalidity)?;

            let outcome = enabled
                .sync
                .get_source_email(auth, source_id, &message, max_body_chars as usize)
                .await?;

            let attachments = outcome
                .attachments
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

            json_success(&GetSourceDocumentOutput {
                source_id: outcome.source_id,
                source_name: outcome.source_name,
                kind: SourceKind::Imap,
                external_key: outcome.external_key,
                body: outcome.body,
                body_total_chars: outcome.body_total_chars,
                body_truncated: outcome.body_truncated,
                import_status: outcome.import_status,
                existing_document_id: outcome.existing_document_id,
                existing_space: outcome.existing_space.map(SpaceName::into_inner),
                folder: Some(outcome.folder),
                uid: Some(outcome.uid),
                uidvalidity: Some(outcome.uidvalidity),
                from: Some(outcome.from),
                to: outcome.to,
                subject: Some(outcome.subject),
                date: outcome.date,
                message_id: outcome.message_id,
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
        SourceKind::Paperless => {
            if input.folder.is_some() || input.uid.is_some() || input.uidvalidity.is_some() {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`folder`, `uid`, and `uidvalidity` are only valid for IMAP sources; pass `paperless_document_id` for Paperless.",
                ));
            }
            let doc_id = input.paperless_document_id.ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`paperless_document_id` is required for Paperless sources.",
                )
            })?;
            let doc_id = validate_paperless_doc_id(doc_id)?;

            let outcome = enabled
                .sync
                .preview_paperless_document(auth, source_id, doc_id, max_body_chars as usize)
                .await?;

            json_success(&GetSourceDocumentOutput {
                source_id: outcome.source_id,
                source_name: outcome.source_name,
                kind: SourceKind::Paperless,
                external_key: outcome.external_key,
                body: outcome.content,
                body_total_chars: outcome.content_total_chars,
                body_truncated: outcome.content_truncated,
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
                paperless_document_id: Some(outcome.doc_id.get()),
                title: Some(outcome.title),
                correspondent: outcome.correspondent,
                document_type: outcome.document_type,
                tags: Some(outcome.tags),
                created: outcome.created,
                archive_serial_number: outcome.archive_serial_number,
                original_file_name: outcome.original_file_name,
                external_uri: Some(outcome.external_uri),
                default_save_pdf: Some(outcome.default_save_pdf),
            })
        }
    }
}

pub async fn import_source_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ImportSourceDocumentInput,
) -> Result<CallToolResult, ServiceError> {
    let enabled = require_sources(deps)?;
    require_scopes(
        auth,
        &[
            AuthScope::SourcesRead,
            AuthScope::SourcesWrite,
            AuthScope::ContextRead,
            AuthScope::ContextWrite,
        ],
    )?;
    let source_id = parse_uuid(&input.source_id, "source_id")?;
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

    let src = get_user_source(&deps.connections, &auth.caller, source_id)
        .await?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Source not found in your account.")
        })?;

    let audit_ctx = SyncAuditContext {
        actor: SourceAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
    };

    reject_if(
        input.attachment_indices.is_some()
            && (src.kind != SourceKind::Imap
                || input.thread_messages.is_some()
                || input.save_attachments == Some(false)),
        "`attachment_indices` is only valid for one email, and not with `save_attachments: false`.",
    )?;
    match src.kind {
        SourceKind::Imap => {
            if input.paperless_document_id.is_some() {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`paperless_document_id` is only valid for Paperless sources.",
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
                let messages = ThreadMessages::from_refs(refs)?;
                let outcome = enabled
                    .sync
                    .import_source_email_thread_with_audit(
                        auth,
                        ImportEmailThreadRequest {
                            source_id,
                            messages,
                            options,
                            save_attachments: input.save_attachments,
                        },
                        audit_ctx,
                    )
                    .await?;

                json_success(&ImportSourceDocumentOutput {
                    kind: SourceKind::Imap,
                    outcome: outcome.outcome,
                    id: outcome.document_id,
                    space: outcome.space.into_inner(),
                    title: outcome.title,
                    external_key: outcome.external_key,
                    external_uri: None,
                    pdf_saved: None,
                    file_ids: outcome.file_ids,
                    attachments_not_allowed: outcome.attachments_not_allowed,
                    link_added: outcome.link_added,
                    messages_imported: Some(outcome.messages_imported),
                })
            } else {
                let raw_folder = input.folder.as_deref().ok_or_else(|| {
                    ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "Provide `folder`, `uid`, and `uidvalidity` (or `thread_messages`) for IMAP sources.",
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
                let message = ImapMessageFetchRef::try_new(raw_folder, uid, uidvalidity)?;

                let outcome = enabled
                    .sync
                    .import_source_email_with_audit(
                        auth,
                        ImportEmailRequest {
                            source_id,
                            message,
                            options,
                            save_attachments: input.save_attachments,
                            attachment_indices: input.attachment_indices,
                        },
                        audit_ctx,
                    )
                    .await?;

                json_success(&ImportSourceDocumentOutput {
                    kind: SourceKind::Imap,
                    outcome: outcome.outcome,
                    id: outcome.document_id,
                    space: outcome.space.into_inner(),
                    title: outcome.title,
                    external_key: outcome.external_key,
                    external_uri: None,
                    pdf_saved: None,
                    file_ids: outcome.file_ids,
                    attachments_not_allowed: outcome.attachments_not_allowed,
                    link_added: outcome.link_added,
                    messages_imported: None,
                })
            }
        }
        SourceKind::Paperless => {
            if input.folder.is_some()
                || input.uid.is_some()
                || input.uidvalidity.is_some()
                || input.thread_messages.is_some()
            {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`folder`, `uid`, `uidvalidity`, and `thread_messages` are only valid for IMAP sources; pass `paperless_document_id` for Paperless.",
                ));
            }
            let doc_id = input.paperless_document_id.ok_or_else(|| {
                ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`paperless_document_id` is required for Paperless sources.",
                )
            })?;
            let doc_id = validate_paperless_doc_id(doc_id)?;

            let outcome = enabled
                .sync
                .import_paperless_document(
                    auth,
                    ImportPaperlessRequest {
                        source_id,
                        doc_id,
                        options,
                        save_pdf: input.save_attachments,
                    },
                    audit_ctx,
                )
                .await?;

            json_success(&ImportSourceDocumentOutput {
                kind: SourceKind::Paperless,
                outcome: outcome.outcome,
                id: outcome.document_id,
                space: outcome.space.into_inner(),
                title: outcome.title,
                external_key: outcome.external_key,
                external_uri: Some(outcome.external_uri),
                pdf_saved: Some(outcome.pdf_saved),
                file_ids: outcome.file_ids,
                attachments_not_allowed: outcome.attachments_not_allowed,
                link_added: outcome.link_added,
                messages_imported: None,
            })
        }
    }
}

pub async fn manage_source(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageSourceInput,
) -> Result<CallToolResult, ServiceError> {
    let enabled = require_sources(deps)?;
    require_scopes(auth, &[AuthScope::SourcesRead, AuthScope::SourcesWrite])?;

    match input.action {
        ManageSourceAction::SetupLink => manage_source_setup_link(deps, enabled, auth, input).await,
        ManageSourceAction::Sync => manage_source_sync(deps, enabled, auth, input).await,
        ManageSourceAction::Test => manage_source_test(deps, enabled, auth, input).await,
        ManageSourceAction::Update => manage_source_update(deps, enabled, auth, input).await,
        ManageSourceAction::Dismiss | ManageSourceAction::Undismiss => {
            manage_source_triage(enabled, auth, input).await
        }
    }
}

async fn manage_source_setup_link(
    deps: &ToolDeps,
    _enabled: &SourcesHandle,
    auth: &AuthUser,
    input: ManageSourceInput,
) -> Result<CallToolResult, ServiceError> {
    if input.external_key.is_some() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`external_key` is only valid for `dismiss` or `undismiss`.",
        ));
    }
    let source_id = parse_opt_uuid(input.source_id.as_deref(), "source_id")?;
    let existing = if let Some(id) = source_id {
        let owned = get_user_source(&deps.connections, &auth.caller, id).await?;
        match owned {
            Some(src) => Some(src),
            None => {
                return Err(ServiceError::tool(
                    ErrorCode::NotFound,
                    "Source not found in your account.",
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
    // swap an existing source's connector kind or endpoint.
    if source_id.is_some() && (explicit_kind.is_some() || raw_host_or_url.is_some()) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Edit setup links cannot modify `kind` or `host_or_url`; ask the user to edit endpoints directly in /?tab=sources.",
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
            Some(SourceKind::Paperless)
        }
        _ => None,
    };

    let (host, base_url) = match (effective_kind, raw_host_or_url) {
        (Some(SourceKind::Paperless), Some(ep)) => (
            None,
            Some(validate_and_normalize_base_url(ep).map_err(service_error)?),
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

    let is_paperless = effective_kind == Some(SourceKind::Paperless)
        || existing
            .as_ref()
            .is_some_and(|s| s.kind == SourceKind::Paperless);

    let username = match input.username {
        Some(raw) if !raw.trim().is_empty() => {
            if is_paperless {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`username` is only valid for IMAP sources.",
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

    let name = SourceName::try_optional(input.name.as_deref())?.map(SourceName::into_inner);

    let sync_mode = match input.sync_mode {
        Some(parsed) => {
            if is_paperless && parsed == SyncMode::Auto {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "Paperless-ngx connectors operate on-demand (`manual`) only.",
                ));
            }
            Some(parsed)
        }
        None if source_id.is_none() => Some(SyncMode::Manual),
        None => None,
    };

    let mode = if source_id.is_some() {
        "edit"
    } else {
        "create"
    };
    let audit_host = host.clone();
    let audit_base_url = base_url.clone();

    let draft = SourceDraft {
        source_id,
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
        &auth.caller.with_reason("Create source setup link"),
        &AuditEvent {
            owner_user_id: Some(auth.caller.user_id()),
            owner_role: auth.db_role.as_str(),
            source_id,
            action: SourceAuditAction::SourceDraftCreated,
            actor: SourceAuditActor::McpClient(auth.caller.actor()),
            auth_key_id: auth.caller.credential_id(),
            session_jti: None,
            enc_key_id: None,
            details: json!({
                "mode": mode,
                "kind": effective_kind.map(SourceKind::as_str),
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
    json_success(&ManageSourceSetupLinkOutput {
        action: input.action.as_str(),
        url: format!("{base}/?draft={token}"),
        expires_at,
        mode,
        instructions: format!(
            "Share this link with the user. It expires in 15 minutes, is single-use, and is bound to their account. They will sign in with their Passkey, review the pre-filled settings, and enter their {secret_label} directly in the browser."
        ),
    })
}

/// A sync creates documents, and files if the source saves attachments.
fn require_sync_scopes(auth: &AuthUser, config: &SourceConfig) -> Result<(), ServiceError> {
    let mut required = vec![
        AuthScope::SourcesRead,
        AuthScope::SourcesWrite,
        AuthScope::ContextRead,
        AuthScope::ContextWrite,
    ];
    if matches!(config, SourceConfig::Imap(imap) if imap.save_attachments) {
        required.extend([AuthScope::VaultRead, AuthScope::VaultWrite]);
    }
    require_scopes(auth, &required)
}

async fn manage_source_sync(
    deps: &ToolDeps,
    enabled: &SourcesHandle,
    auth: &AuthUser,
    input: ManageSourceInput,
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
            "`action: \"sync\"` only accepts `source_id`.",
        ));
    }
    let raw_id = input.source_id.as_deref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "`source_id` is required for `action: \"sync\"`.",
        )
    })?;
    let source_id = parse_uuid(raw_id, "source_id")?;

    let src = get_user_source(&deps.connections, &auth.caller, source_id)
        .await?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Source not found in your account.")
        })?;

    if src.kind == SourceKind::Paperless {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "Source '{}' is a Paperless-ngx connector and operates on-demand. Use `search_sources`, `get_source_document`, and `import_source_document` instead.",
                src.name
            ),
        ));
    }

    if src.config.sync_mode() == SyncMode::Manual {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "Source '{}' is configured for on-demand (manual) mode and does not bulk-sync. Use `search_sources`, `get_source_document`, and `import_source_document` (or switch to `auto` via `manage_source(action: \"update\", sync_mode: \"auto\")`).",
                src.name
            ),
        ));
    }

    require_sync_scopes(auth, &src.config)?;
    enabled.sync.check_may_sync(auth, &src.config).await?;
    let outcome = enabled
        .sync
        .sync_source_record_with_audit(
            &src,
            SyncAuditContext {
                actor: SourceAuditActor::McpClient(auth.caller.actor()),
                auth_key_id: auth.caller.credential_id(),
                session_jti: None,
            },
        )
        .await
        .map_err(|err| {
            tracing::warn!(
                source_id = %src.id,
                owner_role = %auth.db_role,
                error = %format!("{err:#}"),
                "MCP manage_source(sync) failed"
            );
            ServiceError::tool(
                ErrorCode::InternalError,
                format!(
                    "Sync failed for {:?}. Check /?tab=sources for error details.",
                    src.name
                ),
            )
        })?;

    json_success(&ManageSourceSyncOutput {
        action: input.action.as_str(),
        source_id: outcome.source_id,
        source_name: outcome.source_name,
        target_space: outcome.owner_role.into_inner(),
        fetched_messages: outcome.fetched_messages,
        imported_documents: outcome.imported_documents,
        attached_files: outcome.attached_files,
        skipped_filtered: outcome.skipped_filtered,
        skipped_oversized: outcome.skipped_oversized,
    })
}

async fn manage_source_test(
    deps: &ToolDeps,
    enabled: &SourcesHandle,
    auth: &AuthUser,
    input: ManageSourceInput,
) -> Result<CallToolResult, ServiceError> {
    reject_if(
        input.kind.is_some()
            || input.name.is_some()
            || input.host_or_url.is_some()
            || input.username.is_some()
            || input.sync_mode.is_some()
            || input.enabled.is_some()
            || input.external_key.is_some(),
        "`action: \"test\"` only accepts `source_id`.",
    )?;
    let raw_id = require_field(
        input.source_id,
        "`source_id` is required for `action: \"test\"`.",
    )?;
    let source_id = parse_uuid(&raw_id, "source_id")?;
    let source = get_user_source(&deps.connections, &auth.caller, source_id)
        .await?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Source not found in your account.")
        })?;
    let audit = SourceAuditMeta {
        actor: SourceAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
        enc_key_id: None,
    };
    let tested = enabled
        .sync
        .test_source(auth, source_id, audit)
        .await
        // The answer of the other server does not belong in a chat.
        .map_err(|err| {
            tracing::warn!(%source_id, error = %format!("{err:#}"), "testing a source failed");
            ServiceError::BadGateway(match source.kind {
                SourceKind::Imap => sanitize_feed_source_error(&err),
                SourceKind::Paperless => sanitize_paperless_feed_error(&err),
            })
        })?;
    let (folders, document_count) = match tested {
        ConnectionTest::Imap(folders) => (Some(folders), None),
        ConnectionTest::Paperless(found) => (None, Some(found.document_count)),
    };
    json_success(&ManageSourceTestOutput {
        action: input.action.as_str(),
        source_id,
        folders,
        document_count,
    })
}

async fn manage_source_update(
    deps: &ToolDeps,
    enabled: &SourcesHandle,
    auth: &AuthUser,
    input: ManageSourceInput,
) -> Result<CallToolResult, ServiceError> {
    if input.kind.is_some()
        || input.host_or_url.is_some()
        || input.username.is_some()
        || input.external_key.is_some()
    {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`action: \"update\"` only accepts `source_id`, `name`, `sync_mode`, and `enabled`.",
        ));
    }
    let raw_id = input.source_id.as_deref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            "`source_id` is required for `action: \"update\"`.",
        )
    })?;
    let source_id = parse_uuid(raw_id, "source_id")?;

    let parsed_name = input.name.map(SourceName::try_new).transpose()?;
    let parsed_sync_mode = input.sync_mode;
    if parsed_name.is_none() && parsed_sync_mode.is_none() && input.enabled.is_none() {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Provide at least one of `name`, `sync_mode`, or `enabled` for `action: \"update\"`.",
        ));
    }

    let src = get_user_source(&deps.connections, &auth.caller, source_id)
        .await?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Source not found in your account.")
        })?;

    if src.kind == SourceKind::Paperless && parsed_sync_mode == Some(SyncMode::Auto) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Paperless-ngx connectors operate on-demand (`manual`) only and do not support `sync_mode: \"auto\"`.",
        ));
    }

    let new_name = parsed_name.unwrap_or_else(|| src.name.clone());
    let mut new_config = src.config.clone();
    if let Some(mode) = parsed_sync_mode {
        new_config.set_sync_mode(mode);
    }
    let new_enabled = input.enabled.unwrap_or(src.enabled);
    let starts_sync = parsed_sync_mode == Some(SyncMode::Auto) || input.enabled == Some(true);
    if starts_sync && new_enabled && new_config.sync_mode() == SyncMode::Auto {
        require_sync_scopes(auth, &new_config)?;
        enabled.sync.check_may_sync(auth, &new_config).await?;
    }

    let cred_update = match &src.config {
        SourceConfig::Imap(_) => CredentialUpdate::KeepExisting {
            // `source_username` logs the cause.
            username: enabled.sync.source_username(&src).map_err(|_logged| {
                ServiceError::tool(
                    ErrorCode::InternalError,
                    "Unable to unlock saved mailbox credentials; re-enter them in /?tab=sources.",
                )
            })?,
        },
        SourceConfig::Paperless(_) => CredentialUpdate::KeepExistingPaperless,
    };

    let key_id = enabled.sync.key_id();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
        enc_key_id: key_id.as_deref(),
    };

    let (updated, _) = enabled
        .sync
        .update_source(
            auth,
            source_id,
            SourceChange {
                name: new_name,
                config: new_config,
                credentials: cred_update,
                enabled: new_enabled,
            },
            parsed_sync_mode.is_none(),
            audit_meta,
        )
        .await
        .map_err(|err| match err {
            ServiceError::NotFound(_) => {
                ServiceError::tool(ErrorCode::NotFound, "Source not found in your account.")
            }
            other => other,
        })?;

    json_success(&ManageSourceUpdateOutput {
        action: input.action.as_str(),
        source_id: updated.id,
        kind: updated.kind,
        name: updated.name,
        sync_mode: updated.config.sync_mode(),
        enabled: updated.enabled,
    })
}

async fn manage_source_triage(
    enabled: &SourcesHandle,
    auth: &AuthUser,
    input: ManageSourceInput,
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
                "`action: \"{}\"` only accepts `source_id` and `external_key`.",
                action.as_str()
            ),
        ));
    }
    let raw_id = input.source_id.as_deref().ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "`source_id` is required for `action: \"{}\"`.",
                action.as_str()
            ),
        )
    })?;
    let source_id = parse_uuid(raw_id, "source_id")?;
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

    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::McpClient(auth.caller.actor()),
        auth_key_id: auth.caller.credential_id(),
        session_jti: None,
        enc_key_id: None,
    };

    let (external_key, status) = enabled
        .sync
        .set_dismissed(
            auth,
            source_id,
            TriageTarget::ExternalKey(external_key.to_owned()),
            action == ManageSourceAction::Dismiss,
            audit_meta,
        )
        .await?;

    json_success(&ManageSourceTriageOutput {
        action: action.as_str(),
        source_id,
        external_key,
        import_status: status,
    })
}
