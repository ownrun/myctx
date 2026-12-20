use chrono::SecondsFormat;
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::AuthUser;
use myctx_core::validated::AuthScope;
use myctx_sources::store::{
    AuditEvent, CredentialUpdate, SourceAuditAction, SourceAuditActor, SourceAuditMeta,
    SourceConfig, SourceKind, SyncMode, dismiss_triage_key_with_audit, get_user_source,
    insert_audit_event, undismiss_triage_key_with_audit, update_source_tx_with_options,
    validate_email_external_key, validate_paperless_doc_id, validate_paperless_external_key,
    validate_source_name,
};
use myctx_sources::{
    EmailFeedHit, EmailFeedRequest, EmailImportStatus, EmailThreadMember, ImapSearchRequest,
    ImportEmailRequest, ImportEmailThreadRequest, ImportPaperlessRequest, ImportThreadMessageRef,
    MAX_THREAD_IMPORT_MESSAGES, SourceDraft, SourcesHandle, SyncAuditContext,
    validate_and_normalize_base_url,
};
use rmcp::model::CallToolResult;
use serde_json::json;

use super::{ToolDeps, json_success, require_scopes};
use crate::schema::{
    EmailAttachmentSummary, EmailSearchThreadMember, GetSourceDocumentInput,
    GetSourceDocumentOutput, ImportSourceDocumentInput, ImportSourceDocumentOutput,
    MAX_GET_BODY_CHARS, MAX_LINK_NOTE_CHARS, MAX_QUERY_CHARS, MAX_TAGS_COUNT, MAX_TITLE_CHARS,
    ManageSourceAction, ManageSourceInput, ManageSourceSetupLinkOutput, ManageSourceSyncOutput,
    ManageSourceTriageOutput, ManageSourceUpdateOutput, SearchSourceStatus, SearchSourcesInput,
    SearchSourcesOutput, SourceSearchHit, normalize_link_relation, normalize_opt_space,
    normalize_tags, parse_email_status_filter, parse_opt_imap_date_filter, parse_opt_uuid,
    parse_uuid, validate_imap_folder, validate_imap_search_term, validate_reason,
};

fn require_sources(deps: &ToolDeps) -> Result<&SourcesHandle, AppError> {
    deps.sources.as_ref().ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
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
        date: m
            .date
            .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true)),
        has_attachments: m.has_attachments,
        external_key: m.external_key,
        import_status: m.import_status.as_str(),
        existing_document_id: m.existing_document_id,
        existing_space: m.existing_space,
        matched: m.matched,
    }
}

fn map_feed_hit(h: EmailFeedHit) -> SourceSearchHit {
    let date = h
        .date
        .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true));
    match h.kind {
        SourceKind::Imap => SourceSearchHit {
            source_id: h.source_id,
            source_name: h.source_name,
            kind: "imap",
            external_key: h.external_key,
            import_status: h.import_status.as_str(),
            existing_document_id: h.existing_document_id,
            existing_space: h.existing_space,
            date,
            folder: Some(h.folder),
            uidvalidity: Some(h.uidvalidity),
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
        },
        SourceKind::Paperless => SourceSearchHit {
            source_id: h.source_id,
            source_name: h.source_name,
            kind: "paperless",
            external_key: h.external_key,
            import_status: h.import_status.as_str(),
            existing_document_id: h.existing_document_id,
            existing_space: h.existing_space,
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
            paperless_document_id: h.doc_id,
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
) -> Result<CallToolResult, AppError> {
    let enabled = require_sources(deps)?;
    require_scopes(auth, &[AuthScope::SourcesRead])?;
    let source_id = parse_opt_uuid(input.source_id.as_deref(), "source_id")?;
    let kind = match input.kind.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(SourceKind::parse_user_input(raw)?),
        _ => None,
    };
    let folder = match input.folder.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_imap_folder(raw)?,
        _ => String::new(),
    };
    let query = validate_imap_search_term(input.query.as_deref(), "query", MAX_QUERY_CHARS)?;
    let from = validate_imap_search_term(input.from.as_deref(), "from", 254)?;
    let since = parse_opt_imap_date_filter(input.since.as_deref(), "since")?;
    let before = parse_opt_imap_date_filter(input.before.as_deref(), "before")?;
    if let (Some(s), Some(b)) = (since, before)
        && s >= b
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`since` must be earlier than `before`.",
        ));
    }
    let status_filter = parse_email_status_filter(input.status.as_deref())?;
    let limit = input.limit.unwrap_or(15);
    if !(1..=30).contains(&limit) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`limit` must be between 1 and 30.",
        ));
    }

    let has_imap_only_filters =
        !folder.is_empty() || from.is_some() || since.is_some() || before.is_some();
    if has_imap_only_filters && kind == Some(SourceKind::Paperless) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`folder`, `from`, `since`, and `before` are only valid for IMAP sources.",
        ));
    }

    if let Some(sid) = source_id {
        let src = get_user_source(deps.pools.main_pool(), auth.user_id, sid)
            .await?
            .ok_or_else(|| {
                AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
            })?;

        if has_imap_only_filters && src.kind == SourceKind::Paperless {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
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
                    kind: "imap",
                    external_key: h.external_key,
                    import_status: h.import_status.as_str(),
                    existing_document_id: h.existing_document_id,
                    existing_space: h.existing_space,
                    date: h
                        .date
                        .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true)),
                    folder: Some(outcome.folder.clone()),
                    uidvalidity: Some(outcome.uidvalidity),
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
                kind: "imap",
                folder: outcome.folder.clone(),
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
                uidvalidity: Some(outcome.uidvalidity),
                total_matches: Some(outcome.total_matches),
                returned,
                sources,
                documents,
            });
        }
    }

    let effective_kind = if has_imap_only_filters {
        Some(SourceKind::Imap)
    } else {
        kind
    };
    let feed_req = EmailFeedRequest {
        source_id,
        kind: effective_kind,
        folder: (!folder.is_empty()).then_some(folder),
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
            kind: s.kind.as_str(),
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
        sources,
        documents,
    })
}

pub async fn get_source_document(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetSourceDocumentInput,
) -> Result<CallToolResult, AppError> {
    let enabled = require_sources(deps)?;
    require_scopes(auth, &[AuthScope::SourcesRead])?;
    let source_id = parse_uuid(&input.source_id, "source_id")?;
    let max_body_chars = input.max_body_chars.unwrap_or(8_000);
    if !(100..=MAX_GET_BODY_CHARS).contains(&max_body_chars) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`max_body_chars` must be between 100 and {MAX_GET_BODY_CHARS}."),
        ));
    }

    let src = get_user_source(deps.pools.main_pool(), auth.user_id, source_id)
        .await?
        .ok_or_else(|| {
            AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
        })?;

    match src.kind {
        SourceKind::Imap => {
            if input.paperless_document_id.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`paperless_document_id` is only valid for Paperless sources; pass `folder`, `uid`, and `uidvalidity` for IMAP.",
                ));
            }
            let raw_folder = input.folder.as_deref().ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`folder` is required for IMAP sources.",
                )
            })?;
            let folder = validate_imap_folder(raw_folder)?;
            let uid = input.uid.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`uid` is required for IMAP sources.",
                )
            })?;
            let uidvalidity = input.uidvalidity.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`uidvalidity` is required for IMAP sources.",
                )
            })?;
            if uid == 0 {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`uid` must be >= 1.",
                ));
            }
            if uidvalidity == 0 {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`uidvalidity` must be >= 1.",
                ));
            }

            let outcome = enabled
                .sync
                .get_source_email(
                    auth,
                    source_id,
                    &folder,
                    uid,
                    uidvalidity,
                    max_body_chars as usize,
                )
                .await?;

            let attachments = outcome
                .attachments
                .into_iter()
                .map(|a| EmailAttachmentSummary {
                    filename: a.filename,
                    mime_type: a.mime_type,
                    size_bytes: a.size_bytes,
                    importable: a.importable,
                })
                .collect();

            json_success(&GetSourceDocumentOutput {
                source_id: outcome.source_id,
                source_name: outcome.source_name,
                kind: "imap",
                external_key: outcome.external_key,
                body: outcome.body,
                body_total_chars: outcome.body_total_chars,
                body_truncated: outcome.body_truncated,
                import_status: outcome.import_status.as_str(),
                existing_document_id: outcome.existing_document_id,
                existing_space: outcome.existing_space,
                folder: Some(outcome.folder),
                uid: Some(outcome.uid),
                uidvalidity: Some(outcome.uidvalidity),
                from: Some(outcome.from),
                to: outcome.to,
                subject: Some(outcome.subject),
                date: outcome
                    .date
                    .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true)),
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
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`folder`, `uid`, and `uidvalidity` are only valid for IMAP sources; pass `paperless_document_id` for Paperless.",
                ));
            }
            let doc_id = input.paperless_document_id.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`paperless_document_id` is required for Paperless sources.",
                )
            })?;
            validate_paperless_doc_id(doc_id)?;

            let outcome = enabled
                .sync
                .preview_paperless_document(auth, source_id, doc_id, max_body_chars as usize)
                .await?;

            json_success(&GetSourceDocumentOutput {
                source_id: outcome.source_id,
                source_name: outcome.source_name,
                kind: "paperless",
                external_key: outcome.external_key,
                body: outcome.content,
                body_total_chars: outcome.content_total_chars,
                body_truncated: outcome.content_truncated,
                import_status: outcome.import_status.as_str(),
                existing_document_id: outcome.existing_document_id,
                existing_space: outcome.existing_space,
                folder: None,
                uid: None,
                uidvalidity: None,
                from: None,
                to: None,
                subject: None,
                date: None,
                message_id: None,
                attachments: None,
                paperless_document_id: Some(outcome.doc_id),
                title: Some(outcome.title),
                correspondent: outcome.correspondent,
                document_type: outcome.document_type,
                tags: Some(outcome.tags),
                created: outcome
                    .created
                    .map(|ts| ts.to_rfc3339_opts(SecondsFormat::Secs, true)),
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
) -> Result<CallToolResult, AppError> {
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
    let space = normalize_opt_space(input.space.as_deref())?;
    let title = match input.title {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() || trimmed.chars().count() > MAX_TITLE_CHARS {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!("`title` must be 1..={MAX_TITLE_CHARS} non-whitespace characters."),
                ));
            }
            Some(trimmed)
        }
    };
    let tags = match input.tags.as_deref() {
        None => Vec::new(),
        Some(raw) => normalize_tags(raw, MAX_TAGS_COUNT)?,
    };
    let link_to_id = parse_opt_uuid(input.link_to_id.as_deref(), "link_to_id")?;
    let (link_relation, link_note) = if link_to_id.is_some() {
        let rel = match input.link_relation.as_deref() {
            Some(raw) if !raw.trim().is_empty() => normalize_link_relation(raw)?,
            _ => "related_to".to_string(),
        };
        let note = match input.link_note {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim().to_string();
                if trimmed.chars().count() > MAX_LINK_NOTE_CHARS {
                    return Err(AppError::tool(
                        McpErrorCode::InvalidInput,
                        format!(
                            "`link_note` exceeds maximum length of {MAX_LINK_NOTE_CHARS} characters."
                        ),
                    ));
                }
                Some(trimmed)
            }
        };
        (Some(rel), note)
    } else {
        if input.link_relation.is_some() || input.link_note.is_some() {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "`link_relation` and `link_note` are only valid when `link_to_id` is provided.",
            ));
        }
        (None, None)
    };
    let reason = validate_reason(&input.reason)?;

    let src = get_user_source(deps.pools.main_pool(), auth.user_id, source_id)
        .await?
        .ok_or_else(|| {
            AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
        })?;

    let audit_ctx = SyncAuditContext {
        actor: SourceAuditActor::McpClient(auth.actor.as_str()),
        auth_key_id: auth.credential_id.as_deref(),
        session_jti: None,
    };

    match src.kind {
        SourceKind::Imap => {
            if input.paperless_document_id.is_some() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`paperless_document_id` is only valid for Paperless sources.",
                ));
            }
            if let Some(raw_messages) = input.thread_messages {
                if input.folder.is_some() || input.uid.is_some() || input.uidvalidity.is_some() {
                    return Err(AppError::tool(
                        McpErrorCode::InvalidInput,
                        "`thread_messages` is mutually exclusive with `folder`, `uid`, and `uidvalidity`.",
                    ));
                }
                if raw_messages.is_empty() || raw_messages.len() > MAX_THREAD_IMPORT_MESSAGES {
                    return Err(AppError::tool(
                        McpErrorCode::InvalidInput,
                        format!(
                            "`thread_messages` must contain 1..={MAX_THREAD_IMPORT_MESSAGES} messages."
                        ),
                    ));
                }
                let mut messages = Vec::with_capacity(raw_messages.len());
                for m in raw_messages {
                    let folder = validate_imap_folder(&m.folder)?;
                    if m.uid == 0 || m.uidvalidity == 0 {
                        return Err(AppError::tool(
                            McpErrorCode::InvalidInput,
                            "Each entry in `thread_messages` must have `uid >= 1` and `uidvalidity >= 1`.",
                        ));
                    }
                    messages.push(ImportThreadMessageRef {
                        folder,
                        uid: m.uid,
                        uidvalidity: m.uidvalidity,
                    });
                }

                let outcome = enabled
                    .sync
                    .import_source_email_thread_with_audit(
                        auth,
                        ImportEmailThreadRequest {
                            source_id,
                            messages,
                            space,
                            title,
                            tags,
                            save_attachments: input.save_attachments,
                            link_to_id,
                            link_relation,
                            link_note,
                            reason,
                        },
                        audit_ctx,
                    )
                    .await?;

                json_success(&ImportSourceDocumentOutput {
                    kind: "imap",
                    outcome: outcome.outcome.as_str(),
                    document_id: outcome.document_id,
                    space: outcome.space,
                    title: outcome.title,
                    external_key: outcome.external_key,
                    external_uri: None,
                    pdf_saved: None,
                    attachments_saved: outcome.attachments_saved,
                    link_added: outcome.link_added,
                    messages_imported: Some(outcome.messages_imported),
                })
            } else {
                let raw_folder = input.folder.as_deref().ok_or_else(|| {
                    AppError::tool(
                        McpErrorCode::InvalidInput,
                        "Provide `folder`, `uid`, and `uidvalidity` (or `thread_messages`) for IMAP sources.",
                    )
                })?;
                let folder = validate_imap_folder(raw_folder)?;
                let uid = input.uid.ok_or_else(|| {
                    AppError::tool(
                        McpErrorCode::InvalidInput,
                        "`uid` is required for single IMAP email import.",
                    )
                })?;
                let uidvalidity = input.uidvalidity.ok_or_else(|| {
                    AppError::tool(
                        McpErrorCode::InvalidInput,
                        "`uidvalidity` is required for single IMAP email import.",
                    )
                })?;
                if uid == 0 {
                    return Err(AppError::tool(
                        McpErrorCode::InvalidInput,
                        "`uid` must be >= 1.",
                    ));
                }
                if uidvalidity == 0 {
                    return Err(AppError::tool(
                        McpErrorCode::InvalidInput,
                        "`uidvalidity` must be >= 1.",
                    ));
                }

                let outcome = enabled
                    .sync
                    .import_source_email_with_audit(
                        auth,
                        ImportEmailRequest {
                            source_id,
                            folder,
                            uid,
                            uidvalidity,
                            space,
                            title,
                            tags,
                            save_attachments: input.save_attachments,
                            attachment_indices: None,
                            link_to_id,
                            link_relation,
                            link_note,
                            reason,
                        },
                        audit_ctx,
                    )
                    .await?;

                json_success(&ImportSourceDocumentOutput {
                    kind: "imap",
                    outcome: outcome.outcome.as_str(),
                    document_id: outcome.document_id,
                    space: outcome.space,
                    title: outcome.title,
                    external_key: outcome.external_key,
                    external_uri: None,
                    pdf_saved: None,
                    attachments_saved: outcome.attachments_saved,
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
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`folder`, `uid`, `uidvalidity`, and `thread_messages` are only valid for IMAP sources; pass `paperless_document_id` for Paperless.",
                ));
            }
            let doc_id = input.paperless_document_id.ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`paperless_document_id` is required for Paperless sources.",
                )
            })?;
            validate_paperless_doc_id(doc_id)?;

            let outcome = enabled
                .sync
                .import_paperless_document(
                    auth,
                    ImportPaperlessRequest {
                        source_id,
                        doc_id,
                        space,
                        title,
                        tags,
                        save_pdf: input.save_attachments,
                        link_to_id,
                        link_relation,
                        link_note,
                        reason,
                    },
                    audit_ctx,
                )
                .await?;

            json_success(&ImportSourceDocumentOutput {
                kind: "paperless",
                outcome: outcome.outcome.as_str(),
                document_id: outcome.document_id,
                space: outcome.space,
                title: outcome.title,
                external_key: outcome.external_key,
                external_uri: Some(outcome.external_uri),
                pdf_saved: Some(outcome.pdf_saved),
                attachments_saved: outcome.attachments_saved,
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
) -> Result<CallToolResult, AppError> {
    let enabled = require_sources(deps)?;
    require_scopes(auth, &[AuthScope::SourcesRead, AuthScope::SourcesWrite])?;

    match input.action {
        ManageSourceAction::SetupLink => manage_source_setup_link(deps, enabled, auth, input).await,
        ManageSourceAction::Sync => manage_source_sync(deps, enabled, auth, input).await,
        ManageSourceAction::Update => manage_source_update(deps, enabled, auth, input).await,
        ManageSourceAction::Dismiss | ManageSourceAction::Undismiss => {
            manage_source_triage(deps, enabled, auth, input).await
        }
    }
}

async fn manage_source_setup_link(
    deps: &ToolDeps,
    enabled: &SourcesHandle,
    auth: &AuthUser,
    input: ManageSourceInput,
) -> Result<CallToolResult, AppError> {
    if input.external_key.is_some() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`external_key` is only valid for `dismiss` or `undismiss`.",
        ));
    }
    let source_id = parse_opt_uuid(input.source_id.as_deref(), "source_id")?;
    let existing = if let Some(id) = source_id {
        let owned = get_user_source(deps.pools.main_pool(), auth.user_id, id).await?;
        match owned {
            Some(src) => Some(src),
            None => {
                return Err(AppError::tool(
                    McpErrorCode::NotFound,
                    "Source not found in your account.",
                ));
            }
        }
    } else {
        None
    };

    let explicit_kind = match input.kind.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(SourceKind::parse_user_input(raw)?),
        _ => None,
    };
    let raw_host_or_url = input
        .host_or_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // Guard against indirect prompt injection phishing: edit setup links must NEVER
    // swap an existing source's connector kind or endpoint.
    if source_id.is_some() && (explicit_kind.is_some() || raw_host_or_url.is_some()) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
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
        (Some(SourceKind::Paperless), Some(ep)) => {
            (None, Some(validate_and_normalize_base_url(ep)?))
        }
        (_, Some(ep)) => {
            let norm = ep.to_ascii_lowercase();
            if norm.len() > 253
                || norm
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@'))
            {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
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
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`username` is only valid for IMAP sources.",
                ));
            }
            let trimmed = raw.trim().to_string();
            if trimmed.len() > 254 || trimmed.chars().any(char::is_control) {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`username` is invalid or too long.",
                ));
            }
            Some(trimmed)
        }
        _ => None,
    };

    let name = match input.name {
        Some(raw) if !raw.trim().is_empty() => Some(validate_source_name(&raw)?),
        _ => None,
    };

    let sync_mode = match input.sync_mode.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let parsed = SyncMode::parse(raw)?;
            if is_paperless && parsed == SyncMode::Auto {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Paperless-ngx connectors operate on-demand (`manual`) only.",
                ));
            }
            Some(parsed)
        }
        _ if source_id.is_none() => Some(SyncMode::Manual),
        _ => None,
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

    let (token, expires_at) = enabled.drafts.mint(auth.user_id, draft);
    insert_audit_event(
        deps.pools.main_pool(),
        &AuditEvent {
            owner_user_id: Some(auth.user_id),
            owner_role: auth.db_role.as_str(),
            source_id,
            action: SourceAuditAction::SourceDraftCreated,
            actor: SourceAuditActor::McpClient(auth.actor.as_str()),
            auth_key_id: auth.credential_id.as_deref(),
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

    let base = deps.config.server.public_base_url_trimmed();
    let secret_label = if is_paperless {
        "API token"
    } else {
        "password"
    };
    json_success(&ManageSourceSetupLinkOutput {
        action: input.action.as_str(),
        url: format!("{base}/?draft={token}"),
        expires_at: expires_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        mode,
        instructions: format!(
            "Share this link with the user. It expires in 15 minutes, is single-use, and is bound to their account. They will sign in with their Passkey, review the pre-filled settings, and enter their {secret_label} directly in the browser."
        ),
    })
}

async fn manage_source_sync(
    deps: &ToolDeps,
    enabled: &SourcesHandle,
    auth: &AuthUser,
    input: ManageSourceInput,
) -> Result<CallToolResult, AppError> {
    if input.kind.is_some()
        || input.name.is_some()
        || input.host_or_url.is_some()
        || input.username.is_some()
        || input.sync_mode.is_some()
        || input.enabled.is_some()
        || input.external_key.is_some()
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`action: \"sync\"` only accepts `source_id`.",
        ));
    }
    let raw_id = input.source_id.as_deref().ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            "`source_id` is required for `action: \"sync\"`.",
        )
    })?;
    let source_id = parse_uuid(raw_id, "source_id")?;

    let src = get_user_source(deps.pools.main_pool(), auth.user_id, source_id)
        .await?
        .ok_or_else(|| {
            AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
        })?;

    if src.kind == SourceKind::Paperless {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "Source '{}' is a Paperless-ngx connector and operates on-demand. Use `search_sources`, `get_source_document`, and `import_source_document` instead.",
                src.name
            ),
        ));
    }

    if src.config.sync_mode() == SyncMode::Manual {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "Source '{}' is configured for on-demand (manual) mode and does not bulk-sync. Use `search_sources`, `get_source_document`, and `import_source_document` (or switch to `auto` via `manage_source(action: \"update\", sync_mode: \"auto\")`).",
                src.name
            ),
        ));
    }

    let outcome = enabled
        .sync
        .sync_source_record_with_audit(
            &src,
            SyncAuditContext {
                actor: SourceAuditActor::McpClient(auth.actor.as_str()),
                auth_key_id: auth.credential_id.as_deref(),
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
            AppError::tool(
                McpErrorCode::InternalError,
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
        target_space: outcome.owner_role,
        fetched_messages: outcome.fetched_messages,
        imported_documents: outcome.imported_documents,
        attached_files: outcome.attached_files,
        skipped_filtered: outcome.skipped_filtered,
        skipped_oversized: outcome.skipped_oversized,
    })
}

async fn manage_source_update(
    deps: &ToolDeps,
    enabled: &SourcesHandle,
    auth: &AuthUser,
    input: ManageSourceInput,
) -> Result<CallToolResult, AppError> {
    if input.kind.is_some()
        || input.host_or_url.is_some()
        || input.username.is_some()
        || input.external_key.is_some()
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "`action: \"update\"` only accepts `source_id`, `name`, `sync_mode`, and `enabled`.",
        ));
    }
    let raw_id = input.source_id.as_deref().ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            "`source_id` is required for `action: \"update\"`.",
        )
    })?;
    let source_id = parse_uuid(raw_id, "source_id")?;

    let parsed_name = match input.name {
        Some(raw) => Some(validate_source_name(&raw)?),
        None => None,
    };
    let parsed_sync_mode = match input.sync_mode.as_deref() {
        Some(raw) => Some(SyncMode::parse(raw)?),
        None => None,
    };
    if parsed_name.is_none() && parsed_sync_mode.is_none() && input.enabled.is_none() {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide at least one of `name`, `sync_mode`, or `enabled` for `action: \"update\"`.",
        ));
    }

    let src = get_user_source(deps.pools.main_pool(), auth.user_id, source_id)
        .await?
        .ok_or_else(|| {
            AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
        })?;

    if src.kind == SourceKind::Paperless && parsed_sync_mode == Some(SyncMode::Auto) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Paperless-ngx connectors operate on-demand (`manual`) only and do not support `sync_mode: \"auto\"`.",
        ));
    }

    let new_name = parsed_name.unwrap_or_else(|| src.name.clone());
    let mut new_config = src.config.clone();
    if let Some(mode) = parsed_sync_mode {
        new_config.set_sync_mode(mode);
    }
    let new_enabled = input.enabled.unwrap_or(src.enabled);

    let cred_update = match &src.config {
        SourceConfig::Imap(_) => {
            let binding = src.endpoint_binding().ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InternalError,
                    "Unable to read saved mailbox binding; edit this source in /?tab=sources.",
                )
            })?;
            let creds = enabled
                .sync
                .cipher()
                .decrypt_for_endpoint(
                    &binding,
                    src.key_version,
                    &src.credentials_enc,
                    &src.credentials_nonce,
                )
                .map_err(|_| {
                    AppError::tool(
                        McpErrorCode::InternalError,
                        "Unable to unlock saved mailbox credentials; re-enter them in /?tab=sources.",
                    )
                })?;
            CredentialUpdate::KeepExisting {
                username: creds.username.clone(),
            }
        }
        SourceConfig::Paperless(_) => CredentialUpdate::KeepExistingPaperless,
    };

    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::McpClient(auth.actor.as_str()),
        auth_key_id: auth.credential_id.as_deref(),
        session_jti: None,
        enc_key_id: Some(enabled.sync.cipher().key_id()),
    };

    let (updated, _) = update_source_tx_with_options(
        deps.pools.main_pool(),
        enabled.sync.cipher(),
        auth.user_id,
        auth.db_role.as_str(),
        source_id,
        &new_name,
        &new_config,
        cred_update,
        new_enabled,
        audit_meta,
        parsed_sync_mode.is_none(),
    )
    .await?
    .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Source not found in your account."))?;

    enabled.sync.invalidate_feed_cache(auth.user_id);
    if updated.kind == SourceKind::Imap
        && updated.enabled
        && updated.config.sync_mode() == SyncMode::Auto
    {
        enabled.sync.wake_scheduler();
    }

    json_success(&ManageSourceUpdateOutput {
        action: input.action.as_str(),
        source_id: updated.id,
        kind: updated.kind.as_str(),
        name: updated.name,
        sync_mode: updated.config.sync_mode().as_str(),
        enabled: updated.enabled,
    })
}

async fn manage_source_triage(
    deps: &ToolDeps,
    enabled: &SourcesHandle,
    auth: &AuthUser,
    input: ManageSourceInput,
) -> Result<CallToolResult, AppError> {
    let action = input.action;
    if input.kind.is_some()
        || input.name.is_some()
        || input.host_or_url.is_some()
        || input.username.is_some()
        || input.sync_mode.is_some()
        || input.enabled.is_some()
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "`action: \"{}\"` only accepts `source_id` and `external_key`.",
                action.as_str()
            ),
        ));
    }
    let raw_id = input.source_id.as_deref().ok_or_else(|| {
        AppError::tool(
            McpErrorCode::InvalidInput,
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
            AppError::tool(
                McpErrorCode::InvalidInput,
                format!(
                    "`external_key` is required for `action: \"{}\"`.",
                    action.as_str()
                ),
            )
        })?;

    // Verify source ownership BEFORE key validation so cross-user probes return uniform NotFound.
    let src = get_user_source(deps.pools.main_pool(), auth.user_id, source_id)
        .await?
        .ok_or_else(|| {
            AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
        })?;

    match src.kind {
        SourceKind::Imap => validate_email_external_key(source_id, external_key)?,
        SourceKind::Paperless => {
            let _ = validate_paperless_external_key(source_id, external_key)?;
        }
    }

    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::McpClient(auth.actor.as_str()),
        auth_key_id: auth.credential_id.as_deref(),
        session_jti: None,
        enc_key_id: None,
    };

    if action == ManageSourceAction::Dismiss {
        dismiss_triage_key_with_audit(
            deps.pools.main_pool(),
            auth.user_id,
            auth.db_role.as_str(),
            source_id,
            external_key,
            audit_meta,
        )
        .await?;
    } else {
        let _ = undismiss_triage_key_with_audit(
            deps.pools.main_pool(),
            auth.user_id,
            auth.db_role.as_str(),
            source_id,
            external_key,
            audit_meta,
        )
        .await?;
    }

    let status = enabled
        .sync
        .resolve_single_email_status(auth, external_key)
        .await?;

    json_success(&ManageSourceTriageOutput {
        action: action.as_str(),
        source_id,
        external_key: external_key.to_string(),
        import_status: status.as_str(),
    })
}
