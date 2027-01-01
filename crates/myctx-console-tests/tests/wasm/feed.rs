use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result};
use myctx_console_api::connected_accounts::{
    ConnectedAccountDefaultsView, ConnectorKindWire, EmailAttachmentMetaView,
    EmailFeedConnectedAccountStatusView, EmailFeedCountsView, EmailFeedHitView, EmailFeedResponse,
    EmailImportStatusWire, GetEmailOutcomeView, ImportEmailOutcomeView, ImportEmailStatusWire,
    ItemImportPayload, ItemPreviewPayload, ItemPreviewView, ItemSearchPayload, ItemsPayload,
    ItemsStatusResponse, PaperlessPreviewOutcomeView,
};
use myctx_console_api::search::PrefixSummary;
use myctx_console_tests::fixtures::{
    api_error, bitwarden_connected_account_view, circle_summary, empty_overview,
    imap_connected_account_view, mail_connected_account_view, paperless_connected_account_view,
    signed_in_me_builder, space_summary,
};
use myctx_console_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::{
    ConnectedAccountItem, ConnectedAccountUuid, ExternalKey, RecordPrefix, RecordUuid, SenderRule,
    SpaceName, SyncPart,
};
use serde_json::json;
use tokio::sync::{Mutex, Notify};

fn default_connected_account_defaults() -> ConnectedAccountDefaultsView {
    ConnectedAccountDefaultsView {
        max_initial_messages: 50,
        poll_interval: std::time::Duration::from_secs(300),
    }
}

fn imap_connected_account_status(
    connected_account_id: ConnectedAccountUuid,
    connected_account_name: &str,
    folder: &str,
    hit_count: usize,
    new_count: usize,
) -> EmailFeedConnectedAccountStatusView {
    EmailFeedConnectedAccountStatusView {
        connected_account_id,
        connected_account_name: connected_account_name.to_string(),
        kind: ConnectorKindWire::Imap,
        folder: SyncPart::try_new(folder).ok(),
        ok: true,
        error: None,
        hit_count,
        new_count,
    }
}

fn paperless_connected_account_status(
    connected_account_id: ConnectedAccountUuid,
    connected_account_name: &str,
    folder: &str,
    hit_count: usize,
    new_count: usize,
) -> EmailFeedConnectedAccountStatusView {
    EmailFeedConnectedAccountStatusView {
        connected_account_id,
        connected_account_name: connected_account_name.to_string(),
        kind: ConnectorKindWire::Paperless,
        folder: SyncPart::try_new(folder).ok(),
        ok: true,
        error: None,
        hit_count,
        new_count,
    }
}

fn item(id: u64) -> Result<ConnectedAccountItem> {
    Ok(ConnectedAccountItem::try_new(format!("item-{id}"))?)
}

/// Answer each request to hide items, or to show them again, and keep what it asked for.
async fn record_statuses(
    page: &Page,
    action: &str,
    status: EmailImportStatusWire,
) -> Result<Arc<Mutex<Vec<Vec<ConnectedAccountItem>>>>> {
    let asked: Arc<Mutex<Vec<Vec<ConnectedAccountItem>>>> = Arc::default();
    let requests = Arc::clone(&asked);
    page.route(
        format!("**/api/connected-accounts/items/{action}"),
        move |req| {
            let requests = Arc::clone(&requests);
            async move {
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                let Ok(ItemsPayload { items }) = req.post_data_as() else {
                    return RouteAction::json_status(400, api_error("Invalid ItemsPayload"));
                };
                let import_statuses = vec![status; items.len()];
                requests.lock().await.push(items);
                RouteAction::json(ItemsStatusResponse { import_statuses })
            }
        },
    )
    .await?;
    Ok(asked)
}

fn imap_feed_hit(
    connected_account_id: ConnectedAccountUuid,
    connected_account_name: &str,
    id: u64,
    from: &str,
    subject: &str,
    external_key: Option<&str>,
) -> Result<EmailFeedHitView> {
    Ok(EmailFeedHitView {
        connected_account_id,
        connected_account_name: connected_account_name.to_string(),
        kind: ConnectorKindWire::Imap,
        item: item(id)?,
        from: from.to_string(),
        to: "alice@example.com".to_string(),
        subject: subject.to_string(),
        date: Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 9, 0, 0)),
        message_id: Some(format!("<msg-{id}@example.com>")),
        size_bytes: 2048,
        unseen: true,
        has_attachments: false,
        external_key: external_key.map(ExternalKey::try_new).transpose()?,
        import_status: EmailImportStatusWire::New,
        existing_document_id: None,
        existing_space: None,
        correspondent: None,
        document_type: None,
        paperless_tags: None,
        original_file_name: None,
        external_uri: None,
        archive_serial_number: None,
        thread_id: None,
        thread_count: 1,
        thread_participants: Vec::new(),
        thread_messages: Vec::new(),
    })
}

fn paperless_feed_hit(
    connected_account_id: ConnectedAccountUuid,
    connected_account_name: &str,
    doc_id: u64,
    subject: &str,
    correspondent: &str,
    external_key: &str,
    tags: Vec<&str>,
) -> Result<EmailFeedHitView> {
    Ok(EmailFeedHitView {
        connected_account_id,
        connected_account_name: connected_account_name.to_string(),
        kind: ConnectorKindWire::Paperless,
        item: item(doc_id)?,
        from: correspondent.to_string(),
        to: String::new(),
        subject: subject.to_string(),
        date: Some(myctx_console_tests::fixtures::utc_ts(
            2026, 12, 19, 12, 0, 0,
        )),
        message_id: None,
        size_bytes: 0,
        unseen: false,
        has_attachments: true,
        external_key: Some(ExternalKey::try_new(external_key)?),
        import_status: EmailImportStatusWire::New,
        existing_document_id: None,
        existing_space: None,
        correspondent: Some(correspondent.to_string()),
        document_type: Some("Lab Report".to_string()),
        paperless_tags: Some(tags.into_iter().map(str::to_string).collect()),
        original_file_name: None,
        external_uri: Some(format!("paperless:doc/{doc_id}")),
        archive_serial_number: None,
        thread_id: None,
        thread_count: 1,
        thread_participants: Vec::new(),
        thread_messages: Vec::new(),
    })
}

async fn assert_mobile_viewport_no_overflow(
    page: &Page,
    env: &WasmTestEnv,
    width: u32,
) -> Result<()> {
    page.set_viewport_size(width, 800).await?;
    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_text("Monthly utility bill statement")
        .wait_for()
        .await?;
    let feed_overflow = page
        .eval_json("document.documentElement.scrollWidth - window.innerWidth")
        .await?
        .as_f64()
        .context("feed overflow number")?;
    assert!(
        feed_overflow <= 1.0,
        "feed overflowed at {width}px by {feed_overflow}px"
    );

    page.goto(&env.url("/?tab=connected-accounts")).await?;
    page.locator(".connected-account-row-trigger")
        .filter_has_text("Household Mail")
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::regex_icase("Add rule")))
        .first()
        .wait_for()
        .await?;
    let connected_account_overflow = page
        .eval_json("document.documentElement.scrollWidth - window.innerWidth")
        .await?
        .as_f64()
        .context("connected accounts overflow number")?;
    assert!(
        connected_account_overflow <= 1.0,
        "connected accounts form overflowed at {width}px by {connected_account_overflow}px"
    );
    Ok(())
}

async fn setup_paperless_clinic_routes(
    page: &Page,
    src_pl: ConnectedAccountUuid,
) -> Result<Arc<Mutex<Vec<ItemImportPayload>>>> {
    let imported_payloads: Arc<Mutex<Vec<ItemImportPayload>>> = Arc::new(Mutex::new(Vec::new()));

    let mut pl_connected_account = paperless_connected_account_view(src_pl, "Home Paperless", true);
    pl_connected_account.last_sync_at =
        Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 22, 9, 0, 0));
    pl_connected_account.last_success_at =
        Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 22, 9, 0, 0));
    pl_connected_account.last_sync_count = 1;
    let me = signed_in_me_builder()
        .with_defaults(default_connected_account_defaults())
        .with_connected_accounts(vec![pl_connected_account])
        .build()?;
    page.route_json("**/api/me", me).await?;

    let mut overview = empty_overview()?;
    overview.allowed_spaces = vec![
        SpaceName::try_new("alice")?,
        SpaceName::try_new("household")?,
    ];
    overview.circles = vec![circle_summary(
        "household",
        myctx_types::AclRole::Owner,
        true,
        "",
        2,
        0,
    )?];
    page.route_json("**/api/content/overview*", overview)
        .await?;

    let mut pl_hit = paperless_feed_hit(
        src_pl,
        "Home Paperless",
        99,
        "Clinic Lab Summary",
        "Riverview Clinic",
        "paperless:doc/99",
        vec!["health", "insurance"],
    )?;
    pl_hit.date = Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 21, 0, 0, 0));
    pl_hit.original_file_name = Some("clinic-lab-summary.pdf".to_string());

    page.route_json(
        "**/api/connected-accounts/items/search",
        EmailFeedResponse {
            cached: false,
            connected_accounts: vec![paperless_connected_account_status(
                src_pl,
                "Home Paperless",
                "paperless",
                1,
                1,
            )],
            counts: EmailFeedCountsView {
                new: 1,
                imported: 0,
                dismissed: 0,
                archived: 0,
                total: 1,
            },
            messages: vec![pl_hit],
            next_cursor: None,
        },
    )
    .await?;

    page.route_json(
        "**/api/connected-accounts/items/preview",
        ItemPreviewView::Paperless(PaperlessPreviewOutcomeView {
            connected_account_id: src_pl,
            connected_account_name: "Home Paperless".to_string(),
            title: "Clinic Lab Summary".to_string(),
            correspondent: Some("Riverview Clinic".to_string()),
            document_type: Some("Lab Report".to_string()),
            tags: vec!["health".to_string(), "insurance".to_string()],
            created: Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 21, 0, 0, 0)),
            archive_serial_number: None,
            original_file_name: Some("clinic-lab-summary.pdf".to_string()),
            external_key: ExternalKey::try_new("paperless:doc/99")?,
            external_uri: "https://paperless.example.com/documents/99/".to_string(),
            default_save_pdf: true,
            import_status: EmailImportStatusWire::New,
            existing_document_id: None,
            existing_space: None,
            content: "All routine panel values within normal reference range.".to_string(),
            content_total_chars: 55,
            content_truncated: false,
        }),
    )
    .await?;

    let imported_doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f699")?;
    let imported_payloads_route = Arc::clone(&imported_payloads);
    page.route("**/api/connected-accounts/items/import", move |req| {
        let imported_payloads_route = Arc::clone(&imported_payloads_route);
        async move {
            if !req.has_csrf("fixture") {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            let Ok(payload) = req.post_data_as::<ItemImportPayload>() else {
                return RouteAction::json_status(400, api_error("Invalid ItemImportPayload"));
            };
            imported_payloads_route.lock().await.push(payload);
            RouteAction::from_result((|| -> Result<RouteAction> {
                Ok(RouteAction::json(ImportEmailOutcomeView {
                    outcome: ImportEmailStatusWire::Created,
                    document_id: imported_doc_id,
                    space: SpaceName::try_new("alice")?,
                    title: "Clinic Lab Summary".to_string(),
                    external_key: ExternalKey::try_new("paperless:doc/99")?,
                    attachments_saved: 0,
                    file_ids: Vec::new(),
                    attachments_not_allowed: Vec::new(),
                    link_added: false,
                    messages_imported: None,
                    pdf_saved: Some(false),
                    external_uri: None,
                }))
            })())
        }
    })
    .await?;

    Ok(imported_payloads)
}

async fn setup_imap_and_paperless_feed_routes(
    page: &Page,
) -> Result<Arc<Mutex<Option<ItemImportPayload>>>> {
    let imap_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c010")?;
    let pl_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c011")?;
    let imported_doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000d099")?;
    let import_req_body: Arc<Mutex<Option<ItemImportPayload>>> = Arc::new(Mutex::new(None));

    let me = signed_in_me_builder()
        .with_defaults(default_connected_account_defaults())
        .with_connected_accounts(vec![
            imap_connected_account_view(imap_id, "Personal Mail", vec!["INBOX"]),
            paperless_connected_account_view(pl_id, "Home Paperless", false),
        ])
        .build()?;
    page.route_json("**/api/me", me).await?;

    let mut overview = empty_overview()?;
    overview.total_documents = 1;
    overview.spaces = vec![space_summary("alice", 1)?];
    overview.prefixes = vec![PrefixSummary {
        space: SpaceName::try_new("alice")?,
        prefix: RecordPrefix::try_new("Health/Dentist")?,
        document_count: 1,
        file_count: 0,
    }];
    page.route_json("**/api/content/overview*", overview)
        .await?;

    let mut email_hit = imap_feed_hit(
        imap_id,
        "Personal Mail",
        42,
        "Lee <lee@example.com>",
        "Quarterly dental receipt",
        Some("email:42"),
    )?;
    email_hit.has_attachments = true;
    let pl_hit = paperless_feed_hit(
        pl_id,
        "Home Paperless",
        99,
        "Clinic Lab Summary",
        "City Clinic",
        "paperless:99",
        vec!["medical"],
    )?;

    page.route_json(
        "**/api/connected-accounts/items/search",
        EmailFeedResponse {
            cached: false,
            connected_accounts: vec![
                imap_connected_account_status(imap_id, "Personal Mail", "INBOX", 1, 1),
                paperless_connected_account_status(pl_id, "Home Paperless", "", 1, 1),
            ],
            counts: EmailFeedCountsView {
                new: 2,
                imported: 0,
                dismissed: 0,
                archived: 0,
                total: 2,
            },
            messages: vec![email_hit, pl_hit],
            next_cursor: None,
        },
    )
    .await?;

    let import_req_body_route = Arc::clone(&import_req_body);
    page.route("**/api/connected-accounts/items/import", move |req| {
        let import_req_body_route = Arc::clone(&import_req_body_route);
        async move {
            if !req.has_csrf("fixture") {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            let Ok(payload) = req.post_data_as::<ItemImportPayload>() else {
                return RouteAction::json_status(400, api_error("Invalid ItemImportPayload"));
            };
            *import_req_body_route.lock().await = Some(payload);
            RouteAction::from_result((|| -> Result<RouteAction> {
                Ok(RouteAction::json(ImportEmailOutcomeView {
                    outcome: ImportEmailStatusWire::Created,
                    document_id: imported_doc_id,
                    space: SpaceName::try_new("alice")?,
                    title: "Quarterly dental receipt".to_string(),
                    external_key: ExternalKey::try_new("email:42")?,
                    attachments_saved: 1,
                    file_ids: Vec::new(),
                    attachments_not_allowed: Vec::new(),
                    link_added: false,
                    messages_imported: None,
                    pdf_saved: None,
                    external_uri: None,
                }))
            })())
        }
    })
    .await?;

    let mail = ItemPreviewView::Imap(GetEmailOutcomeView {
        connected_account_id: imap_id,
        connected_account_name: "Personal Mail".to_string(),
        folder: Some(SyncPart::try_new("INBOX")?),
        from: "Lee <lee@example.com>".to_string(),
        to: Some("alice@example.com".to_string()),
        cc: None,
        reply_to: None,
        subject: "Quarterly dental receipt".to_string(),
        date: Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 9, 0, 0)),
        message_id: Some("<m1@example.com>".to_string()),
        external_key: ExternalKey::try_new("email:42")?,
        import_status: EmailImportStatusWire::New,
        existing_document_id: None,
        existing_space: None,
        body: "Attached is the Q4 dental receipt.".to_string(),
        body_total_chars: 34,
        body_truncated: false,
        attachments: vec![EmailAttachmentMetaView {
            filename: "dental-q4.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            size_bytes: 4096,
            importable: true,
            is_inline: false,
        }],
    });
    let scan = ItemPreviewView::Paperless(PaperlessPreviewOutcomeView {
        connected_account_id: pl_id,
        connected_account_name: "Home Paperless".to_string(),
        title: "Clinic Lab Summary".to_string(),
        correspondent: Some("City Clinic".to_string()),
        document_type: Some("Lab Report".to_string()),
        tags: vec!["medical".to_string()],
        created: None,
        archive_serial_number: None,
        original_file_name: None,
        external_key: ExternalKey::try_new("paperless:99")?,
        external_uri: "paperless:doc/99".to_string(),
        default_save_pdf: false,
        import_status: EmailImportStatusWire::New,
        existing_document_id: None,
        existing_space: None,
        content: "Routine panel: all markers within normal range.".to_string(),
        content_total_chars: 47,
        content_truncated: false,
    });
    let mail_item = item(42)?;
    page.route("**/api/connected-accounts/items/preview", move |req| {
        let (mail, scan, mail_item) = (mail.clone(), scan.clone(), mail_item.clone());
        async move {
            match req.post_data_as::<ItemPreviewPayload>() {
                Ok(asked) if asked.item == mail_item => RouteAction::json(mail),
                Ok(_) => RouteAction::json(scan),
                Err(_) => RouteAction::json_status(400, api_error("Invalid ItemPreviewPayload")),
            }
        }
    })
    .await?;

    Ok(import_req_body)
}

#[tokio::test]
async fn connected_accounts_feed_previews_imap_email_and_imports_selected_attachments() -> Result<()>
{
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let import_req_body = setup_imap_and_paperless_feed_routes(&page).await?;

    page.goto(&env.url("/?tab=feed")).await?;
    page.locator(".feed-split-row")
        .filter_has_text("Quarterly dental receipt")
        .wait_for()
        .await?;
    page.locator(".feed-split-row")
        .filter_has_text("Clinic Lab Summary")
        .wait_for()
        .await?;

    // First IMAP email auto-previews body + attachment checkbox, then imports from preview pane.
    page.get_by_text("Attached is the Q4 dental receipt.")
        .wait_for()
        .await?;
    page.get_by_text("dental-q4.pdf").wait_for().await?;

    page.locator(".split-btn-main").click().await?;
    page.get_by_text("Imported into alice").wait_for().await?;
    let recorded_import = import_req_body.lock().await.clone();
    assert_eq!(
        recorded_import
            .as_ref()
            .and_then(|p| p.attachment_indices.as_deref()),
        Some([0].as_slice())
    );
    assert_eq!(
        recorded_import.as_ref().and_then(|p| p.save_files),
        Some(true)
    );
    assert_eq!(recorded_import.map(|p| p.items), Some(vec![item(42)?]));

    page.close().await
}

#[tokio::test]
async fn an_import_goes_to_the_chosen_prefix_and_names_the_attachments_left_out() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let _ = setup_imap_and_paperless_feed_routes(&page).await?;
    let sent = page
        .record_json(
            "**/api/connected-accounts/items/import",
            "POST",
            ImportEmailOutcomeView {
                outcome: ImportEmailStatusWire::Created,
                document_id: RecordUuid::now_v7(),
                space: SpaceName::try_new("alice")?,
                title: "Quarterly dental receipt".to_string(),
                external_key: ExternalKey::try_new("email:42")?,
                attachments_saved: 0,
                file_ids: Vec::new(),
                attachments_not_allowed: vec!["dental-q4.pdf".into(), "x-ray.png".into()],
                link_added: false,
                messages_imported: None,
                pdf_saved: None,
                external_uri: None,
            },
        )
        .await?;

    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_text("dental-q4.pdf").wait_for().await?;
    page.get_by_role("button", Some(NameMatch::contains("Link...")))
        .first()
        .click()
        .await?;
    let prefix = page.get_by_label("Prefix");
    // The prefixes in use are suggested.
    assert_eq!(
        page.locator("datalist option[value='Health/Dentist']")
            .count()
            .await?,
        1
    );
    prefix.fill(" Health // Dentist/").await?;
    page.get_by_text("Import to alice / Health/Dentist")
        .wait_for()
        .await?;
    page.screenshots("feed-import").await?;
    page.locator(".split-btn-main").click().await?;
    page.get_by_text("Left out, because you cannot add files there: dental-q4.pdf, x-ray.png")
        .wait_for()
        .await?;
    page.screenshots("feed-imported").await?;
    let sent = sent.lock().await.clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["prefix"], "Health/Dentist");
    assert_eq!(sent[0]["space"], "alice");
    page.close().await
}

#[tokio::test]
async fn connected_accounts_feed_auto_advances_after_imap_import_to_paperless_ocr_preview()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let _import_req_body = setup_imap_and_paperless_feed_routes(&page).await?;

    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_text("Attached is the Q4 dental receipt.")
        .wait_for()
        .await?;

    page.locator(".split-btn-main").click().await?;
    page.get_by_text("Imported into alice").wait_for().await?;

    // Importing auto-advances to the next Paperless item and previews its OCR text.
    page.get_by_text("Routine panel: all markers within normal range.")
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn connected_accounts_feed_previews_paperless_doc_and_skips_with_undo() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    let pl_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c011")?;

    let me = signed_in_me_builder()
        .with_defaults(default_connected_account_defaults())
        .with_connected_accounts(vec![paperless_connected_account_view(
            pl_id,
            "Home Paperless",
            false,
        )])
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let pl_hit = paperless_feed_hit(
        pl_id,
        "Home Paperless",
        99,
        "Clinic Lab Summary",
        "City Clinic",
        "paperless:99",
        vec!["medical"],
    )?;
    page.route_json(
        "**/api/connected-accounts/items/search",
        EmailFeedResponse {
            cached: false,
            connected_accounts: vec![paperless_connected_account_status(
                pl_id,
                "Home Paperless",
                "",
                1,
                1,
            )],
            counts: EmailFeedCountsView {
                new: 1,
                imported: 0,
                dismissed: 0,
                archived: 0,
                total: 1,
            },
            messages: vec![pl_hit],
            next_cursor: None,
        },
    )
    .await?;

    page.route_json(
        "**/api/connected-accounts/items/preview",
        ItemPreviewView::Paperless(PaperlessPreviewOutcomeView {
            connected_account_id: pl_id,
            connected_account_name: "Home Paperless".to_string(),
            title: "Clinic Lab Summary".to_string(),
            correspondent: Some("City Clinic".to_string()),
            document_type: Some("Lab Report".to_string()),
            tags: vec!["medical".to_string()],
            created: None,
            archive_serial_number: None,
            original_file_name: None,
            external_key: ExternalKey::try_new("paperless:99")?,
            external_uri: "paperless:doc/99".to_string(),
            default_save_pdf: false,
            import_status: EmailImportStatusWire::New,
            existing_document_id: None,
            existing_space: None,
            content: "Routine panel: all markers within normal range.".to_string(),
            content_total_chars: 47,
            content_truncated: false,
        }),
    )
    .await?;

    let dismissed = record_statuses(&page, "dismiss", EmailImportStatusWire::Dismissed).await?;
    let undismissed = record_statuses(&page, "undismiss", EmailImportStatusWire::New).await?;

    page.goto(&env.url("/?tab=feed")).await?;
    page.locator(".feed-split-row")
        .filter_has_text("Clinic Lab Summary")
        .wait_for()
        .await?;
    page.get_by_text("Routine panel: all markers within normal range.")
        .wait_for()
        .await?;

    page.get_by_role("button", Some(NameMatch::exact("Skip")))
        .last()
        .click()
        .await?;
    page.get_by_text("Skipped document").wait_for().await?;
    assert_eq!(*dismissed.lock().await, [[item(99)?]]);

    page.get_by_role("button", Some(NameMatch::contains("Undo")))
        .click()
        .await?;
    page.get_by_text("Undid skip.").wait_for().await?;
    assert_eq!(*undismissed.lock().await, [[item(99)?]]);
    page.locator(".feed-split-row")
        .filter_has_text("Clinic Lab Summary")
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn connected_accounts_feed_opens_and_skips_the_mail_that_was_clicked() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let imap_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c020")?;
    let opened: Arc<Mutex<Vec<ConnectedAccountItem>>> = Arc::default();

    let me = signed_in_me_builder()
        .with_defaults(default_connected_account_defaults())
        .with_connected_accounts(vec![imap_connected_account_view(
            imap_id,
            "Personal Mail",
            vec!["INBOX", "Archive"],
        )])
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let inbox_hit = imap_feed_hit(
        imap_id,
        "Personal Mail",
        42,
        "Lee <lee@example.com>",
        "Inbox Message 42",
        Some("email:inbox-42"),
    )?;
    let mut archive_hit = imap_feed_hit(
        imap_id,
        "Personal Mail",
        43,
        "Harvey <harvey@example.com>",
        "Archive Message 43 No Key",
        None,
    )?;
    archive_hit.date = Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 19, 9, 0, 0));
    archive_hit.message_id = None;
    archive_hit.unseen = false;

    page.route_json(
        "**/api/connected-accounts/items/search",
        EmailFeedResponse {
            cached: false,
            connected_accounts: vec![imap_connected_account_status(
                imap_id,
                "Personal Mail",
                "INBOX",
                2,
                2,
            )],
            counts: EmailFeedCountsView {
                new: 2,
                imported: 0,
                dismissed: 0,
                archived: 0,
                total: 2,
            },
            messages: vec![inbox_hit, archive_hit],
            next_cursor: None,
        },
    )
    .await?;

    let dismissed = record_statuses(&page, "dismiss", EmailImportStatusWire::Dismissed).await?;
    let opened_route = Arc::clone(&opened);
    let archived = item(43)?;
    page.route("**/api/connected-accounts/items/preview", move |req| {
        let (opened_route, archived) = (Arc::clone(&opened_route), archived.clone());
        async move {
            let Ok(body) = req.post_data_as::<ItemPreviewPayload>() else {
                return RouteAction::json_status(400, api_error("Invalid ItemPreviewPayload"));
            };
            let is_archive = body.item == archived;
            opened_route.lock().await.push(body.item);
            let Ok(external_key) = ExternalKey::try_new(if is_archive {
                "email:archive-43"
            } else {
                "email:inbox-42"
            }) else {
                return RouteAction::Abort;
            };
            RouteAction::json(ItemPreviewView::Imap(GetEmailOutcomeView {
                connected_account_id: imap_id,
                connected_account_name: "Personal Mail".to_string(),
                folder: None,
                from: if is_archive {
                    "Harvey <harvey@example.com>".to_string()
                } else {
                    "Lee <lee@example.com>".to_string()
                },
                to: Some("alice@example.com".to_string()),
                cc: None,
                reply_to: None,
                subject: if is_archive {
                    "Archive Message 43 No Key".to_string()
                } else {
                    "Inbox Message 42".to_string()
                },
                date: Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 9, 0, 0)),
                message_id: None,
                external_key,
                import_status: EmailImportStatusWire::New,
                existing_document_id: None,
                existing_space: None,
                body: if is_archive {
                    "Archive body content".to_string()
                } else {
                    "Inbox body content".to_string()
                },
                body_total_chars: 20,
                body_truncated: false,
                attachments: Vec::new(),
            }))
        }
    })
    .await?;

    page.goto(&env.url("/?tab=feed")).await?;
    page.locator(".feed-split-row")
        .filter_has_text("Inbox Message 42")
        .wait_for()
        .await?;
    page.locator(".feed-split-row")
        .filter_has_text("Archive Message 43 No Key")
        .wait_for()
        .await?;

    // The first one opens by itself.
    page.get_by_text("Inbox body content").wait_for().await?;

    // The other one has no import key, and can be skipped too.
    page.locator(".feed-split-row")
        .filter_has_text("Archive Message 43 No Key")
        .click()
        .await?;
    page.get_by_text("Archive body content").wait_for().await?;
    page.get_by_role("button", Some(NameMatch::exact("Skip")))
        .click()
        .await?;
    page.get_by_text("Skipped message").wait_for().await?;
    assert_eq!(*opened.lock().await, [item(42)?, item(43)?]);
    assert_eq!(*dismissed.lock().await, [[item(43)?]]);

    page.close().await
}

#[tokio::test]
async fn connected_accounts_feed_avoids_refetch_when_switching_status_filter() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let imap_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c021")?;
    let feed_calls = Arc::new(AtomicUsize::new(0));

    let me = signed_in_me_builder()
        .with_defaults(default_connected_account_defaults())
        .with_connected_accounts(vec![imap_connected_account_view(
            imap_id,
            "Personal Mail",
            vec!["INBOX", "Archive"],
        )])
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let feed_calls_route = Arc::clone(&feed_calls);
    page.route("**/api/connected-accounts/items/search", move |_| {
        let feed_calls_route = Arc::clone(&feed_calls_route);
        async move {
            feed_calls_route.fetch_add(1, Ordering::AcqRel);
            RouteAction::from_result((|| -> Result<RouteAction> {
                let inbox_hit = imap_feed_hit(
                    imap_id,
                    "Personal Mail",
                    42,
                    "Lee <lee@example.com>",
                    "Inbox Message 42",
                    Some("email:inbox-42"),
                )?;
                let mut skipped_hit = imap_feed_hit(
                    imap_id,
                    "Personal Mail",
                    43,
                    "Harvey <harvey@example.com>",
                    "Skipped Archive Message",
                    Some("email:archive-43"),
                )?;
                skipped_hit.import_status = EmailImportStatusWire::Dismissed;
                skipped_hit.unseen = false;
                Ok(RouteAction::json(EmailFeedResponse {
                    cached: false,
                    connected_accounts: vec![imap_connected_account_status(
                        imap_id,
                        "Personal Mail",
                        "INBOX",
                        2,
                        1,
                    )],
                    counts: EmailFeedCountsView {
                        new: 1,
                        imported: 0,
                        dismissed: 1,
                        archived: 0,
                        total: 2,
                    },
                    messages: vec![inbox_hit, skipped_hit],
                    next_cursor: None,
                }))
            })())
        }
    })
    .await?;

    page.route_json(
        "**/api/connected-accounts/items/preview",
        ItemPreviewView::Imap(GetEmailOutcomeView {
            connected_account_id: imap_id,
            connected_account_name: "Personal Mail".to_string(),
            folder: Some(SyncPart::try_new("INBOX")?),
            from: "Lee <lee@example.com>".to_string(),
            to: Some("alice@example.com".to_string()),
            cc: None,
            reply_to: None,
            subject: "Inbox Message 42".to_string(),
            date: Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 9, 0, 0)),
            message_id: None,
            external_key: ExternalKey::try_new("email:inbox-42")?,
            import_status: EmailImportStatusWire::New,
            existing_document_id: None,
            existing_space: None,
            body: "Inbox body content".to_string(),
            body_total_chars: 18,
            body_truncated: false,
            attachments: Vec::new(),
        }),
    )
    .await?;

    page.goto(&env.url("/?tab=feed")).await?;
    page.locator(".feed-split-row")
        .filter_has_text("Inbox Message 42")
        .wait_for()
        .await?;

    // Switching status filter must NOT trigger additional /api/connected-accounts/items/search fetches.
    page.get_by_role(
        "button",
        Some(NameMatch::contains(
            "Filter emails by keyword, status, folder, or attachments",
        )),
    )
    .click()
    .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("Skipped")))
        .click()
        .await?;
    page.locator(".feed-split-row")
        .filter_has_text("Skipped Archive Message")
        .wait_for()
        .await?;
    page.get_by_role(
        "button",
        Some(NameMatch::contains(
            "Filter emails by keyword, status, folder, or attachments",
        )),
    )
    .click()
    .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("^All")))
        .click()
        .await?;
    page.locator(".feed-split-row")
        .filter_has_text("Inbox Message 42")
        .wait_for()
        .await?;
    assert_eq!(feed_calls.load(Ordering::Acquire), 1);

    page.close().await
}

#[tokio::test]
async fn more_loads_past_imported_mails_and_undo_leaves_what_was_skipped_before() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let imap_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c022")?;
    let me = signed_in_me_builder()
        .with_defaults(default_connected_account_defaults())
        .with_connected_accounts(vec![imap_connected_account_view(
            imap_id,
            "Personal Mail",
            vec!["INBOX"],
        )])
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    let hit = |id, subject: &str, status| {
        anyhow::Ok(EmailFeedHitView {
            import_status: status,
            ..imap_feed_hit(
                imap_id,
                "Personal Mail",
                id,
                "Lee <lee@example.com>",
                subject,
                None,
            )?
        })
    };
    let answer = |messages: Vec<EmailFeedHitView>, next_cursor: Option<&str>| EmailFeedResponse {
        cached: false,
        connected_accounts: vec![imap_connected_account_status(
            imap_id,
            "Personal Mail",
            "INBOX",
            messages.len(),
            0,
        )],
        counts: EmailFeedCountsView::default(),
        messages,
        next_cursor: next_cursor.map(str::to_owned),
    };
    let first = answer(
        vec![
            hit(41, "Imported before", EmailImportStatusWire::Imported)?,
            hit(42, "Skipped before", EmailImportStatusWire::Dismissed)?,
        ],
        Some("page-2"),
    );
    let second = answer(
        vec![hit(43, "Older and new", EmailImportStatusWire::New)?],
        None,
    );
    page.route("**/api/connected-accounts/items/search", move |req| {
        let (first, second) = (first.clone(), second.clone());
        async move {
            match req.post_data_as::<ItemSearchPayload>() {
                Ok(asked) if asked.cursor.is_none() => RouteAction::json(first),
                Ok(asked) if asked.cursor.as_deref() == Some("page-2") => RouteAction::json(second),
                _ => RouteAction::json_status(400, api_error("Invalid ItemSearchPayload")),
            }
        }
    })
    .await?;
    page.route("**/api/connected-accounts/items/preview", |_| async {
        RouteAction::json_status(404, api_error("Not needed here"))
    })
    .await?;
    let dismissed = record_statuses(&page, "dismiss", EmailImportStatusWire::Dismissed).await?;
    let undismissed = record_statuses(&page, "undismiss", EmailImportStatusWire::New).await?;

    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_text("Nothing among the newest items")
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Load more")))
        .click()
        .await?;
    page.get_by_text("Older and new").first().wait_for().await?;

    page.get_by_role(
        "button",
        Some(NameMatch::contains(
            "Filter emails by keyword, status, folder, or attachments",
        )),
    )
    .click()
    .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("^All")))
        .click()
        .await?;
    page.get_by_text("Skipped before")
        .first()
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Select")))
        .click()
        .await?;
    for subject in ["Skipped before", "Older and new"] {
        let name = format!("Select {subject}");
        page.get_by_role("checkbox", Some(NameMatch::contains(name)))
            .click()
            .await?;
    }
    let bar = page.get_by_role("region", Some(NameMatch::contains("Batch email actions")));
    bar.get_by_role("button", Some(NameMatch::contains("Skip")))
        .click()
        .await?;
    page.get_by_text("Skipped 1 item(s).").wait_for().await?;
    assert_eq!(*dismissed.lock().await, [[item(43)?]]);
    page.get_by_role("button", Some(NameMatch::contains("Undo")))
        .click()
        .await?;
    page.get_by_text("Undid skip.").wait_for().await?;
    assert_eq!(*undismissed.lock().await, [[item(43)?]]);

    page.close().await
}

#[tokio::test]
async fn mails_skipped_during_a_reload_start_the_reload_again() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let imap_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000c023")?;
    let me = signed_in_me_builder()
        .with_defaults(default_connected_account_defaults())
        .with_connected_accounts(vec![imap_connected_account_view(
            imap_id,
            "Personal Mail",
            vec!["INBOX"],
        )])
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    let hit = |id, subject: &str| {
        imap_feed_hit(
            imap_id,
            "Personal Mail",
            id,
            "Lee <lee@example.com>",
            subject,
            None,
        )
    };
    let answer = |messages: Vec<EmailFeedHitView>, next_cursor: Option<&str>| EmailFeedResponse {
        cached: false,
        connected_accounts: vec![imap_connected_account_status(
            imap_id,
            "Personal Mail",
            "INBOX",
            messages.len(),
            0,
        )],
        counts: EmailFeedCountsView::default(),
        messages,
        next_cursor: next_cursor.map(str::to_owned),
    };
    let first = answer(
        vec![
            hit(51, "Not needed")?,
            hit(52, "Still new")?,
            hit(54, "Neither this")?,
        ],
        Some("page-2"),
    );
    let mut skipped = first.clone();
    [0, 2].into_iter().for_each(|row: usize| {
        skipped.messages[row].import_status = EmailImportStatusWire::Dismissed;
    });
    let second = answer(vec![hit(53, "Older and new")?], None);
    let reloads = Arc::new(AtomicUsize::new(0));
    let (started, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (counter, asked, gate) = (
        Arc::clone(&reloads),
        Arc::clone(&started),
        Arc::clone(&release),
    );
    page.route("**/api/connected-accounts/items/search", move |req| {
        let (first, skipped, second) = (first.clone(), skipped.clone(), second.clone());
        let (counter, asked, gate) = (Arc::clone(&counter), Arc::clone(&asked), Arc::clone(&gate));
        async move {
            let Ok(search) = req.post_data_as::<ItemSearchPayload>() else {
                return RouteAction::json_status(400, api_error("Invalid ItemSearchPayload"));
            };
            if search.cursor.is_some() {
                return RouteAction::json(second);
            }
            if !search.refresh {
                return RouteAction::json(first);
            }
            if counter.fetch_add(1, Ordering::AcqRel) == 0 {
                asked.notify_one();
                gate.notified().await;
                return RouteAction::json(first);
            }
            asked.notify_one();
            RouteAction::json(skipped)
        }
    })
    .await?;
    page.route("**/api/connected-accounts/items/preview", |_| async {
        RouteAction::json_status(404, api_error("Not needed here"))
    })
    .await?;
    let dismissed = Arc::new(Mutex::new(Vec::new()));
    let (seen, asked) = (Arc::clone(&dismissed), Arc::clone(&started));
    page.route("**/api/connected-accounts/items/dismiss", move |req| {
        let (seen, asked, release) = (Arc::clone(&seen), Arc::clone(&asked), Arc::clone(&release));
        async move {
            let Ok(payload) = req.post_data_as::<ItemsPayload>() else {
                return RouteAction::json_status(400, api_error("Invalid ItemsPayload"));
            };
            let mut seen = seen.lock().await;
            seen.push(payload.items);
            if seen.len() == 2 {
                // The old answer comes between the two mails. The page has to ask again.
                release.notify_one();
                asked.notified().await;
            }
            RouteAction::json(ItemsStatusResponse {
                import_statuses: vec![EmailImportStatusWire::Dismissed],
            })
        }
    })
    .await?;

    page.goto(&env.url("/?tab=feed")).await?;
    page.locator(".feed-split-row")
        .filter_has_text("Still new")
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Refresh feed")))
        .click()
        .await?;
    started.notified().await;
    page.get_by_role("button", Some(NameMatch::exact("Select")))
        .click()
        .await?;
    for subject in ["Not needed", "Neither this"] {
        let name = format!("Select {subject}");
        page.get_by_role("checkbox", Some(NameMatch::contains(name)))
            .click()
            .await?;
    }
    page.get_by_role("region", Some(NameMatch::contains("Batch email actions")))
        .get_by_role("button", Some(NameMatch::contains("Skip")))
        .click()
        .await?;
    page.get_by_text("Skipped 2 item(s).").wait_for().await?;
    assert_eq!(*dismissed.lock().await, [[item(51)?], [item(54)?]]);

    page.get_by_role("button", Some(NameMatch::exact("Load more")))
        .click()
        .await?;
    page.locator(".feed-split-row")
        .filter_has_text("Older and new")
        .wait_for()
        .await?;
    page.locator(".feed-split-row")
        .filter_has_text("Still new")
        .wait_for()
        .await?;
    // A third one only if the second answer was not there yet when the last mail was skipped.
    assert!(reloads.load(Ordering::Acquire) >= 2);

    page.close().await
}

#[tokio::test]
async fn narrow_mobile_viewports_avoid_horizontal_overflow_on_feed_and_connected_account_rule_forms()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-000000000950")?;
    let imap_connected_account =
        mail_connected_account_view(src_id, "Household Mail", vec!["INBOX"], |mail| {
            mail.sender_rules = vec![SenderRule {
                from_contains: "billing@utility.example".to_string(),
                subject_contains: None,
                tags: vec!["bills".to_string()],
            }];
        });

    let me = signed_in_me_builder()
        .with_defaults(default_connected_account_defaults())
        .with_connected_accounts(vec![imap_connected_account])
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let mut bill_hit = imap_feed_hit(
        src_id,
        "Household Mail",
        42,
        "Billing <billing@utility.example>",
        "Monthly utility bill statement with long subject line for mobile layout verification",
        Some("email:42"),
    )?;
    bill_hit.has_attachments = true;
    page.route_json(
        "**/api/connected-accounts/items/search",
        EmailFeedResponse {
            cached: false,
            connected_accounts: vec![imap_connected_account_status(
                src_id,
                "Household Mail",
                "INBOX",
                1,
                1,
            )],
            counts: EmailFeedCountsView {
                new: 1,
                imported: 0,
                dismissed: 0,
                archived: 0,
                total: 1,
            },
            messages: vec![bill_hit],
            next_cursor: None,
        },
    )
    .await?;

    assert_mobile_viewport_no_overflow(&page, &env, 320).await?;
    assert_mobile_viewport_no_overflow(&page, &env, 375).await?;
    assert_mobile_viewport_no_overflow(&page, &env, 820).await?;

    page.close().await
}

#[tokio::test]
async fn feed_renders_markdown_skips_inline_attachments_by_default_and_advances_after_skip()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000e101")?;

    let mut imap_connected_account =
        mail_connected_account_view(src_id, "Personal Mail", vec!["INBOX"], |mail| {
            mail.host = "imap.gmail.com".to_string();
        });
    imap_connected_account.last_sync_at =
        Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 9, 0, 0));
    imap_connected_account.consecutive_errors = 1;
    imap_connected_account.last_error = Some("Authentication failed".to_string());

    let me = signed_in_me_builder()
        .with_connected_accounts(vec![imap_connected_account])
        .build()?;

    let connected_account_status =
        imap_connected_account_status(src_id, "Personal Mail", "INBOX", 2, 2);

    let mut hit_alpha = imap_feed_hit(
        src_id,
        "Personal Mail",
        10,
        "Lee <lee@example.com>",
        "Invoice Alpha",
        Some("email:10"),
    )?;
    hit_alpha.date = Some(myctx_console_tests::fixtures::utc_ts(
        2026, 12, 20, 10, 0, 0,
    ));
    hit_alpha.message_id = Some("<a@example.com>".to_string());
    hit_alpha.size_bytes = 1024;
    hit_alpha.unseen = true;
    hit_alpha.has_attachments = true;

    let mut hit_beta = imap_feed_hit(
        src_id,
        "Personal Mail",
        11,
        "Harvey <harvey@example.com>",
        "Invoice Beta",
        Some("email:11"),
    )?;
    hit_beta.date = Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 9, 0, 0));
    hit_beta.message_id = Some("<b@example.com>".to_string());
    hit_beta.size_bytes = 1024;
    hit_beta.unseen = false;
    hit_beta.has_attachments = false;

    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json(
        "**/api/connected-accounts/items/search",
        EmailFeedResponse {
            cached: false,
            connected_accounts: vec![connected_account_status],
            counts: EmailFeedCountsView {
                new: 2,
                imported: 0,
                dismissed: 0,
                archived: 0,
                total: 2,
            },
            messages: vec![hit_alpha, hit_beta],
            next_cursor: None,
        },
    )
    .await?;
    let alpha = item(10)?;
    page.route("**/api/connected-accounts/items/preview", move |req| {
        let alpha = alpha.clone();
        async move {
            let Ok(payload) = req.post_data_as::<ItemPreviewPayload>() else {
                return RouteAction::json_status(400, api_error("Invalid ItemPreviewPayload"));
            };
            let is_alpha = payload.item == alpha;
            let subject = if is_alpha {
                "Invoice Alpha"
            } else {
                "Invoice Beta"
            };
            let attachments = if is_alpha {
                vec![
                    EmailAttachmentMetaView {
                        filename: "bill.pdf".to_string(),
                        mime_type: "application/pdf".to_string(),
                        size_bytes: 4096,
                        importable: true,
                        is_inline: false,
                    },
                    EmailAttachmentMetaView {
                        filename: "sig.png".to_string(),
                        mime_type: "image/png".to_string(),
                        size_bytes: 512,
                        importable: true,
                        is_inline: true,
                    },
                ]
            } else {
                Vec::new()
            };
            let Ok(external_key) =
                ExternalKey::try_new(if is_alpha { "email:10" } else { "email:11" })
            else {
                return RouteAction::Abort;
            };
            RouteAction::json(ItemPreviewView::Imap(GetEmailOutcomeView {
                connected_account_id: src_id,
                connected_account_name: "Personal Mail".to_string(),
                folder: None,
                from: "Lee <lee@example.com>".to_string(),
                to: Some("alice@example.com".to_string()),
                cc: None,
                reply_to: Some("billing@example.com".to_string()),
                subject: subject.to_string(),
                date: Some(myctx_console_tests::fixtures::utc_ts(
                    2026, 12, 20, 10, 0, 0,
                )),
                message_id: Some("<a@example.com>".to_string()),
                external_key,
                import_status: EmailImportStatusWire::New,
                existing_document_id: None,
                existing_space: None,
                body: "## Summary\n\nTotal due: **$42**".to_string(),
                body_total_chars: 30,
                body_truncated: false,
                attachments,
            }))
        }
    })
    .await?;
    record_statuses(&page, "dismiss", EmailImportStatusWire::Dismissed).await?;

    // Feed: Markdown body, inline attachment skipped by default, and auto-advance after Skip.
    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Summary")))
        .wait_for()
        .await?;
    page.get_by_text("1 of 2 selected").wait_for().await?;
    page.get_by_text("Inline image - skipped by default")
        .wait_for()
        .await?;
    page.locator("summary")
        .filter_has_text("Details")
        .click()
        .await?;
    page.get_by_text("billing@example.com").wait_for().await?;
    page.get_by_role("button", Some(NameMatch::exact("Skip")))
        .click()
        .await?;
    page.get_by_role("heading", Some(NameMatch::contains("Invoice Beta")))
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn mid_breakpoint_1000px_feed_hides_split_toggle_and_uses_select_mailbox() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000f501")?;

    let mut imap_connected_account =
        imap_connected_account_view(src_id, "Personal Mail", vec!["INBOX"]);
    imap_connected_account.last_sync_at =
        Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 22, 9, 0, 0));
    imap_connected_account.last_success_at =
        Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 22, 9, 0, 0));
    imap_connected_account.last_sync_count = 1;
    let me = signed_in_me_builder()
        .with_connected_accounts(vec![imap_connected_account])
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let mut dental_hit = imap_feed_hit(
        src_id,
        "Personal Mail",
        42,
        "Lee <lee@example.com>",
        "Dental receipt",
        Some("email:42"),
    )?;
    dental_hit.date = Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 23, 9, 0, 0));
    page.route_json(
        "**/api/connected-accounts/items/search",
        EmailFeedResponse {
            cached: false,
            connected_accounts: vec![imap_connected_account_status(
                src_id,
                "Personal Mail",
                "INBOX",
                1,
                1,
            )],
            counts: EmailFeedCountsView {
                new: 1,
                imported: 0,
                dismissed: 0,
                archived: 0,
                total: 1,
            },
            messages: vec![dental_hit],
            next_cursor: None,
        },
    )
    .await?;

    page.set_viewport_size(1000, 860).await?;
    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_text(NameMatch::exact("Dental receipt"))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Select mailbox")))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role(
            "button",
            Some(NameMatch::contains("Switch to full-width table")),
        )
        .count()
        .await?,
        0
    );
    assert_eq!(
        page.get_by_role(
            "button",
            Some(NameMatch::contains("Show split preview pane")),
        )
        .count()
        .await?,
        0
    );

    page.close().await
}

#[tokio::test]
async fn narrow_feed_filter_menu_orders_folder_before_attachments_and_renders_active_chips_inside_collection_canvas()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_id = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000f599")?;

    let mut imap_connected_account =
        imap_connected_account_view(src_id, "Personal Mail", vec!["INBOX", "Receipts"]);
    imap_connected_account.last_sync_at =
        Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 22, 9, 0, 0));
    imap_connected_account.last_success_at =
        Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 22, 9, 0, 0));
    imap_connected_account.last_sync_count = 1;
    let me = signed_in_me_builder()
        .with_connected_accounts(vec![imap_connected_account])
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let mut dental_hit = imap_feed_hit(
        src_id,
        "Personal Mail",
        42,
        "Lee <lee@example.com>",
        "Dental receipt",
        Some("email:42"),
    )?;
    dental_hit.date = Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 23, 9, 0, 0));
    page.route_json(
        "**/api/connected-accounts/items/search",
        EmailFeedResponse {
            cached: false,
            connected_accounts: vec![imap_connected_account_status(
                src_id,
                "Personal Mail",
                "INBOX",
                1,
                1,
            )],
            counts: EmailFeedCountsView {
                new: 1,
                imported: 0,
                dismissed: 0,
                archived: 0,
                total: 1,
            },
            messages: vec![dental_hit],
            next_cursor: None,
        },
    )
    .await?;

    page.set_viewport_size(720, 860).await?;
    page.goto(&env.url(&format!("/?tab=feed&connected_account={src_id}")))
        .await?;
    page.get_by_text(NameMatch::exact("Dental receipt"))
        .wait_for()
        .await?;

    page.get_by_role("button", Some(NameMatch::regex("Filter")))
        .click()
        .await?;
    page.locator(".menu-popover .menu-group-label")
        .first()
        .wait_for()
        .await?;
    let group_labels = page
        .eval_json(
            "Array.from(document.querySelectorAll('.menu-popover .menu-group-label'), (el) => el.textContent ?? '')",
        )
        .await?;
    assert_eq!(group_labels, json!(["Status", "Folder", "Attachments"]));
    let inbox_item = page.get_by_role("menuitem", Some(NameMatch::exact("INBOX")));
    let inbox_class = inbox_item.get_attribute("class").await?.unwrap_or_default();
    assert!(
        inbox_class
            .split_whitespace()
            .any(|c| c == "menu-item-checked"),
        "expected menu-item-checked class on INBOX menuitem, got: {inbox_class}"
    );
    page.get_by_role("menuitem", Some(NameMatch::exact("Receipts")))
        .click()
        .await?;

    // Active filter chips must render inside .collection-canvas below .collection-filterbar, not in .feed-split-strip.
    assert_eq!(page.locator(".feed-split-strip").count().await?, 0);
    assert_eq!(
        page.locator(".collection-canvas .collection-active-chips")
            .count()
            .await?,
        1
    );
    page.locator(".collection-canvas .active-filter-pill")
        .filter_has_text("Folder: Receipts")
        .wait_for()
        .await?;

    // Switching to Skipped with no skipped items hides Select and uses flush-empty-action + exact copy.
    page.get_by_role("button", Some(NameMatch::regex("Filter")))
        .click()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::exact("Skipped")))
        .click()
        .await?;
    page.locator(".flush-empty-action").wait_for().await?;
    page.get_by_text(NameMatch::exact("No skipped emails"))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::exact("Select")))
            .count()
            .await?,
        0
    );

    page.close().await
}

#[tokio::test]
async fn desktop_feed_select_mode_renders_split_import_bar_and_toggles_row_selection() -> Result<()>
{
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_pl = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000f602")?;
    let _imported_payloads = setup_paperless_clinic_routes(&page, src_pl).await?;

    // Desktop Select mode shows quiet-checkbox and split destination Import button inside collection-canvas.
    page.set_viewport_size(1280, 860).await?;
    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_text(NameMatch::exact("Clinic Lab Summary"))
        .first()
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Select")))
        .click()
        .await?;
    let batch_region = page.get_by_role("region", Some(NameMatch::contains("Batch email actions")));
    batch_region.wait_for().await?;
    assert_eq!(
        page.locator(".collection-canvas .feed-batch-bar")
            .count()
            .await?,
        1
    );
    assert_eq!(batch_region.locator(".split-btn-group").count().await?, 1);
    let row_checkbox = page.get_by_role(
        "checkbox",
        Some(NameMatch::contains("Select Clinic Lab Summary")),
    );
    row_checkbox.click().await?;
    assert_eq!(
        row_checkbox.get_attribute("aria-checked").await?.as_deref(),
        Some("true")
    );
    page.get_by_role("button", Some(NameMatch::exact("Clear")))
        .click()
        .await?;

    page.close().await
}

#[tokio::test]
async fn narrow_paperless_feed_reader_uses_single_topbar_2_radio_attachment_mode_and_mobile_triage_dock()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_pl = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000f602")?;
    let imported_payloads = setup_paperless_clinic_routes(&page, src_pl).await?;

    // Narrow viewport (720px) focused Paperless reader: single canvas-topbar, NO mobile topbar,
    // Tags/Created rows, 2-radio Attachment mode, sticky bottom dock.
    page.set_viewport_size(720, 860).await?;
    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_text(NameMatch::exact("Clinic Lab Summary"))
        .first()
        .click()
        .await?;
    page.locator(".feed-kv-val")
        .filter_has_text("Riverview Clinic")
        .wait_for()
        .await?;
    // The day of the document, without a time of day that would move it in another time zone.
    page.locator(".feed-kv-val")
        .filter_has_text("2026-12-21 \u{00B7} Home Paperless")
        .wait_for()
        .await?;
    assert_eq!(page.locator("header.mobile-topbar").count().await?, 0);
    assert_eq!(page.locator("header.canvas-topbar").count().await?, 1);
    assert!(page.locator(".mobile-triage-dock").is_visible().await?);
    page.get_by_text(NameMatch::exact("#health"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::exact("#insurance"))
        .wait_for()
        .await?;

    let radio_group = page.get_by_role(
        "radiogroup",
        Some(NameMatch::contains("Paperless PDF storage")),
    );
    let ref_radio = radio_group.get_by_role("radio", Some(NameMatch::regex("Reference only")));
    let copy_radio = radio_group.get_by_role(
        "radio",
        Some(NameMatch::regex("Also save the PDF as a file")),
    );
    assert_eq!(
        copy_radio.get_attribute("aria-checked").await?.as_deref(),
        Some("true")
    );
    assert_eq!(
        ref_radio.get_attribute("aria-checked").await?.as_deref(),
        Some("false")
    );
    ref_radio.click().await?;
    assert_eq!(
        ref_radio.get_attribute("aria-checked").await?.as_deref(),
        Some("true")
    );
    page.locator(".mobile-triage-dock .split-btn-main")
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Imported into alice"))
        .wait_for()
        .await?;
    let payloads = imported_payloads.lock().await.clone();
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0].save_files, Some(false));
    assert_eq!(payloads[0].items, [item(99)?]);

    page.close().await
}

#[tokio::test]
async fn the_id_of_a_password_manager_shows_the_whole_feed() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mail = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000e301")?;
    let vault = ConnectedAccountUuid::parse("01950000-0000-7000-8000-00000000e302")?;
    let me = signed_in_me_builder()
        .with_connected_accounts(vec![
            imap_connected_account_view(mail, "Personal Mail", vec!["INBOX"]),
            bitwarden_connected_account_view(vault, "Bitwarden"),
        ])
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    let asked = Arc::new(Mutex::new(Vec::new()));
    let asked_route = asked.clone();
    page.route("**/api/connected-accounts/items/search", move |req| {
        let asked = asked_route.clone();
        async move {
            let Ok(payload) = req.post_data_as::<ItemSearchPayload>() else {
                return RouteAction::json_status(400, api_error("Invalid ItemSearchPayload"));
            };
            asked.lock().await.push(payload.connected_account_id);
            RouteAction::json(EmailFeedResponse {
                cached: false,
                connected_accounts: Vec::new(),
                counts: EmailFeedCountsView::default(),
                messages: Vec::new(),
                next_cursor: None,
            })
        }
    })
    .await?;

    page.goto(&env.url(&format!("/?tab=feed&connected_account={vault}")))
        .await?;
    page.get_by_text("All caught up").wait_for().await?;
    let rail = page.locator(".rail-child-item");
    rail.filter_has_text("Personal Mail").wait_for().await?;
    assert_eq!(rail.filter_has_text("Bitwarden").count().await?, 0);
    let asked = asked.lock().await;
    assert!(!asked.is_empty());
    assert!(asked.iter().all(Option::is_none));

    page.close().await
}
