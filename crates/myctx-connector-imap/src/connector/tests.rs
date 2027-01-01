use anyhow::Result;
use myctx_connector_api::Limits;
use myctx_net_guard::Host;
use rstest::rstest;

use super::*;
use crate::place::{ImapUid, ImapUidValidity};
use crate::{
    FetchedMessage, FolderFetchResult, ImapSearchHit, ImapSearchResult, LiveImapTransport,
};

fn connected_account() -> MailConnector {
    MailConnector::new(Arc::new(LiveImapTransport))
}

fn parse(
    raw: &[u8],
    files: Option<bool>,
    only_files: Option<&[usize]>,
) -> Result<Mail, ConnectorError> {
    let files = Files::wished(&Wish {
        files,
        only_files: only_files.map(<[usize]>::to_vec),
        ..Wish::default()
    })?;
    Mail::of(&read(raw)?, &files, 1024)
}

#[test]
fn selective_attachment_indices_filtering_validation_and_backward_compat() -> Result<()> {
    // 1. Validation & deterministic deduplication
    let only = |indices: &[usize]| {
        Files::wished(&Wish {
            only_files: Some(indices.to_vec()),
            ..Wish::default()
        })
    };
    assert_eq!(only(&[2, 0, 2, 1])?, Files::Only(vec![0, 1, 2]));
    assert_eq!(only(&[])?, Files::Only(vec![]));
    assert_eq!(only(&[0; 64])?, Files::Only(vec![0]));
    assert!(matches!(only(&[0; 65]), Err(ConnectorError::Invalid(_))));

    // 2. Email with: [0] tool.exe (non-importable), [1] logo.png (inline), [2] receipt.pdf (regular)
    let raw_multi = concat!(
        "From: Vendor <billing@vendor.example>\r\n",
        "To: Alice <alice@example.com>\r\n",
        "Subject: Order Receipt\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"B\"\r\n",
        "\r\n",
        "--B\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n",
        "Thanks for your order.\r\n",
        "--B\r\n",
        "Content-Type: application/octet-stream; name=\"tool.exe\"\r\n",
        "Content-Disposition: attachment; filename=\"tool.exe\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "TVqQAAMAAAA=\r\n",
        "--B\r\n",
        "Content-Type: image/png; name=\"logo.png\"\r\n",
        "Content-Disposition: inline; filename=\"logo.png\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "iVBORw0KGgo=\r\n",
        "--B\r\n",
        "Content-Type: application/pdf; name=\"receipt.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"receipt.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--B--\r\n"
    );

    // Select only regular PDF at index 2 (skipping inline logo at index 1)
    let parsed_pdf_only = parse(raw_multi.as_bytes(), None, Some(&[2]))?;
    assert_eq!(parsed_pdf_only.attachments.len(), 1);
    assert_eq!(parsed_pdf_only.attachments[0].filename, "receipt.pdf");

    // Duplicate & unordered indices deduplicate into deterministic MIME order
    let parsed_dedup = parse(raw_multi.as_bytes(), None, Some(&[2, 1, 2]))?;
    let names_dedup: Vec<&str> = parsed_dedup
        .attachments
        .iter()
        .map(|a| a.filename.as_str())
        .collect();
    assert_eq!(names_dedup, vec!["logo.png", "receipt.pdf"]);

    // Selecting disallowed .exe at index 0 still enforces magic-byte safety guard (0 saved)
    let parsed_exe = parse(raw_multi.as_bytes(), None, Some(&[0]))?;
    assert!(parsed_exe.attachments.is_empty());

    // Some(vec![]) imports zero attachments even when save_attachments is None or Some(true)
    let parsed_empty_none = parse(raw_multi.as_bytes(), None, Some(&[]))?;
    assert!(parsed_empty_none.attachments.is_empty());
    let parsed_empty_true = parse(raw_multi.as_bytes(), Some(true), Some(&[]))?;
    assert!(parsed_empty_true.attachments.is_empty());

    // Out-of-range index returns invalid input with "Invalid attachment index"
    let Err(oor_err) = parse(raw_multi.as_bytes(), None, Some(&[3])) else {
        anyhow::bail!("expected invalid input for out-of-range attachment index");
    };
    assert!(matches!(oor_err, ConnectorError::Invalid(_)));
    assert!(
        oor_err.to_string().contains("Invalid attachment index"),
        "unexpected error message: {oor_err}"
    );

    // Zero-attachment email: Some(&[]) succeeds; Some(&[0]) is invalid
    let raw_plain = "From: a@example.com\r\nSubject: Plain\r\n\r\nHello.\r\n";
    assert!(
        parse(raw_plain.as_bytes(), None, Some(&[]))?
            .attachments
            .is_empty()
    );
    let Err(plain_oor) = parse(raw_plain.as_bytes(), None, Some(&[0])) else {
        anyhow::bail!("expected invalid input for index 0 on email without attachments");
    };
    assert!(matches!(plain_oor, ConnectorError::Invalid(_)));
    assert!(plain_oor.to_string().contains("Invalid attachment index"));

    // Backward-compatible None preserves save_attachments (None/true -> all importable, false -> none)
    let parsed_compat_default = parse(raw_multi.as_bytes(), None, None)?;
    assert_eq!(parsed_compat_default.attachments.len(), 2);
    let parsed_compat_true = parse(raw_multi.as_bytes(), Some(true), None)?;
    assert_eq!(parsed_compat_true.attachments.len(), 2);
    let parsed_compat_false = parse(raw_multi.as_bytes(), Some(false), None)?;
    assert!(parsed_compat_false.attachments.is_empty());
    Ok(())
}

/// A person chooses files by their number in the preview.
#[test]
fn a_file_has_the_same_number_in_the_preview_and_the_import() -> Result<()> {
    let part = |name: usize| {
        let (kind, bytes) = match name % 3 {
            0 => ("application/octet-stream", "TVqQAAMAAAA="),
            _ => ("application/pdf", "JVBERi0xLjQKJSB0ZXN0Cg=="),
        };
        format!(
            "--B\r\nContent-Type: {kind}; name=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{bytes}\r\n"
        )
    };
    let raw = format!(
        "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nHi\r\n{}--B--\r\n",
        (0..25).map(part).collect::<String>()
    );
    let raw = raw.as_bytes();
    let names = |only: Option<&[usize]>| -> Result<Vec<String>> {
        let files = parse(raw, None, only)?.attachments;
        Ok(files.into_iter().map(|file| file.filename).collect())
    };
    let shown: Vec<_> = list_files(&read(raw)?, 1024)
        .into_iter()
        .map(|file| (file.filename, file.importable, file.size_bytes))
        .collect();
    let expected: Vec<_> = (0..20)
        .map(|name| match name % 3 {
            0 => (name.to_string(), false, 8),
            _ => (format!("{name}.pdf"), true, 16),
        })
        .collect();
    assert_eq!(shown, expected);
    // Only 20 have a number, and at most 10 are saved.
    assert_eq!(names(Some(&[0, 1, 19]))?, ["1.pdf", "19.pdf"]);
    let refused = parse(raw, None, Some(&[20])).map(|_| ());
    assert!(
        matches!(&refused, Err(ConnectorError::Invalid(text)) if text.contains("20 attachment(s)")),
        "{refused:?}"
    );
    let ten =
        ["1", "2", "4", "5", "7", "8", "10", "11", "13", "14"].map(|name| format!("{name}.pdf"));
    assert_eq!(names(None)?, ten);
    let all: Vec<usize> = (0..20).collect();
    assert_eq!(names(Some(&all))?, ten);
    Ok(())
}

#[test]
fn an_item_of_a_list_knows_its_import_key() -> Result<()> {
    let mailbox = ConnectedAccountUuid::now_v7();
    let key = |hash: Option<&str>| {
        let mut item = serde_json::json!({ "folder": "INBOX", "uid": 7, "uidvalidity": 9001 });
        if let Some(hash) = hash {
            item["hash"] = hash.into();
        }
        connected_account().key(mailbox, &ItemRef::of(&item)?)
    };
    let hash = "0123456789abcdef01234567";
    let expected = format!("email:{}:{hash}", mailbox.as_uuid().simple());
    assert_eq!(
        key(Some(hash))?.as_deref().map(String::as_str),
        Some(expected.as_str())
    );
    assert!(key(None)?.is_none());
    [
        "0123456789ABCDEF01234567",
        "0123456789abcdef0123456",
        "0123456789abcdef012345678",
        " 123456789abcdef01234567",
        "0123456789abcdef0123456\n",
        "0123456789abcdef0123456g",
        "",
    ]
    .into_iter()
    .for_each(|bad| assert!(key(Some(bad)).is_err(), "{bad:?}"));
    Ok(())
}

/// Every saved login names this text, and the database has the settings of all versions.
#[test]
fn settings_of_an_old_version_can_be_read() -> Result<()> {
    let old =
        serde_json::json!({ "host": " IMAP.example.com", "port": 993, "tls_mode": "implicit" });
    let settings = connected_account().read_settings(old)?;
    assert_eq!(
        settings.endpoint.to_string(),
        "imap:imap.example.com:993:implicit"
    );
    assert_eq!(settings.parts, [SyncPart::try_new("INBOX")?]);
    assert_eq!(
        connected_account().read_settings(settings.saved.clone())?,
        settings
    );
    Ok(())
}

#[test]
fn a_login_of_another_kind_is_refused() -> Result<()> {
    let token = Login::of(&serde_json::json!({ "api_token": "horse-battery" }))?;
    let refused = connected_account().check_login(&token);
    assert!(
        matches!(&refused, Err(ConnectorError::Invalid(text)) if !text.contains("horse-battery")),
        "{refused:?}"
    );
    Ok(())
}

/// A folder with the mails 10 and 11 and a mail 12 that is too big.
struct Folder;

impl ImapTransport for Folder {
    fn test_and_list_folders<'a>(
        &'a self,
        _cfg: &'a MailSettings,
        _creds: &'a MailLogin,
        _allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<Vec<String>, ConnectorError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn fetch_folder<'a>(
        &'a self,
        _cfg: &'a MailSettings,
        _creds: &'a MailLogin,
        _folder: &'a ImapFolder,
        _cursor: Option<&'a ImapCursor>,
        _max_message_bytes: usize,
        _allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<FolderFetchResult, ConnectorError>> {
        Box::pin(async {
            let messages = [10, 11].into_iter().filter_map(ImapUid::new);
            Ok(FolderFetchResult {
                uidvalidity: ImapUidValidity::new(9001),
                highest_seen_uid: ImapUid::new(12),
                messages: messages
                    .map(|uid| FetchedMessage {
                        uid,
                        raw_rfc822: b"Subject: Hi\r\n\r\nHello\r\n".to_vec(),
                    })
                    .collect(),
                skipped_oversized: 1,
            })
        })
    }

    fn search_messages<'a>(
        &'a self,
        _cfg: &'a MailSettings,
        _creds: &'a MailLogin,
        req: &'a ImapSearchRequest,
        _allowed_private_hosts: &'a [Host],
    ) -> BoxFuture<'a, Result<ImapSearchResult, ConnectorError>> {
        Box::pin(async {
            let older: Vec<_> = [12, 11, 10]
                .into_iter()
                .filter_map(ImapUid::new)
                .filter(|uid| req.before_uid.is_none_or(|before| *uid < before))
                .collect();
            Ok(ImapSearchResult {
                folder: ImapFolder::parse_or_inbox("").map_err(anyhow::Error::from)?,
                uidvalidity: ImapUidValidity::new(9001),
                total_matches: older.len(),
                messages: older
                    .into_iter()
                    .take(req.limit)
                    .map(|uid| ImapSearchHit {
                        uid,
                        raw_headers: format!("Subject: Mail {uid}\r\n\r\n").into_bytes(),
                        size_bytes: 100,
                        unseen: false,
                    })
                    .collect(),
            })
        })
    }
}

async fn with_folder(
    test: impl AsyncFnOnce(&MailConnector, &Connection<'_>) -> Result<()>,
) -> Result<()> {
    let connected_account = MailConnector::new(Arc::new(Folder));
    let settings =
        connected_account.check_settings(serde_json::json!({ "host": "imap.example.com" }))?;
    let login = serde_json::json!({ "username": "alice@example.com", "password": "horse-battery" });
    let connection = Connection {
        id: ConnectedAccountUuid::now_v7(),
        name: &ConnectedAccountName::try_new("Mail")?,
        settings: &settings.saved,
        login: &connected_account.check_login(&Login::of(&login)?)?,
        limits: &Limits {
            allowed_private_hosts: Vec::new(),
            max_item_bytes: 1024,
            max_file_bytes: 1024,
        },
    };
    test(&connected_account, &connection).await
}

#[tokio::test]
async fn a_list_goes_on_below_the_oldest_mail_of_the_page() -> Result<()> {
    with_folder(async |connected_account, connection| {
        let page = async |after| {
            let query = Query {
                folder: None,
                text: None,
                from: None,
                since: None,
                before: None,
                after,
                limit: 2,
            };
            connected_account.list(connection, &query).await
        };
        let place =
            |uidvalidity: u32| serde_json::json!({ "uidvalidity": uidvalidity, "before_uid": 11 });
        let first = page(None).await?;
        assert_eq!((first.items.len(), &first.next), (2, &Some(place(9001))));
        let last = page(first.next).await?;
        assert_eq!((last.items.len(), last.next), (1, None));
        let other_mailbox = page(Some(place(9002))).await;
        assert!(matches!(other_mailbox, Err(ConnectorError::Changed(_))));
        let wrong = page(Some(serde_json::json!({ "page": 2 }))).await;
        assert!(matches!(wrong, Err(ConnectorError::Invalid(_))));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn the_place_after_each_mail_is_its_own_number() -> Result<()> {
    with_folder(async |connected_account, connection| {
        let place = |uid: u32| serde_json::json!({ "uidvalidity": 9001, "last_uid": uid });
        let inbox = SyncPart::try_new("INBOX")?;
        let news = connected_account
            .find_new(connection, &inbox, Some(&place(9)))
            .await?;
        let places: Vec<_> = news.items.into_iter().map(|item| item.place).collect();
        assert_eq!(places, [place(10), place(11)]);
        assert_eq!(news.place, place(12));
        assert_eq!(news.skipped_oversized, 1);
        Ok(())
    })
    .await
}

/// The rights need the same keys, whether the server sent the text or not.
#[test]
fn a_mail_of_a_thread_has_the_same_keys_without_its_text() -> Result<()> {
    let id = ConnectedAccountUuid::now_v7();
    let found = |uid: u32, raw: &str, with_text: bool| -> Result<_> {
        let (headers, _) = raw.split_once("\r\n\r\n").context("no text")?;
        Ok(FoundMail {
            place: ImapMessageFetchRef::try_new("INBOX", uid, 42)?,
            raw_headers: format!("{headers}\r\n\r\n").into_bytes(),
            raw: with_text.then(|| raw.as_bytes().to_vec()),
        })
    };
    let message = |mail| thread_message(id, mail, 1024)?.context("no message");
    let named = "From: bob@example.com\r\nSubject: Trip\r\nMessage-ID: <b@example.com>\r\n\
                 References: <a@example.com>\r\n\r\nHello";
    let (whole, headers) = (
        message(found(10, named, true)?)?,
        message(found(10, named, false)?)?,
    );
    assert_eq!((whole.has_text, headers.has_text), (true, false));
    assert_eq!(
        (whole.preview.text.trim(), headers.preview.text.as_str()),
        ("Hello", "")
    );
    assert_eq!(whole.item, headers.item);
    assert_eq!(whole.preview.key, headers.preview.key);
    assert_eq!(whole.preview.saved_keys, headers.preview.saved_keys);
    // An assistant can hide it without another question to the server.
    assert_eq!(
        connected_account().key(id, &headers.item)?,
        Some(headers.preview.key)
    );

    // Without an ID, the key needs the text. Then the others still come, but not if somebody asked for this one.
    let unnamed = "From: bob@example.com\r\nReferences: <a@example.com>\r\n\r\nHello";
    let thread = |asked: u32, with_text: bool| -> Result<_> {
        let mails = vec![found(11, unnamed, with_text)?, found(10, named, true)?];
        let asked = ImapMessageFetchRef::try_new("INBOX", asked, 42)?;
        let complete = true;
        Ok(read_thread(
            id,
            &asked,
            FoundConversation { mails, complete },
            1024,
        ))
    };
    let whole = thread(10, true)??;
    assert_eq!((whole.messages.len(), whole.complete), (2, true));
    let part = thread(10, false)??;
    assert_eq!((part.messages.len(), part.complete), (1, false));
    assert_eq!(part.messages[0].item, headers.item);
    let unknown = thread(11, false)?;
    assert!(
        matches!(unknown, Err(ConnectorError::Invalid(_))),
        "{unknown:?}"
    );
    Ok(())
}

#[rstest]
#[case::unavailable(
    ConnectorError::Unavailable(Failure {
        reason: Reason::Tls,
        error: anyhow::Error::msg("unknown issuer").context("TLS handshake failed"),
    }),
    Reason::Tls,
    "TLS handshake failed",
    "unknown issuer"
)]
#[case::other(
    anyhow::Error::msg("broken pipe").context("no list").into(),
    Reason::Other,
    "no list",
    "broken pipe"
)]
fn a_failed_test_keeps_its_cause_for_the_log(
    #[case] err: ConnectorError,
    #[case] reason: Reason,
    #[case] shown: &str,
    #[case] cause: &str,
) -> Result<()> {
    let name = ConnectedAccountName::try_new("Home")?;
    let ConnectorError::Unavailable(failed) = failed_test(&name, err) else {
        anyhow::bail!("another kind of error");
    };
    assert_eq!(failed.reason, reason);
    assert_eq!(
        failed.to_string(),
        format!("IMAP test failed for {name:?}: {shown}")
    );
    // The cause comes after the text, which already says what failed.
    assert_eq!(
        format!("{:#}", failed.error),
        format!("IMAP test failed for {name:?}: {shown}: {shown}: {cause}")
    );
    Ok(())
}
