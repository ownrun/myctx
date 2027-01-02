use anyhow::{Context as _, Result};
use myctx_types::{ImapFolder, MailSubject, RecordText};

use super::*;
use crate::place::{ImapUid, ImapUidValidity};

fn written() -> Result<WrittenMail> {
    Ok(WrittenMail {
        to: Vec::new(),
        cc: vec![MailAddress::try_new("copy@example.com")?],
        subject: None,
        text: RecordText::try_entered("Yes.\n.\n\nTwo  spaces.\n")?,
        answers: None,
    })
}

fn sender() -> Result<MailAddress> {
    Ok(MailAddress::try_new("alice@example.com")?)
}

fn original() -> Result<FetchedSingleMessage> {
    let raw = concat!(
        "From: Bob <bob@example.com>\r\n",
        "Reply-To: team@example.com, office@example.com\r\n",
        "Subject: Lunch\r\nMessage-ID: <one@example.com>\r\n\r\n",
        "Do not include this."
    );
    Ok(FetchedSingleMessage {
        folder: ImapFolder::try_new("INBOX")?,
        uid: ImapUid::try_new(1)?,
        uidvalidity: ImapUidValidity::try_new(2)?,
        size_bytes: raw.len(),
        raw_rfc822: raw.as_bytes().to_vec(),
    })
}

#[test]
fn the_preview_and_bytes_have_the_same_resolved_addresses_and_subject() -> Result<()> {
    let account = ConnectedAccountUuid::now_v7();
    let ready = answer(account, None, original()?, 1024, written()?, sender()?)?;
    assert!(!ready.answered_keys.is_empty());
    let (preview, raw) = ready.mail?.into_parts();
    let headers = Headers::parse(&raw);
    let addresses = |list: &[myctx_email::Address]| -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    };
    assert_eq!(preview.from, sender()?);
    assert_eq!(addresses(&headers.from), [preview.from.to_string()]);
    assert_eq!(
        preview.to,
        [
            MailAddress::try_new("team@example.com")?,
            MailAddress::try_new("office@example.com")?,
        ]
    );
    let to: Vec<_> = preview.to.iter().map(ToString::to_string).collect();
    assert_eq!(addresses(&headers.to), to);
    assert_eq!(preview.cc, written()?.cc);
    assert_eq!(addresses(&headers.cc), [preview.cc[0].to_string()]);
    assert_eq!(preview.subject, Some(MailSubject::try_new("Re: Lunch")?));
    assert_eq!(headers.subject.as_deref(), Some("Re: Lunch"));
    assert_eq!(headers.in_reply_to[0].as_ref(), "one@example.com");
    assert_eq!(preview.text, written()?.text);
    assert!(!std::str::from_utf8(&raw)?.contains("Do not include this."));
    let restored: MailPreview = serde_json::from_slice(&serde_json::to_vec(&preview)?)?;
    assert_eq!(restored.text, preview.text);
    Ok(())
}

#[test]
fn new_mail_needs_recipients_and_preserves_all_the_text() -> Result<()> {
    let mut mail = written()?;
    assert!(OutgoingMail::compose(mail.clone(), sender()?, None).is_err());
    mail.to.push(MailAddress::try_new("bob@example.com")?);
    let body = "A long line. ".repeat(100_000);
    mail.text = RecordText::try_entered(body.as_str())?;
    let (preview, raw) = OutgoingMail::compose(mail, sender()?, None)?.into_parts();
    assert_eq!(preview.text.as_ref().expose(), body);
    assert!(preview.subject.is_none());
    assert!(Headers::parse(&raw).in_reply_to.is_empty());
    Ok(())
}

#[test]
fn a_reply_checks_the_original_and_counts_the_resolved_addresses() -> Result<()> {
    let account = ConnectedAccountUuid::now_v7();
    let mut mail = written()?;
    let copy = mail.cc.first().context("no copy")?.clone();
    mail.cc = vec![copy.clone(); MAX_MAIL_ADDRESSES - 2];
    let prepared = answer(account, None, original()?, 1024, mail.clone(), sender()?)?;
    assert_eq!(prepared.mail?.preview.to.len(), 2);
    mail.cc.push(copy);
    let prepared = answer(account, None, original()?, 1024, mail.clone(), sender()?)?;
    assert!(!prepared.answered_keys.is_empty());
    assert!(matches!(prepared.mail, Err(ConnectorError::Invalid(_))));

    mail.to.push(MailAddress::try_new("bob@example.com")?);
    mail.subject = Some(MailSubject::try_new("Another time")?);
    let ready = answer(account, None, original()?, 1024, mail.clone(), sender()?)?;
    let preview = ready.mail?.preview;
    assert_eq!(preview.to, mail.to);
    assert_eq!(preview.subject, mail.subject);

    let key =
        ExternalKey::try_new("email:00000000000000000000000000000001:000000000000000000000001")?;
    let changed = answer(account, Some(&key), original()?, 1024, mail, sender()?)?;
    assert!(!changed.answered_keys.is_empty());
    assert!(matches!(changed.mail, Err(ConnectorError::NotFound)));
    Ok(())
}
