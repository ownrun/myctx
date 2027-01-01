use anyhow::{Context as _, Result};

use super::*;
use crate::place::ImapUid;

struct ThreadHeaders<'a> {
    message_id: Option<&'a str>,
    in_reply_to: Option<&'a str>,
    references: &'a [&'a str],
}

fn listed(
    connected_account_id: ConnectedAccountUuid,
    uid: u32,
    date: &str,
    from: &str,
    subject: &str,
    headers: ThreadHeaders<'_>,
) -> Result<Listed> {
    let date: jiff::Timestamp = date.parse()?;
    let id = |name: &str, id: Option<&str>| {
        id.map(|id| format!("{name}: <{id}>\r\n"))
            .unwrap_or_default()
    };
    let references: String = (headers.references.iter())
        .map(|reference| format!("<{reference}> "))
        .collect();
    let raw_headers = [
        format!("From: {from}\r\nTo: Alice <alice@example.com>\r\nSubject: {subject}\r\n"),
        date.strftime("Date: %a, %d %b %Y %H:%M:%S +0000\r\n")
            .to_string(),
        id("Message-ID", headers.message_id),
        id("In-Reply-To", headers.in_reply_to),
        format!("References: {references}\r\n\r\n"),
    ];
    let hit = ImapSearchHit {
        uid: ImapUid::try_new(uid)?,
        raw_headers: raw_headers.concat().into_bytes(),
        size_bytes: 1024,
        unseen: false,
    };
    let folder = ImapFolder::try_new("INBOX")?;
    Ok(Listed::new(
        connected_account_id,
        &folder,
        ImapUidValidity::try_new(9001)?,
        hit,
    )?)
}

fn uids(item: &ListedItem) -> Result<Vec<u32>> {
    let conversation = item.conversation.as_ref().context("not a conversation")?;
    conversation
        .members
        .iter()
        .map(|member| Ok(member.item.read::<ImapMessageFetchRef>()?.uid.get()))
        .collect()
}

#[test]
fn union_find_groups_multi_reply_chains_and_subject_fallbacks() -> Result<()> {
    let src_a = ConnectedAccountUuid::now_v7();

    // 1. Primary RFC 5322 3-message chain in src_a (supplied out-of-order!)
    let m3 = listed(
        src_a,
        30,
        "2026-12-12T14:00:00Z",
        "Dr. Elena Rossi <elena@clinic.example>",
        "Re: Well-Visit Summary",
        ThreadHeaders {
            message_id: Some("reply-2@clinic.example"),
            in_reply_to: Some("reply-1@example.com"),
            references: &["root@clinic.example", "reply-1@example.com"],
        },
    )?;
    let m1 = listed(
        src_a,
        10,
        "2026-12-10T09:00:00Z",
        "Dr. Elena Rossi <elena@clinic.example>",
        "Well-Visit Summary",
        ThreadHeaders {
            message_id: Some("root@clinic.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let m2 = listed(
        src_a,
        20,
        "2026-12-11T11:30:00Z",
        "Lee <lee@example.com>",
        "Re: Well-Visit Summary",
        ThreadHeaders {
            message_id: Some("reply-1@example.com"),
            in_reply_to: Some("root@clinic.example"),
            references: &["root@clinic.example"],
        },
    )?;

    // 3. Fallback subject grouping (no In-Reply-To/References):
    //    a) Same subject with Re: prefix (>30 days apart) -> merges!
    let subj_a1 = listed(
        src_a,
        40,
        "2026-01-05T10:00:00Z",
        "Alice <alice@example.com>",
        "Lease Renewal Terms",
        ThreadHeaders {
            message_id: Some("lease-1@example.com"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let subj_a2 = listed(
        src_a,
        41,
        "2026-06-15T10:00:00Z",
        "Landlord <owner@rentals.example>",
        "Re: [Apt] Lease Renewal Terms",
        ThreadHeaders {
            message_id: Some("lease-2@rentals.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    //    b) Same subject WITHOUT Re: prefix, 60 days apart -> MUST NOT merge!
    let far_1 = listed(
        src_a,
        50,
        "2026-02-01T10:00:00Z",
        "Bank <alerts@bank.example>",
        "Monthly Statement Ready",
        ThreadHeaders {
            message_id: Some("stmt-feb@bank.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let far_2 = listed(
        src_a,
        51,
        "2026-04-05T10:00:00Z",
        "Bank <alerts@bank.example>",
        "Monthly Statement Ready",
        ThreadHeaders {
            message_id: Some("stmt-apr@bank.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    //    c) Same subject WITHOUT Re: prefix, within 30 days -> merges!
    let near_1 = listed(
        src_a,
        60,
        "2026-08-01T10:00:00Z",
        "School <office@school.example>",
        "Fall Soccer Registration",
        ThreadHeaders {
            message_id: Some("soc-1@school.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let near_2 = listed(
        src_a,
        61,
        "2026-08-18T10:00:00Z",
        "Coach <coach@school.example>",
        "Fall Soccer Registration",
        ThreadHeaders {
            message_id: Some("soc-2@school.example"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    //    d) "(No subject)" and short (<4 chars) subjects -> MUST NOT merge!
    let nosubj_1 = listed(
        src_a,
        70,
        "2026-09-01T10:00:00Z",
        "Bob <bob@example.com>",
        "(No subject)",
        ThreadHeaders {
            message_id: Some("ns-1@example.com"),
            in_reply_to: None,
            references: &[],
        },
    )?;
    let nosubj_2 = listed(
        src_a,
        71,
        "2026-09-02T10:00:00Z",
        "Bob <bob@example.com>",
        "(No subject)",
        ThreadHeaders {
            message_id: Some("ns-2@example.com"),
            in_reply_to: None,
            references: &[],
        },
    )?;

    let grouped = group_into_conversations(
        src_a,
        vec![
            m3, m1, m2, subj_a1, subj_a2, far_1, far_2, near_1, near_2, nosubj_1, nosubj_2,
        ],
        false,
    );
    let find = |title: &str| grouped.iter().find(|item| item.title.contains(title));

    // Check primary 3-message chain
    let well_visit = find("Well-Visit").context("missing well-visit chain")?;
    assert_eq!(well_visit.order, 30, "the row shows the newest message");
    let chain = well_visit.conversation.as_ref().context("not grouped")?;
    assert!(
        chain
            .key
            .starts_with(&format!("thread:{}:", src_a.as_uuid().simple()))
    );
    assert_eq!(chain.participants, ["Dr. Elena Rossi", "Lee"]);
    assert_eq!(uids(well_visit)?, [10, 20, 30], "oldest first");

    // Fallback Re: subject merge (lease)
    assert_eq!(
        uids(find("Lease Renewal").context("missing lease")?)?,
        [40, 41]
    );
    // Fallback within 30 days merge (soccer)
    assert_eq!(uids(find("Soccer").context("missing soccer")?)?, [60, 61]);

    // More than 30 days apart without Re:, and messages without a subject, stay alone.
    ["Monthly Statement Ready", "(No subject)"]
        .into_iter()
        .for_each(|title| {
            let alone: Vec<_> = grouped.iter().filter(|item| item.title == title).collect();
            assert_eq!(alone.len(), 2, "{title}");
            assert!(alone.iter().all(|item| item.conversation.is_none()));
        });
    let newest_first: Vec<_> = grouped.iter().map(|item| item.date).collect();
    assert!(newest_first.is_sorted_by(|a, b| a >= b));
    Ok(())
}

/// How many mails each row of the list has. Each mail is only its headers, and none has a subject.
fn row_sizes(mails: &[String]) -> Result<Vec<usize>> {
    let mailbox = ConnectedAccountUuid::now_v7();
    let messages = (1..).zip(mails).map(|(uid, headers)| {
        let hit = ImapSearchHit {
            uid: ImapUid::try_new(uid)?,
            raw_headers: format!("{headers}\r\n\r\n").into_bytes(),
            size_bytes: 1024,
            unseen: false,
        };
        let folder = ImapFolder::try_new("INBOX")?;
        let uidvalidity = ImapUidValidity::try_new(9001)?;
        Ok(Listed::new(mailbox, &folder, uidvalidity, hit)?)
    });
    let rows = group_into_conversations(mailbox, messages.collect::<Result<_>>()?, false);
    let size = |row: &ListedItem| row.conversation.as_ref().map_or(1, |all| all.members.len());
    let mut sizes: Vec<_> = rows.iter().map(size).collect();
    sizes.sort_unstable();
    Ok(sizes)
}

#[test]
fn ids_connect_messages() -> Result<()> {
    let long = format!("{}@example.com", "a".repeat(200));
    let many: String = (0..20).map(|n| format!("visit-{n}@example.com ")).collect();
    let cases = [
        // Some programs write `References` without brackets.
        (
            "<b@example.com>".to_owned(),
            "a@example.com B@example.com".to_owned(),
        ),
        (
            "<b c@example.com>".to_owned(),
            "<B  C@example.com>".to_owned(),
        ),
        ("<no-host>".to_owned(), "<no-host>".to_owned()),
        (format!("<{long}>"), format!("<{long}>")),
        ("<visit-19@example.com>".to_owned(), many),
    ];
    cases.iter().try_for_each(|(own, reference)| {
        ["References", "In-Reply-To"].iter().try_for_each(|header| {
            let mails = [
                format!("Message-ID: {own}"),
                format!("{header}: {reference}"),
                "Message-ID: <other@example.com>".to_owned(),
            ];
            assert_eq!(row_sizes(&mails)?, [1, 2], "{header}: {reference}");
            Ok(())
        })
    })
}

#[test]
fn a_sentence_does_not_connect_messages() -> Result<()> {
    [
        ("Your message of Monday", "Your message of Friday"),
        ("Your message of Monday", "Your message of Monday"),
        (
            "Your message from lee@example.com of Monday",
            "Your message from lee@example.com of Friday",
        ),
        ("<order 1@example.com>", "<ticket 1@example.com>"),
    ]
    .iter()
    .try_for_each(|(one, other)| {
        let mails = [one, other].map(|text| format!("In-Reply-To: {text}"));
        assert_eq!(row_sizes(&mails)?, [1, 1], "{one}, {other}");
        Ok(())
    })
}

#[test]
fn only_the_first_ids_of_a_message_count() {
    let references: String = (0..40)
        // The second one is there twice, and must not take the place of another.
        .flat_map(|n| std::iter::repeat_n(n, if n == 1 { 2 } else { 1 }))
        .map(|n| format!("<Visit-{n}@example.com> "))
        .collect();
    let headers = format!(
        "Message-ID: <own@example.com>\r\nIn-Reply-To: <last@example.com>\r\nReferences: {references}\r\n\r\n"
    );
    let ids = conversation_ids(&Headers::parse(headers.as_bytes()));
    assert_eq!(ids.len(), MAX_CONVERSATION_IDS);
    assert_eq!(
        ids[..3],
        ["own@example.com", "last@example.com", "visit-0@example.com"]
    );
    assert_eq!(ids[MAX_CONVERSATION_IDS - 1], "visit-31@example.com");
}

/// Otherwise an import of the reply would make a second document.
#[test]
fn a_reply_does_not_change_the_key_of_its_conversation() -> Result<()> {
    let mailbox = ConnectedAccountUuid::now_v7();
    let message = |number: u32| {
        let ids: Vec<String> = (1..=number)
            .map(|n| format!("visit-{n}@clinic.example"))
            .collect();
        let (own, before) = ids.split_last().context("no message")?;
        let before: Vec<&str> = before.iter().map(String::as_str).collect();
        listed(
            mailbox,
            number,
            &format!("2026-12-1{number}T09:00:00Z"),
            "Lee <lee@example.com>",
            "Well-Visit",
            ThreadHeaders {
                message_id: Some(own),
                in_reply_to: before.last().copied(),
                references: &before,
            },
        )
    };
    let key = |numbers: &[u32]| -> Result<String> {
        let messages = numbers
            .iter()
            .copied()
            .map(message)
            .collect::<Result<_>>()?;
        let mut rows = group_into_conversations(mailbox, messages, true);
        let row = rows.pop().context("no row")?;
        assert!(rows.is_empty());
        let conversation = row.conversation.context("not grouped")?;
        assert!(conversation.members.iter().all(|member| member.matched));
        Ok(conversation.key)
    };
    let saved = key(&[1, 2])?;
    assert_eq!(key(&[1, 2, 3])?, saved);
    // The first message is no longer in the folder.
    assert_eq!(key(&[2, 3])?, saved);
    Ok(())
}
