use anyhow::Context as _;

use super::*;

#[test]
fn parses_plain_email_with_pdf_attachment() -> anyhow::Result<()> {
    let raw = concat!(
        "From: Oakwood Elementary <notices@school-portal.example>\r\n",
        "Reply-To: Ms. Smith <smith@school.edu>\r\n",
        "To: Alice <alice@example.com>\r\n",
        "Cc: Bob <bob@example.com>\r\n",
        "Subject: Field Trip Permission Slip\r\n",
        "Date: Fri, 11 Dec 2026 14:30:00 +0000\r\n",
        "Message-ID: <trip-123@school-portal.example>\r\n",
        "In-Reply-To: <thread-root@school.edu>\r\n",
        "References: <thread-root@school.edu> <prior-1@school.edu>\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n",
        "\r\n",
        "--BOUND\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "Please sign the attached form by Friday.\r\n",
        "--BOUND\r\n",
        "Content-Type: application/pdf; name=\"permission.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"permission.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "JVBERi0xLjQKJSB0ZXN0IHBkZgo=\r\n",
        "--BOUND--\r\n"
    );

    let parsed =
        parse_rfc5322(raw.as_bytes(), true, 10_000_000).context("expected parsed email")?;
    assert_eq!(parsed.subject, "Field Trip Permission Slip");
    assert_eq!(
        parsed.message_id.as_deref(),
        Some("trip-123@school-portal.example")
    );
    assert_eq!(
        parsed.reply_to_display.as_deref(),
        Some("Ms. Smith <smith@school.edu>")
    );
    assert_eq!(parsed.cc_display.as_deref(), Some("Bob <bob@example.com>"));
    assert_eq!(parsed.in_reply_to, vec!["thread-root@school.edu"]);
    assert_eq!(
        parsed.references,
        vec!["thread-root@school.edu", "prior-1@school.edu"]
    );
    assert!(parsed.body_text.contains("Please sign the attached form"));
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(parsed.attachments[0].filename, "permission.pdf");
    assert_eq!(parsed.attachments[0].mime_type, "application/pdf");
    Ok(())
}

#[test]
fn long_subjects_use_the_document_limit() -> anyhow::Result<()> {
    let subject = "a".repeat(DocumentTitle::MAX_CHARS + 10);
    let raw = format!("From: Lee <lee@example.com>\r\nSubject: {subject}\r\n\r\nHello");
    let parsed = parse_rfc5322(raw.as_bytes(), false, 1024).context("expected email")?;
    let preview = parse_rfc5322_header_preview(raw.as_bytes());
    assert_eq!(parsed.subject, "a".repeat(DocumentTitle::MAX_CHARS));
    assert_eq!(preview.subject, parsed.subject);
    Ok(())
}

#[test]
fn strips_nul_bytes_and_rejects_control_only_subject() -> anyhow::Result<()> {
    let raw = concat!(
        "From: sender@example.com\r\n",
        "Subject: \x07\x08\x1f\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "Hello\0World\r\n"
    );
    let parsed =
        parse_rfc5322(raw.as_bytes(), false, 1024).context("expected parsed control-char email")?;
    assert_eq!(parsed.subject, "(No subject)");
    assert!(!parsed.body_text.contains('\0'));
    assert_eq!(parsed.body_text, "HelloWorld");
    Ok(())
}

#[test]
fn parses_html_only_and_multipart_inline_media_bodies() -> anyhow::Result<()> {
    let html_only = concat!(
        "From: newsletter@example.com\r\n",
        "Subject: Weekly Update\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "\r\n",
        "<html><head><style>.x{display:none}</style></head><body>",
        "<h2>Highlights</h2><p>First item &mdash; done.</p></body></html>\r\n"
    );
    let parsed_html =
        parse_rfc5322(html_only.as_bytes(), false, 1024).context("expected parsed HTML email")?;
    assert!(parsed_html.body_text.contains("Highlights"));
    assert!(parsed_html.body_text.contains("First item"));
    assert!(!parsed_html.body_text.contains("display:none"));

    // Multipart/mixed where part 0 is inline media and text spans multiple parts around it.
    let inline_media = concat!(
        "From: apple-mail@example.com\r\n",
        "Subject: Photos and notes\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"MIX\"\r\n",
        "\r\n",
        "--MIX\r\n",
        "Content-Type: image/png\r\n",
        "Content-Disposition: inline\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "iVBORw0KGgo=\r\n",
        "--MIX\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "First paragraph after inline image.\r\n",
        "--MIX\r\n",
        "Content-Type: image/jpeg\r\n",
        "Content-Disposition: inline\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "/9j/4AAQ\r\n",
        "--MIX\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "\r\n",
        "Second paragraph at the end.\r\n",
        "--MIX--\r\n"
    );
    let parsed_multi = parse_rfc5322(inline_media.as_bytes(), false, 1024)
        .context("expected parsed multipart email")?;
    assert!(
        parsed_multi
            .body_text
            .contains("First paragraph after inline image."),
        "got body: {:?}",
        parsed_multi.body_text
    );
    assert!(
        parsed_multi
            .body_text
            .contains("Second paragraph at the end."),
        "got body: {:?}",
        parsed_multi.body_text
    );
    Ok(())
}

#[test]
fn filters_oversized_disallowed_and_excess_attachments() -> anyhow::Result<()> {
    // 1. Disallowed attachment (plain text/exe) & oversized PDF rejected; valid small PDF kept
    // Valid PDF header "%PDF-1.4\n% test\n" = 16 bytes -> base64 "JVBERi0xLjQKJSB0ZXN0Cg=="
    let raw_att = concat!(
        "From: sender@example.com\r\n",
        "Subject: Attachments test\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"ATT\"\r\n",
        "\r\n",
        "--ATT\r\n",
        "Content-Type: text/plain\r\n",
        "\r\n",
        "See attachments.\r\n",
        "--ATT\r\n",
        "Content-Type: application/octet-stream; name=\"malware.exe\"\r\n",
        "Content-Disposition: attachment; filename=\"malware.exe\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "TVqQAAMAAAA=\r\n",
        "--ATT\r\n",
        "Content-Type: application/pdf; name=\"valid.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"valid.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--ATT--\r\n"
    );
    // With max_attachment_bytes = 10, the 16-byte PDF is oversized and skipped
    let parsed_small_cap = parse_rfc5322(raw_att.as_bytes(), true, 10)
        .context("expected parsed email with small cap")?;
    assert!(parsed_small_cap.attachments.is_empty());

    // With max_attachment_bytes = 1024, only valid.pdf passes sniff_mime; malware.exe is rejected
    let parsed_ok = parse_rfc5322(raw_att.as_bytes(), true, 1024)
        .context("expected parsed email with 1024 cap")?;
    assert_eq!(parsed_ok.attachments.len(), 1);
    assert_eq!(parsed_ok.attachments[0].filename, "valid.pdf");
    assert_eq!(parsed_ok.attachments[0].mime_type, "application/pdf");

    // 2. Cap at MAX_ATTACHMENTS_PER_EMAIL (10)
    let mut many = String::from(
        "From: a@example.com\r\nSubject: Many\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"M\"\r\n\r\n",
    );
    (0..12).for_each(|idx| {
        many.push_str(&format!(
            "--M\r\nContent-Type: application/pdf; name=\"doc{idx}.pdf\"\r\nContent-Disposition: attachment; filename=\"doc{idx}.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQKJSB0ZXN0Cg==\r\n"
        ));
    });
    many.push_str("--M--\r\n");
    let parsed_many = parse_rfc5322(many.as_bytes(), true, 1024)
        .context("expected parsed email with many attachments")?;
    assert_eq!(parsed_many.attachments.len(), MAX_ATTACHMENTS_PER_EMAIL);
    Ok(())
}

#[test]
fn summary_reports_importable_and_header_preview_matches() -> anyhow::Result<()> {
    let raw_att = concat!(
        "From: Alice <alice@example.com>\r\n",
        "To: Bob <bob@example.com>\r\n",
        "Subject: Tax Docs\r\n",
        "Message-ID: <Tax-2026@Example.COM>\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"ATT\"\r\n",
        "\r\n",
        "--ATT\r\n",
        "Content-Type: text/plain\r\n\r\n",
        "Attached.\r\n",
        "--ATT\r\n",
        "Content-Type: application/octet-stream; name=\"tool.exe\"\r\n",
        "Content-Disposition: attachment; filename=\"tool.exe\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "TVqQAAMAAAA=\r\n",
        "--ATT\r\n",
        "Content-Type: application/pdf; name=\"t4.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"t4.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--ATT--\r\n"
    );
    let (parsed, summaries) = parse_rfc5322_with_summary(raw_att.as_bytes(), false, 1024)
        .context("expected parsed email with summary")?;
    assert!(
        parsed.attachments.is_empty(),
        "save_attachments=false skips byte buffering"
    );
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].filename, "tool.exe");
    assert!(!summaries[0].importable);
    assert_eq!(summaries[1].filename, "t4.pdf");
    assert_eq!(summaries[1].mime_type, "application/pdf");
    assert!(summaries[1].importable);

    // Header-only preview matches Message-ID and multipart/mixed attachment detection
    let hdr_preview = parse_rfc5322_header_preview(raw_att.as_bytes());
    assert_eq!(hdr_preview.subject, "Tax Docs");
    assert_eq!(
        hdr_preview.message_id.as_deref(),
        Some("Tax-2026@Example.COM")
    );
    assert_eq!(hdr_preview.message_id, parsed.message_id);
    assert!(hdr_preview.has_attachments);
    Ok(())
}

#[test]
fn detects_inline_vs_regular_attachments_and_aligns_preview_and_selection_indices()
-> anyhow::Result<()> {
    let raw = concat!(
        "From: Billing <billing@vendor.example>\r\n",
        "To: Alice <alice@example.com>\r\n",
        "Subject: Monthly Invoice\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"MIX\"\r\n",
        "\r\n",
        "--MIX\r\n",
        "Content-Type: multipart/related; boundary=\"REL\"\r\n",
        "\r\n",
        "--REL\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "\r\n",
        "<p>See invoice.<img src=\"cid:logo@vendor.example\"></p>\r\n",
        "--REL\r\n",
        "Content-Type: image/png; name=\"logo.png\"\r\n",
        "Content-ID: <logo@vendor.example>\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "iVBORw0KGgo=\r\n",
        "--REL--\r\n",
        "--MIX\r\n",
        "Content-Type: application/octet-stream; name=\"script.exe\"\r\n",
        "Content-Disposition: attachment; filename=\"script.exe\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "TVqQAAMAAAA=\r\n",
        "--MIX\r\n",
        "Content-Type: image/jpeg; name=\"sig.jpg\"\r\n",
        "Content-Disposition: inline; filename=\"sig.jpg\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "/9j/4AAQ\r\n",
        "--MIX\r\n",
        "Content-Type: application/pdf; name=\"invoice.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--MIX\r\n",
        "Content-Type: application/pdf; name=\"scan-with-cid.pdf\"\r\n",
        "Content-Disposition: attachment; filename=\"scan-with-cid.pdf\"\r\n",
        "Content-ID: <scan@vendor.example>\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--MIX\r\n",
        "Content-Type: image/png; name=\"badge.png\"\r\n",
        "Content-ID: <badge@vendor.example>\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "iVBORw0KGgo=\r\n",
        "--MIX\r\n",
        "Content-Type: application/pdf; name=\"plain.pdf\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
        "--MIX--\r\n"
    );

    let (preview_parsed, summaries) = parse_rfc5322_with_summary(raw.as_bytes(), false, 1024)
        .context("expected parsed preview email")?;
    assert!(preview_parsed.attachments.is_empty());
    assert_eq!(summaries.len(), 7);

    // 0: multipart/related cid logo without Content-Disposition -> inline
    assert_eq!(summaries[0].filename, "logo.png");
    assert!(summaries[0].importable);
    assert!(summaries[0].is_inline);

    // 1: disallowed .exe attachment -> not importable, not inline
    assert_eq!(summaries[1].filename, "script.exe");
    assert!(!summaries[1].importable);
    assert!(!summaries[1].is_inline);

    // 2: explicit Content-Disposition: inline -> inline
    assert_eq!(summaries[2].filename, "sig.jpg");
    assert!(summaries[2].importable);
    assert!(summaries[2].is_inline);

    // 3: regular Content-Disposition: attachment -> not inline
    assert_eq!(summaries[3].filename, "invoice.pdf");
    assert!(summaries[3].importable);
    assert!(!summaries[3].is_inline);

    // 4: explicit Content-Disposition: attachment with Content-ID -> not inline
    assert_eq!(summaries[4].filename, "scan-with-cid.pdf");
    assert!(summaries[4].importable);
    assert!(!summaries[4].is_inline);

    // 5: multipart/mixed part with Content-ID and no Content-Disposition -> inline
    assert_eq!(summaries[5].filename, "badge.png");
    assert!(summaries[5].importable);
    assert!(summaries[5].is_inline);

    // 6: multipart/mixed PDF without Content-Disposition or Content-ID -> regular (not inline)
    assert_eq!(summaries[6].filename, "plain.pdf");
    assert!(summaries[6].importable);
    assert!(!summaries[6].is_inline);

    // Selective import aligns 1:1 with preview summary indices (even past non-importable index 1)
    let (selected_parsed, _) = parse_rfc5322_with_selection(
        raw.as_bytes(),
        AttachmentSelection::Indices(&[1, 3, 6]),
        1024,
    )
    .map_err(|e| anyhow::anyhow!("unexpected selection parse error: {e:?}"))?;
    let names: Vec<&str> = selected_parsed
        .attachments
        .iter()
        .map(|a| a.filename.as_str())
        .collect();
    // Index 1 (script.exe) is still blocked by sniff_mime safety guard!
    assert_eq!(names, vec!["invoice.pdf", "plain.pdf"]);
    assert!(selected_parsed.attachments.iter().all(|a| !a.is_inline));

    // Selecting inline index 2 populates is_inline == true on EmailAttachment
    let (inline_selected, _) =
        parse_rfc5322_with_selection(raw.as_bytes(), AttachmentSelection::Indices(&[2]), 1024)
            .map_err(|e| anyhow::anyhow!("unexpected inline selection error: {e:?}"))?;
    assert_eq!(inline_selected.attachments.len(), 1);
    assert_eq!(inline_selected.attachments[0].filename, "sig.jpg");
    assert!(inline_selected.attachments[0].is_inline);

    // Out-of-range index returns InvalidAttachmentIndex
    let Err(err) =
        parse_rfc5322_with_selection(raw.as_bytes(), AttachmentSelection::Indices(&[7]), 1024)
    else {
        anyhow::bail!("index 7 must be out of range");
    };
    assert_eq!(
        err,
        ParseEmailWithSelectionError::InvalidAttachmentIndex { index: 7, count: 7 }
    );
    Ok(())
}

#[test]
fn header_preview_extracts_in_reply_to_and_capped_normalized_references() {
    let mut refs_header = String::new();
    (0..40).for_each(|i| {
        if i > 0 {
            refs_header.push(' ');
        }
        refs_header.push_str(&format!("<Ref-{i:02}@Clinic.Example>"));
        if i == 2 {
            // A duplicate within the cap: it must not take the place of another reference.
            refs_header.push_str(" <ref-00@clinic.example>");
        }
    });

    let raw_headers = format!(
        "From: Dr. Elena Rossi <elena@clinic.example>\r\n\
         To: Alice <alice@example.com>\r\n\
         Subject: Re: Annual Well-Visit\r\n\
         Date: Sat, 12 Dec 2026 14:15:00 +0000\r\n\
         Message-ID: <Reply-03@Clinic.Example>\r\n\
         In-Reply-To: <Reply-02@Clinic.Example>\r\n\
         References: {refs_header}\r\n\
         Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n"
    );

    let preview = parse_rfc5322_header_preview(raw_headers.as_bytes());
    assert_eq!(preview.from, "Dr. Elena Rossi <elena@clinic.example>");
    assert_eq!(preview.subject, "Re: Annual Well-Visit");
    assert_eq!(
        preview.message_id.as_deref(),
        Some("Reply-03@Clinic.Example")
    );
    assert_eq!(
        preview.in_reply_to.as_deref(),
        Some("reply-02@clinic.example")
    );
    assert_eq!(preview.references.len(), 32, "references must cap at <= 32");
    assert_eq!(preview.references[0], "ref-00@clinic.example");
    assert_eq!(preview.references[31], "ref-31@clinic.example");
    assert!(preview.has_attachments);

    // Missing threading headers parse cleanly to None / empty Vec.
    let minimal = b"From: a@example.com\r\nSubject: Standalone\r\n\r\n";
    let min_preview = parse_rfc5322_header_preview(minimal);
    assert!(min_preview.in_reply_to.is_none());
    assert!(min_preview.references.is_empty());
}
