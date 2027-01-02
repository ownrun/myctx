use anyhow::Context as _;
use rstest::rstest;

use super::*;

fn read(raw: &str) -> anyhow::Result<Email<'_>> {
    Email::parse(raw.as_bytes()).context("expected email")
}

#[test]
fn text_has_no_nul_bytes() -> anyhow::Result<()> {
    let raw = "Content-Type: text/plain; charset=utf-8\r\n\r\nHello\0World\r\n";
    assert_eq!(read(raw)?.text(), "HelloWorld");
    Ok(())
}

#[rstest]
#[case::plain("Content-Type: text/plain; charset=utf-8\r\n\r\n", "", "")]
#[case::html(
    "Content-Type: multipart/alternative; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\n \r\n--B\r\nContent-Type: text/html; charset=utf-8\r\n\r\n",
    "<b>",
    "</b>\r\n--B--\r\n"
)]
fn text_stops_before_a_split_character(
    #[case] headers: &str,
    #[case] markup: &str,
    #[case] end: &str,
) -> anyhow::Result<()> {
    let prefix = "a".repeat(MAX_PARSE_PART_BYTES - markup.len() - 2);
    let raw = format!("{headers}{markup}{prefix}b\u{e9}z{end}");
    assert_eq!(read(&raw)?.text(), format!("{prefix}b"));
    Ok(())
}

#[test]
fn each_text_part_has_its_own_limit() -> anyhow::Result<()> {
    let full = "a".repeat(MAX_PARSE_PART_BYTES);
    let raw = format!(
        "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\n{full}\r\n--B\r\n\r\n{full}b\r\n--B--\r\n"
    );
    assert_eq!(read(&raw)?.text(), format!("{full}\n\n{full}"));
    Ok(())
}

#[test]
fn what_is_not_an_email_is_refused() {
    ["", "hello"]
        .into_iter()
        .for_each(|raw| assert!(Email::parse(raw.as_bytes()).is_none(), "{raw:?}"));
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
    let text = read(html_only)?.text();
    assert!(text.contains("Highlights"));
    assert!(text.contains("First item"));
    assert!(!text.contains("display:none"));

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
    assert_eq!(
        read(inline_media)?.text(),
        "First paragraph after inline image.\n\nSecond paragraph at the end."
    );
    Ok(())
}

#[test]
fn a_whole_message_has_the_same_headers() -> anyhow::Result<()> {
    let raw =
        "From: Lee <lee@example.com>\r\nSubject: Trip\r\nReferences: <A  1@x.example>\r\n\r\nHi";
    assert_eq!(read(raw)?.headers(), Headers::parse(raw.as_bytes()));
    Ok(())
}

#[test]
fn attachments_say_what_the_sender_wrote() -> anyhow::Result<()> {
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

    let email = read(raw)?;
    let found: Vec<_> = email
        .attachments()
        .map(|file| (file.name().unwrap_or_default(), file.is_inline()))
        .collect();
    assert_eq!(
        found,
        [
            // In multipart/related, with an ID.
            ("logo.png", true),
            ("script.exe", false),
            // Content-Disposition: inline.
            ("sig.jpg", true),
            ("invoice.pdf", false),
            // Content-Disposition: attachment counts more than an ID.
            ("scan-with-cid.pdf", false),
            // Only an ID.
            ("badge.png", true),
            ("plain.pdf", false),
        ]
    );
    let program = email.attachments().nth(1).context("expected a program")?;
    assert_eq!(
        program.declared_type().as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(program.size(), 8);
    assert_eq!(*program.bytes(), *b"MZ\x90\0\x03\0\0\0");
    Ok(())
}

#[test]
fn an_attachment_without_a_name_or_type_has_none() -> anyhow::Result<()> {
    let raw = concat!(
        "Content-Type: multipart/mixed; boundary=B\r\n\r\n",
        "--B\r\n\r\nHi\r\n",
        "--B\r\nContent-Disposition: attachment\r\n\r\nabc\r\n--B--\r\n"
    );
    let email = read(raw)?;
    let file = email.attachments().next().context("expected a file")?;
    assert_eq!((file.name(), file.declared_type()), (None, None));
    assert_eq!(*file.bytes(), *b"abc");
    Ok(())
}
