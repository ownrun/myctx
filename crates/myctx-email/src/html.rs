pub const MAX_PARSE_PART_BYTES: usize = 1024 * 1024;

pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    &s[..s.floor_char_boundary(max_bytes)]
}

/// Not all hidden characters, see `visible`. The keys of saved mails need exactly these.
fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c as u32,
        0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0xFEFF
            | 0xE0000..=0xE007F
    )
}

/// Deterministic, strictly O(N) HTML-to-text converter for HTML-only emails.
/// Strips `<head>`, `<style>`, `<script>`, `<template>`, `<noscript>`, and HTML comments,
/// converts block tags to newlines, decodes HTML entities, and removes invisible/BiDi chars.
pub fn html_to_plain_text(html: &str) -> String {
    let html = truncate_utf8_bytes(html, MAX_PARSE_PART_BYTES);
    let mut out = String::with_capacity((html.len() / 2).min(64 * 1024));
    let bytes = html.as_bytes();
    let mut skip_until: Option<&'static str> = None;
    let mut no_more_gt = false;

    std::iter::successors(Some(0usize), |&start| {
        let mut i = start;
        if i >= bytes.len() {
            return None;
        }
        if let Some(end_tag) = skip_until {
            if bytes[i] == b'<'
                && bytes[i..]
                    .get(..end_tag.len())
                    .is_some_and(|slice| slice.eq_ignore_ascii_case(end_tag.as_bytes()))
                && !no_more_gt
            {
                if let Some(close_rel) = bytes[i..].iter().position(|&b| b == b'>') {
                    i += close_rel + 1;
                    skip_until = None;
                    return Some(i);
                }
                no_more_gt = true;
            }
            i += 1;
            return Some(i);
        }

        if bytes[i] == b'<' && !no_more_gt {
            if let Some(close_rel) = html[i..].find('>') {
                let tag_raw = &html[i + 1..i + close_rel];
                if tag_raw.trim_start().starts_with("!--") {
                    if let Some(end_comment) = html[i..].find("-->") {
                        i += end_comment + 3;
                        return Some(i);
                    }
                    // Unterminated comment: stop safely in O(1).
                    return None;
                }

                let tag_name = tag_raw
                    .trim_start()
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();

                let is_self_closing = tag_raw.trim_end().ends_with('/');
                match tag_name.as_str() {
                    "script" if !is_self_closing => skip_until = Some("</script"),
                    "style" if !is_self_closing => skip_until = Some("</style"),
                    "head" if !is_self_closing => skip_until = Some("</head"),
                    "template" if !is_self_closing => skip_until = Some("</template"),
                    "noscript" if !is_self_closing => skip_until = Some("</noscript"),
                    "br" | "p" | "div" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                    | "blockquote" | "section" | "article" | "hr" => {
                        out.push('\n');
                    }
                    "li" => {
                        out.push_str("\n- ");
                    }
                    "td" | "th" => {
                        out.push(' ');
                    }
                    _ => {}
                }
                i += close_rel + 1;
                return Some(i);
            }
            no_more_gt = true;
        }

        // Advance one UTF-8 char
        let ch = html[i..].chars().next().unwrap_or(' ');
        if !is_invisible_or_bidi(ch) {
            out.push(ch);
        }
        Some(i + ch.len_utf8())
    })
    .for_each(|_| ());

    let decoded = html_escape::decode_html_entities(&out);
    let sanitized: String = decoded
        .chars()
        .filter(|&c| c != '\0' && !is_invisible_or_bidi(c))
        .collect();
    normalize_whitespace(&sanitized)
}

pub fn normalize_whitespace(input: &str) -> String {
    let sanitized = input
        .replace('\0', "")
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let mut out = String::with_capacity(sanitized.len());
    let mut consecutive_blank = 0usize;
    sanitized.lines().for_each(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            consecutive_blank += 1;
            if consecutive_blank <= 1 && !out.is_empty() {
                out.push('\n');
            }
        } else {
            consecutive_blank = 0;
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(trimmed);
        }
    });
    out.trim().to_string()
}

pub fn normalize_single_line(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The text on one line, without control characters, and not longer than `max_chars`.
pub fn clean_single_line(raw: &str, max_chars: usize) -> String {
    normalize_single_line(raw).chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_to_plain_text_strips_scripts_styles_and_decodes_entities() {
        let html = "<html><head><style>body{color:red}</style></head><body>\
                    <h1>Hello &amp; Welcome</h1><script>alert(1)</script>\
                    <p>Early dismissal &mdash; Friday at 1:30pm.</p>\
                    <ul><li>Bring lunch</li><li>Wear sneakers</li></ul></body></html>";
        let text = html_to_plain_text(html);
        assert!(!text.contains("color:red"));
        assert!(!text.contains("alert(1)"));
        assert!(text.contains("Hello & Welcome"));
        assert!(text.contains("Early dismissal \u{2014} Friday at 1:30pm."));
        assert!(text.contains("- Bring lunch"));
        assert!(text.contains("- Wear sneakers"));
    }

    #[test]
    fn html_to_plain_text_handles_multibyte_utf8_in_skipped_blocks_and_self_closing_tags() {
        // Multi-byte Cyrillic and emoji positioned so `i + end_tag.len()` lands mid-codepoint.
        let html = concat!(
            "<html><head><!-- П --><meta title=\"Привет\"/></head>",
            "<style>/* \u{1F680} */ <div data-x=\"Прив\">body{color:red}</style>",
            "<script>var s = \"<Привет мир\"; var e = \"<\u{1F389}\";</script>",
            "<script src=\"https://example.com/tracker.js\" />",
            "<style type=\"text/css\"/>",
            "<body><p>Visible body after tags: Привет \u{1F680}</p></body></html>"
        );
        let text = html_to_plain_text(html);
        assert!(!text.contains("color:red"));
        assert!(!text.contains("tracker.js"));
        assert!(!text.contains("Привет мир"));
        assert!(text.contains("Visible body after tags: Привет \u{1F680}"));
    }

    #[test]
    fn strips_nul_bytes_and_rejects_nul_html_entities() {
        let html = "<p>Before\0After &#0; &#x0; &#X00; &#65;</p>";
        let text = html_to_plain_text(html);
        assert!(!text.contains('\0'));
        assert!(text.contains("BeforeAfter"));
        assert!(text.contains('A'));
    }

    #[test]
    fn html_to_plain_text_stays_linear_on_adversarial_unclosed_delimiters() {
        let lt_flood = "<".repeat(200_000);
        assert_eq!(html_to_plain_text(&lt_flood).len(), 200_000);

        let amp_flood = "&".repeat(200_000);
        assert_eq!(html_to_plain_text(&amp_flood).len(), 200_000);

        let comment_flood = format!("Hello {}", "<!-->".repeat(50_000));
        assert_eq!(html_to_plain_text(&comment_flood), "Hello");
    }

    #[test]
    fn html_to_plain_text_decodes_real_email_entities_and_strips_encoded_nul_and_bidi() {
        let html = "<p>Caf&eacute; price: &euro;12 &rsquo;special&rsquo; &copy; 2026\0&#x200B;&#x202E;!</p>";
        let text = html_to_plain_text(html);
        assert_eq!(
            text,
            "Caf\u{00E9} price: \u{20AC}12 \u{2019}special\u{2019} \u{00A9} 2026!"
        );
        assert!(!text.contains('\0'));
        assert!(!text.contains('\u{200B}'));
        assert!(!text.contains('\u{202E}'));

        let with_nul_entity = html_to_plain_text("<p>Hi&#0;There</p>");
        assert!(!with_nul_entity.contains('\0'));
    }
}
