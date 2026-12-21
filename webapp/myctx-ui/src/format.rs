pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Strip light Markdown punctuation from browse/search snippets so compact previews stay readable.
pub fn clean_browse_snippet(raw: &str) -> String {
    // Replace inline markdown links `[label](url)` with `label`.
    let mut unlinked = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find('[') {
        unlinked.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find("](") {
            let label = &after_open[..close];
            let after_mid = &after_open[close + 2..];
            if let Some(end_paren) = after_mid.find(')') {
                unlinked.push_str(label);
                rest = &after_mid[end_paren + 1..];
                continue;
            }
        }
        unlinked.push('[');
        rest = after_open;
    }
    unlinked.push_str(rest);

    let mut out = String::with_capacity(unlinked.len());
    for token in unlinked.split_whitespace() {
        let stripped = token.trim_matches(|c| matches!(c, '#' | '*' | '_' | '`' | '~' | '|'));
        if stripped.is_empty()
            || stripped
                .chars()
                .all(|c| matches!(c, '-' | ':' | '=' | '_' | '|'))
        {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        for ch in stripped.chars() {
            if matches!(ch, '`' | '*' | '~') {
                continue;
            }
            if ch == '|' {
                out.push(' ');
            } else {
                out.push(ch);
            }
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_byte_sizes_across_units() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 MB");
    }

    #[test]
    fn cleans_markdown_from_browse_snippets() {
        assert_eq!(
            clean_browse_snippet("## **Policy** [details](https://example.com) | --- | `active`"),
            "Policy details active"
        );
        assert_eq!(clean_browse_snippet("  plain   text  "), "plain text");
    }
}
