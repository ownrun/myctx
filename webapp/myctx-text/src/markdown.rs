use url::{Url, form_urlencoded};

const MAX_NESTING_DEPTH: usize = 8;
const MAX_PARSE_CHARS: usize = 250_000;
const MAX_INLINE_SCAN: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedLink {
    pub href: String,
    pub internal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InlineNode {
    Text(String),
    Code(String),
    Strong(Vec<InlineNode>),
    Em(Vec<InlineNode>),
    Strike(Vec<InlineNode>),
    Link {
        href: String,
        internal: bool,
        children: Vec<InlineNode>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListItemNode {
    pub inlines: Vec<InlineNode>,
    pub children: Vec<BlockNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadingEntry {
    pub id: String,
    pub level: u8,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockNode {
    Heading {
        id: String,
        level: u8,
        inlines: Vec<InlineNode>,
    },
    Paragraph(Vec<InlineNode>),
    Blockquote(Vec<BlockNode>),
    List {
        ordered: bool,
        items: Vec<ListItemNode>,
    },
    Code {
        lang: String,
        code: String,
    },
    Hr,
    Table {
        headers: Vec<Vec<InlineNode>>,
        rows: Vec<Vec<Vec<InlineNode>>>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedMarkdown {
    pub blocks: Vec<BlockNode>,
    pub headings: Vec<HeadingEntry>,
    pub truncated: bool,
}

struct InlineScanState {
    budget: usize,
}

impl InlineScanState {
    fn new(len: usize) -> Self {
        Self {
            budget: (len.saturating_mul(4)).max(4096),
        }
    }

    fn consume(&mut self, amount: usize) -> bool {
        if self.budget <= amount {
            self.budget = 0;
            false
        } else {
            self.budget -= amount;
            true
        }
    }
}

pub type InternalLinkCanonicalizer = fn(&str) -> Option<String>;

fn is_uuid_like(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b.iter().enumerate().all(|(i, ch)| match i {
        8 | 13 | 18 | 23 => *ch == b'-',
        _ => ch.is_ascii_hexdigit(),
    })
}

fn sanitize_internal_query(query: &str) -> Option<String> {
    let mut tab: Option<String> = None;
    let mut document: Option<String> = None;
    let mut legacy_item: Option<String> = None;
    let mut space: Option<String> = None;
    let mut q: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut view: Option<String> = None;
    let mut hmode: Option<String> = None;
    let mut version: Option<i32> = None;
    let mut compare_from: Option<i32> = None;

    form_urlencoded::parse(query.as_bytes()).for_each(|(key, value)| {
        let trimmed = value.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return;
        }
        match key.as_ref() {
            "tab" => tab = Some(trimmed.to_string()),
            "document" => document = Some(trimmed.to_string()),
            "item" => legacy_item = Some(trimmed.to_string()),
            "space" => space = Some(trimmed.to_string()),
            "q" => q = Some(trimmed.to_string()),
            "kind" => kind = Some(trimmed.to_string()),
            "tag" => {
                let norm = trimmed.to_ascii_lowercase();
                if tags.len() < 10 && !tags.contains(&norm) {
                    tags.push(norm);
                }
            }
            "tags" => {
                trimmed.split(',').for_each(|part| {
                    let clean = part.trim().to_ascii_lowercase();
                    if !clean.is_empty() && tags.len() < 10 && !tags.contains(&clean) {
                        tags.push(clean);
                    }
                });
            }
            "view" => {
                let lower = trimmed.to_ascii_lowercase();
                view = match lower.as_str() {
                    "history" | "files" | "access" | "secret" => Some(lower),
                    "links" | "relations" => Some("links".to_string()),
                    _ => None,
                };
            }
            "hmode" => {
                if trimmed.eq_ignore_ascii_case("snapshot") {
                    hmode = Some("snapshot".to_string());
                }
            }
            "v" => {
                version = trimmed
                    .parse::<i32>()
                    .ok()
                    .filter(|n| (1..=100_000).contains(n));
            }
            "cmp" => {
                compare_from = trimmed
                    .parse::<i32>()
                    .ok()
                    .filter(|n| (1..=100_000).contains(n));
            }
            _ => {}
        }
    });

    let mut ser = form_urlencoded::Serializer::new(String::new());
    if let Some(id) = document.or(legacy_item) {
        if is_uuid_like(&id) {
            ser.append_pair("document", &id.to_ascii_lowercase());
            if let Some(v) = view.as_deref() {
                ser.append_pair("view", v);
                if v == "history" {
                    let is_snapshot = hmode.as_deref() == Some("snapshot");
                    if is_snapshot {
                        ser.append_pair("hmode", "snapshot");
                    }
                    if let Some(ver) = version {
                        ser.append_pair("v", &ver.to_string());
                    }
                    if !is_snapshot && let Some(cmp) = compare_from {
                        ser.append_pair("cmp", &cmp.to_string());
                    }
                }
            }
            return Some(format!("/?{}", ser.finish()));
        }
        return None;
    }

    match tab.as_deref() {
        Some("files") => {
            ser.append_pair("tab", "files");
            if let Some(k) = kind.as_deref()
                && matches!(k, "pdf" | "image" | "text" | "other")
            {
                ser.append_pair("kind", k);
            }
            if let Some(sp) = space.as_deref() {
                ser.append_pair("space", sp);
            }
            if let Some(qv) = q.as_deref() {
                ser.append_pair("q", qv);
            }
        }
        Some("circles") => {
            ser.append_pair("tab", "circles");
        }
        Some("auth" | "settings") => {
            ser.append_pair("tab", "auth");
        }
        None => {
            if let Some(sp) = space.as_deref() {
                ser.append_pair("space", sp);
            }
            if let Some(qv) = q.as_deref() {
                ser.append_pair("q", qv);
            }
            if tags.len() == 1 {
                ser.append_pair("tag", &tags[0]);
            } else if tags.len() > 1 {
                ser.append_pair("tags", &tags.join(","));
            }
        }
        Some(_) => return None,
    }

    let encoded = ser.finish();
    (!encoded.is_empty()).then(|| format!("/?{encoded}"))
}

/// Sanitize a Markdown link target.
/// Allows only `https:`, `http:`, `mailto:`, and canonical internal Console permalinks (`/?...`).
/// Rejects `javascript:`, `data:`, protocol-relative `//`, backslashes, control characters,
/// and never preserves one-shot `?draft=` tokens.
#[cfg(test)]
fn sanitize_link(raw: &str) -> Option<SanitizedLink> {
    sanitize_link_with(raw, None)
}

pub fn sanitize_link_with(
    raw: &str,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
) -> Option<SanitizedLink> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }

    if let Some(search) = trimmed.strip_prefix("/?") {
        let parsed = Url::parse(&format!("http://local.invalid/?{search}")).ok()?;
        if parsed.path() != "/" {
            return None;
        }
        let query = parsed.query().unwrap_or_default();
        let href = match canonicalize_internal {
            Some(canon) => canon(query).filter(|h| h.starts_with("/?"))?,
            None => sanitize_internal_query(query)?,
        };
        return Some(SanitizedLink {
            href,
            internal: true,
        });
    }

    let parsed = Url::parse(trimmed).ok()?;
    match parsed.scheme() {
        "https" | "http" | "mailto" => Some(SanitizedLink {
            href: parsed.into(),
            internal: false,
        }),
        _ => None,
    }
}

pub fn flatten_inline_text(nodes: &[InlineNode]) -> String {
    let mut out = String::new();
    nodes.iter().for_each(|node| match node {
        InlineNode::Text(s) | InlineNode::Code(s) => out.push_str(s),
        InlineNode::Strong(children)
        | InlineNode::Em(children)
        | InlineNode::Strike(children)
        | InlineNode::Link { children, .. } => out.push_str(&flatten_inline_text(children)),
    });
    out
}

fn push_text(out: &mut Vec<InlineNode>, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(InlineNode::Text(existing)) = out.last_mut() {
        existing.push_str(text);
    } else {
        out.push(InlineNode::Text(text.to_string()));
    }
}

fn find_matching(
    src: &str,
    open_idx: usize,
    (open, close): (char, char),
    state: &mut InlineScanState,
) -> Option<usize> {
    if state.budget == 0 {
        return None;
    }
    let slice = src.get(open_idx..)?;
    let mut depth = 0usize;
    let mut escaped = false;
    slice
        .char_indices()
        .filter(|&(_, ch)| {
            let keep = !escaped;
            escaped = keep && ch == '\\';
            keep
        })
        .take(MAX_INLINE_SCAN)
        .map_while(|item| state.consume(1).then_some(item))
        .find_map(|(rel, ch)| {
            if ch == open {
                depth += 1;
            } else if ch == close {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(open_idx + rel);
                }
            }
            None
        })
}

fn bounded_find(
    src: &str,
    needle: &str,
    from: usize,
    state: &mut InlineScanState,
) -> Option<usize> {
    if state.budget == 0 || from >= src.len() {
        return None;
    }
    let rest = src.get(from..)?;
    let window_end = rest.floor_char_boundary(MAX_INLINE_SCAN);
    let window = &rest[..window_end];
    let found = window.find(needle);
    let cost = found.unwrap_or(window_end).max(1);
    let _ = state.consume(cost);
    found.map(|rel| from + rel)
}

#[cfg(test)]
fn parse_inlines(src: &str) -> Vec<InlineNode> {
    parse_inlines_with(src, None)
}

pub fn parse_inlines_with(
    src: &str,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
) -> Vec<InlineNode> {
    let mut state = InlineScanState::new(src.len());
    parse_inlines_inner(src, 0, false, canonicalize_internal, &mut state)
}

fn parse_inlines_inner(
    src: &str,
    depth: usize,
    in_link: bool,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
    state: &mut InlineScanState,
) -> Vec<InlineNode> {
    let mut out = Vec::new();
    if src.is_empty() {
        return out;
    }
    if depth >= MAX_NESTING_DEPTH {
        out.push(InlineNode::Text(src.to_string()));
        return out;
    }

    let bytes = src.as_bytes();
    std::iter::successors(Some(0usize), |&start| {
        let mut i = start;
        if i >= src.len() {
            return None;
        }
        if state.budget == 0 {
            push_text(&mut out, &src[i..]);
            return None;
        }
        let rest = &src[i..];
        let ch = rest.chars().next()?;
        let ch_len = ch.len_utf8();

        // Backslash escape for ASCII markdown punctuation.
        if ch == '\\'
            && let Some(next_ch) = rest[ch_len..].chars().next()
            && "\\`*_{}[]()#+-.!|~>".contains(next_ch)
        {
            push_text(&mut out, &rest[ch_len..ch_len + next_ch.len_utf8()]);
            i += ch_len + next_ch.len_utf8();
            return Some(i);
        }

        // Inline code span: `...` or ``...``
        if ch == '`' {
            let ticks = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            let delim = &src[i..i + ticks];
            if let Some(close) = bounded_find(src, delim, i + ticks, state) {
                let mut code = &src[i + ticks..close];
                if code.len() >= 2 && code.starts_with(' ') && code.ends_with(' ') {
                    code = &code[1..code.len() - 1];
                }
                out.push(InlineNode::Code(code.to_string()));
                i = close + ticks;
                return Some(i);
            }
            push_text(&mut out, delim);
            i += ticks;
            return Some(i);
        }

        // Images: ![alt](href) -> CSP-safe plain text placeholder (never `!` + clickable link)
        if ch == '!'
            && src.as_bytes().get(i + 1) == Some(&b'[')
            && let Some(close_bracket) = find_matching(src, i + 1, ('[', ']'), state)
            && src.as_bytes().get(close_bracket + 1) == Some(&b'(')
            && let Some(close_paren) = find_matching(src, close_bracket + 1, ('(', ')'), state)
        {
            let alt = src[i + 2..close_bracket].trim();
            if alt.is_empty() {
                push_text(&mut out, "[Image]");
            } else {
                push_text(&mut out, &format!("[Image: {alt}]"));
            }
            i = close_paren + 1;
            return Some(i);
        }

        // Angle-bracket autolinks: <https://...>, <http://...>, <mailto:...>, </?...>
        if ch == '<'
            && !in_link
            && let Some(close_angle) = bounded_find(src, ">", i + 1, state)
            && close_angle > i + 1
        {
            let inner = &src[i + 1..close_angle];
            let lower = inner.to_ascii_lowercase();
            if (lower.starts_with("https://")
                || lower.starts_with("http://")
                || lower.starts_with("mailto:")
                || inner.starts_with("/?"))
                && !inner.chars().any(char::is_whitespace)
                && let Some(safe) = sanitize_link_with(inner, canonicalize_internal)
            {
                out.push(InlineNode::Link {
                    href: safe.href,
                    internal: safe.internal,
                    children: vec![InlineNode::Text(inner.to_string())],
                });
                i = close_angle + 1;
                return Some(i);
            }
        }

        // Bare http:// or https:// autolinks (ASCII case-insensitive)
        let is_bare_url = !in_link
            && (rest
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
                || rest
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("http://")));
        if is_bare_url
            && (i == 0
                || src[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|prev| !prev.is_alphanumeric() && prev != '/'))
        {
            let end = rest
                .char_indices()
                .take(MAX_INLINE_SCAN)
                .map_while(|item| state.consume(1).then_some(item))
                .take_while(|&(_, c)| !c.is_whitespace() && !matches!(c, '<' | '>' | '"' | '\''))
                .last()
                .map_or(i, |(rel, c)| i + rel + c.len_utf8());
            // Trim trailing sentence punctuation and unmatched closing parens/brackets.
            let candidate = std::iter::successors(Some(&src[i..end]), |&text| {
                let last = text.chars().next_back()?;
                let unmatched = |open: char, close: char| {
                    last == close && text.matches(close).count() > text.matches(open).count()
                };
                (matches!(last, '.' | ',' | ';' | ':' | '!' | '?' | '}')
                    || unmatched('(', ')')
                    || unmatched('[', ']'))
                .then(|| &text[..text.len() - last.len_utf8()])
            })
            .last()
            .unwrap_or_default();
            if candidate.len() > "http://".len()
                && let Some(safe) = sanitize_link_with(candidate, canonicalize_internal)
            {
                out.push(InlineNode::Link {
                    href: safe.href,
                    internal: safe.internal,
                    children: vec![InlineNode::Text(candidate.to_string())],
                });
                i += candidate.len();
                return Some(i);
            }
        }

        // Links: [label](href) or [label](<href>)
        if ch == '['
            && !in_link
            && let Some(close_bracket) = find_matching(src, i, ('[', ']'), state)
            && src.as_bytes().get(close_bracket + 1) == Some(&b'(')
            && let Some(close_paren) = find_matching(src, close_bracket + 1, ('(', ')'), state)
        {
            let label = &src[i + 1..close_bracket];
            let raw_href = src[close_bracket + 2..close_paren].trim();
            let href_token = if let Some(inner) = raw_href
                .strip_prefix('<')
                .and_then(|s| s.split_once('>').map(|(u, _)| u))
            {
                inner.trim()
            } else {
                raw_href.split_whitespace().next().unwrap_or_default()
            };
            if let Some(safe) = sanitize_link_with(href_token, canonicalize_internal) {
                let effective_label = if label.is_empty() { href_token } else { label };
                let children = parse_inlines_inner(
                    effective_label,
                    depth + 1,
                    true,
                    canonicalize_internal,
                    state,
                );
                out.push(InlineNode::Link {
                    href: safe.href,
                    internal: safe.internal,
                    children,
                });
            } else {
                // Strip unsafe targets while still parsing inline formatting inside the label.
                let children =
                    parse_inlines_inner(label, depth + 1, in_link, canonicalize_internal, state);
                out.extend(children);
            }
            i = close_paren + 1;
            return Some(i);
        }

        // Strong: **...** or __...__
        if (rest.starts_with("**") || rest.starts_with("__")) && rest.len() > 4 {
            let delim = &rest[..2];
            if let Some(close) = bounded_find(src, delim, i + 2, state)
                && close > i + 2
            {
                let inner = &src[i + 2..close];
                let children =
                    parse_inlines_inner(inner, depth + 1, in_link, canonicalize_internal, state);
                out.push(InlineNode::Strong(children));
                i = close + 2;
                return Some(i);
            }
        }

        // Strikethrough: ~~...~~
        if rest.starts_with("~~")
            && rest.len() > 4
            && let Some(close) = bounded_find(src, "~~", i + 2, state)
            && close > i + 2
        {
            let inner = &src[i + 2..close];
            let children =
                parse_inlines_inner(inner, depth + 1, in_link, canonicalize_internal, state);
            out.push(InlineNode::Strike(children));
            i = close + 2;
            return Some(i);
        }

        // Emphasis: *...* or _..._ (avoid snake_case mid-word underscores)
        if (ch == '*' || ch == '_') && rest.len() > 2 {
            let prev_alnum = i > 0
                && src[..i]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_alphanumeric);
            let next_space = rest[1..].chars().next().is_some_and(char::is_whitespace);
            if !(ch == '_' && prev_alnum) && !next_space {
                let delim = &rest[..1];
                if let Some(close) = bounded_find(src, delim, i + 1, state)
                    && close > i + 1
                {
                    let inner = &src[i + 1..close];
                    let trailing_space = inner.chars().next_back().is_some_and(char::is_whitespace);
                    let after_alnum = src[close + 1..]
                        .chars()
                        .next()
                        .is_some_and(char::is_alphanumeric);
                    if !trailing_space && !(ch == '_' && after_alnum) {
                        let children = parse_inlines_inner(
                            inner,
                            depth + 1,
                            in_link,
                            canonicalize_internal,
                            state,
                        );
                        out.push(InlineNode::Em(children));
                        i = close + 1;
                        return Some(i);
                    }
                }
            }
        }

        push_text(&mut out, &src[i..i + ch_len]);
        i += ch_len;
        Some(i)
    })
    .for_each(|_| ());

    out
}

fn slugify_heading(text: &str, used: &mut Vec<(String, usize)>) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    text.chars().for_each(|ch| {
        if ch.is_alphanumeric() {
            slug.extend(ch.to_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    });
    let base = slug.trim_matches('-');
    let base = if base.is_empty() { "section" } else { base };
    if let Some((_, count)) = used.iter_mut().find(|(k, _)| k == base) {
        *count += 1;
        format!("{base}-{}", *count)
    } else {
        used.push((base.to_string(), 1));
        base.to_string()
    }
}

fn is_hr_line(trimmed: &str) -> bool {
    if trimmed.len() < 3 {
        return false;
    }
    let mut marks = trimmed.chars().filter(|ch| !matches!(ch, ' ' | '\t'));
    let Some(marker @ ('-' | '*' | '_')) = marks.next() else {
        return false;
    };
    marks.clone().all(|ch| ch == marker) && marks.count() >= 2
}

fn parse_heading_line(line: &str) -> Option<(u8, &str)> {
    let trimmed = line.trim_start();
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let after = &trimmed[hashes..];
    if !after.starts_with(' ') && !after.starts_with('\t') && !after.is_empty() {
        return None;
    }
    let title = after.trim().trim_end_matches('#').trim();
    Some((hashes as u8, title))
}

fn parse_fence_start(line: &str) -> Option<(char, usize, String)> {
    let trimmed = line.trim_start();
    let marker = trimmed.chars().next()?;
    if marker != '`' && marker != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == marker).count();
    if count < 3 {
        return None;
    }
    let lang = trimmed[count..]
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string();
    Some((marker, count, lang))
}

fn is_fence_end(line: &str, marker: char, min_count: usize) -> bool {
    let trimmed = line.trim();
    if trimmed.len() < min_count {
        return false;
    }
    trimmed.chars().all(|c| c == marker) && trimmed.chars().count() >= min_count
}

fn parse_list_marker(line: &str) -> Option<(usize, bool, &str)> {
    let indent = line.chars().take_while(|&c| c == ' ' || c == '\t').count();
    let rest = line.trim_start();
    if let Some(after) = rest
        .strip_prefix("- ")
        .or_else(|| rest.strip_prefix("* "))
        .or_else(|| rest.strip_prefix("+ "))
    {
        return Some((indent, false, after));
    }
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 && digits <= 4 {
        let after_digits = &rest[digits..];
        if let Some(after) = after_digits
            .strip_prefix(". ")
            .or_else(|| after_digits.strip_prefix(") "))
        {
            return Some((indent, true, after));
        }
    }
    None
}

fn split_table_cells(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let without_leading = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let inner = if without_leading.ends_with('|') && !without_leading.ends_with("\\|") {
        &without_leading[..without_leading.len() - 1]
    } else {
        without_leading
    };
    let mut cells = Vec::new();
    let mut cur = String::new();
    inner.chars().for_each(|ch| {
        if ch != '|' {
            cur.push(ch);
        } else if cur.ends_with('\\') {
            cur.pop();
            cur.push('|');
        } else {
            cells.push(cur.trim().to_string());
            cur.clear();
        }
    });
    cells.push(cur.trim().to_string());
    cells
}

fn is_table_separator(line: &str) -> bool {
    if !line.contains('|') {
        return false;
    }
    let cells = split_table_cells(line);
    !cells.is_empty()
        && cells.iter().all(|cell| {
            let stripped = cell.trim_matches(':');
            stripped.len() >= 3 && stripped.chars().all(|c| c == '-')
        })
}

fn is_block_start(lines: &[&str], idx: usize) -> bool {
    let line = lines[idx];
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }
    if parse_heading_line(line).is_some()
        || parse_fence_start(line).is_some()
        || is_hr_line(trimmed)
        || trimmed.starts_with('>')
        || parse_list_marker(line).is_some()
    {
        return true;
    }
    idx + 1 < lines.len() && line.contains('|') && is_table_separator(lines[idx + 1])
}

#[cfg(test)]
fn parse_markdown(src: &str) -> ParsedMarkdown {
    parse_markdown_with(src, None)
}

pub fn parse_markdown_with(
    src: &str,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
) -> ParsedMarkdown {
    let normalized = src.replace("\r\n", "\n").replace('\r', "\n");
    let (bounded, truncated) = match normalized.char_indices().nth(MAX_PARSE_CHARS) {
        Some((byte_idx, _)) => (&normalized[..byte_idx], true),
        None => (normalized.as_str(), false),
    };

    let lines: Vec<&str> = bounded.split('\n').collect();
    let mut headings = Vec::new();
    let mut used_slugs = Vec::new();
    let blocks = parse_blocks(
        &lines,
        0,
        canonicalize_internal,
        &mut headings,
        &mut used_slugs,
    );
    ParsedMarkdown {
        blocks,
        headings,
        truncated,
    }
}

fn parse_blocks(
    lines: &[&str],
    depth: usize,
    canonicalize_internal: Option<InternalLinkCanonicalizer>,
    headings: &mut Vec<HeadingEntry>,
    used_slugs: &mut Vec<(String, usize)>,
) -> Vec<BlockNode> {
    let mut blocks = Vec::new();
    if depth >= MAX_NESTING_DEPTH {
        let joined = lines.join("\n");
        if !joined.trim().is_empty() {
            blocks.push(BlockNode::Paragraph(vec![InlineNode::Text(joined)]));
        }
        return blocks;
    }

    std::iter::successors(Some(0usize), |&start| {
        let mut i = start;
        let line = *lines.get(i)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            i += 1;
            return Some(i);
        }

        // Fenced code block
        if let Some((marker, count, lang)) = parse_fence_start(line) {
            i += 1;
            let code_len = lines[i..]
                .iter()
                .take_while(|line| !is_fence_end(line, marker, count))
                .count();
            blocks.push(BlockNode::Code {
                lang,
                code: lines[i..i + code_len].join("\n"),
            });
            i = (i + code_len + 1).min(lines.len());
            return Some(i);
        }

        // Heading
        if let Some((level, content)) = parse_heading_line(line) {
            let inlines = parse_inlines_with(content, canonicalize_internal);
            let text = flatten_inline_text(&inlines);
            let id = if depth == 0 {
                let slug = slugify_heading(&text, used_slugs);
                if level <= 3 {
                    headings.push(HeadingEntry {
                        id: slug.clone(),
                        level,
                        text,
                    });
                }
                slug
            } else {
                String::new()
            };
            blocks.push(BlockNode::Heading { id, level, inlines });
            i += 1;
            return Some(i);
        }

        // Horizontal rule
        if is_hr_line(trimmed) {
            blocks.push(BlockNode::Hr);
            i += 1;
            return Some(i);
        }

        // Blockquote
        if trimmed.starts_with('>') {
            let quoted: Vec<&str> = lines[i..]
                .iter()
                .map_while(|line| line.trim_start().strip_prefix('>'))
                .map(|rest| rest.strip_prefix(' ').unwrap_or(rest))
                .collect();
            i += quoted.len();
            let inner = parse_blocks(
                &quoted,
                depth + 1,
                canonicalize_internal,
                headings,
                used_slugs,
            );
            blocks.push(BlockNode::Blockquote(inner));
            return Some(i);
        }

        // Pipe table
        if i + 1 < lines.len() && line.contains('|') && is_table_separator(lines[i + 1]) {
            let headers = split_table_cells(line)
                .into_iter()
                .map(|c| parse_inlines_with(&c, canonicalize_internal))
                .collect::<Vec<_>>();
            let col_count = headers.len();
            i += 2;
            let rows: Vec<_> = lines[i..]
                .iter()
                .map(|line| line.trim())
                .take_while(|line| line.contains('|'))
                .map(|line| {
                    let mut cells: Vec<Vec<InlineNode>> = split_table_cells(line)
                        .into_iter()
                        .take(col_count)
                        .map(|c| parse_inlines_with(&c, canonicalize_internal))
                        .collect();
                    cells.resize(col_count, Vec::new());
                    cells
                })
                .collect();
            i += rows.len();
            blocks.push(BlockNode::Table { headers, rows });
            return Some(i);
        }

        // List
        if let Some((base_indent, ordered, _)) = parse_list_marker(line) {
            let items = std::iter::from_fn(|| {
                let (indent, item_ordered, text) = parse_list_marker(lines.get(i)?)?;
                if indent != base_indent || item_ordered != ordered {
                    return None;
                }
                i += 1;
                let body_len = lines[i..]
                    .iter()
                    .take_while(|line| {
                        let indent = line.chars().take_while(|&c| c == ' ' || c == '\t').count();
                        !line.trim().is_empty() && indent > base_indent
                    })
                    .count();
                let body = &lines[i..i + body_len];
                i += body_len;
                // Lines before the first nested marker continue the item text.
                let (wrapped, nested) = body.split_at(
                    body.iter()
                        .take_while(|line| parse_list_marker(line).is_none())
                        .count(),
                );
                let item_text = std::iter::once(text)
                    .chain(wrapped.iter().map(|line| line.trim()))
                    .collect::<Vec<_>>()
                    .join(" ");
                let children = if nested.is_empty() {
                    Vec::new()
                } else {
                    parse_blocks(
                        nested,
                        depth + 1,
                        canonicalize_internal,
                        headings,
                        used_slugs,
                    )
                };
                // Continue loose list across blank lines if the next non-blank line is a sibling item.
                let probe = i + lines[i..]
                    .iter()
                    .take_while(|line| line.trim().is_empty())
                    .count();
                if probe > i
                    && probe < lines.len()
                    && let Some((next_indent, next_ordered, _)) = parse_list_marker(lines[probe])
                    && next_indent == base_indent
                    && next_ordered == ordered
                {
                    i = probe;
                }
                Some(ListItemNode {
                    inlines: parse_inlines_with(&item_text, canonicalize_internal),
                    children,
                })
            })
            .collect();
            blocks.push(BlockNode::List { ordered, items });
            return Some(i);
        }

        // Paragraph
        i += 1;
        let wrapped = (i..lines.len())
            .take_while(|&at| !is_block_start(lines, at))
            .count();
        let paragraph = std::iter::once(trimmed)
            .chain(lines[i..i + wrapped].iter().map(|line| line.trim()))
            .collect::<Vec<_>>()
            .join(" ");
        i += wrapped;
        blocks.push(BlockNode::Paragraph(parse_inlines_with(
            &paragraph,
            canonicalize_internal,
        )));
        Some(i)
    })
    .for_each(|_| ());

    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headings_lists_code_and_tables() {
        let md = "\
# Overview

A **bold** and *italic* note with `code` and ~~old~~.

- First item
- Second item

| Key | Value |
| --- | --- |
| Role | Owner |

```rust
let x = 1;
```
";
        let parsed = parse_markdown(md);
        assert_eq!(parsed.headings.len(), 1);
        assert_eq!(parsed.headings[0].id, "overview");
        assert_eq!(parsed.blocks.len(), 5);
        assert!(matches!(
            parsed.blocks[0],
            BlockNode::Heading { level: 1, .. }
        ));
        assert!(matches!(
            parsed.blocks[2],
            BlockNode::List { ordered: false, .. }
        ));
        assert!(matches!(parsed.blocks[3], BlockNode::Table { .. }));
        assert!(matches!(parsed.blocks[4], BlockNode::Code { .. }));
    }

    #[test]
    fn sanitizes_unsafe_links_and_strips_draft_tokens() {
        assert!(sanitize_link("javascript:alert(1)").is_none());
        assert!(sanitize_link("data:text/html,<script>").is_none());
        assert!(sanitize_link("//evil.example/path").is_none());
        assert!(sanitize_link("/?draft=secret-token").is_none());
        assert!(sanitize_link("/?document=invalid").is_none());
        assert!(sanitize_link("/?kind=pdf").is_none());
        assert!(sanitize_link("/?tab=unknown").is_none());

        let ext = sanitize_link("https://example.com/docs");
        assert_eq!(
            ext,
            Some(SanitizedLink {
                href: "https://example.com/docs".to_string(),
                internal: false
            })
        );

        let internal = sanitize_link("/?tab=files&kind=pdf&draft=ignored");
        assert_eq!(
            internal,
            Some(SanitizedLink {
                href: "/?tab=files&kind=pdf".to_string(),
                internal: true
            })
        );

        let legacy_item = sanitize_link("/?item=01960000-0000-7000-8000-000000000001");
        assert_eq!(
            legacy_item,
            Some(SanitizedLink {
                href: "/?document=01960000-0000-7000-8000-000000000001".to_string(),
                internal: true
            })
        );
    }

    #[test]
    fn snake_case_identifiers_do_not_trigger_emphasis() {
        let nodes = parse_inlines("my_var_name and _italic_");
        assert_eq!(
            nodes,
            vec![
                InlineNode::Text("my_var_name and ".to_string()),
                InlineNode::Em(vec![InlineNode::Text("italic".to_string())]),
            ]
        );
    }

    #[test]
    fn images_render_as_csp_safe_text_and_autolinks_and_escaped_tables_parse()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            parse_inlines(
                "See ![Policy chart](https://example.com/chart.png) and ![](https://example.com/a.png)"
            ),
            vec![InlineNode::Text(
                "See [Image: Policy chart] and [Image]".to_string()
            )]
        );

        let auto = parse_inlines(
            "Visit https://example.com/help. Or <mailto:alice@example.com> and [docs](<https://example.com/a(1)>).",
        );
        let links: Vec<&str> = auto
            .iter()
            .filter_map(|n| match n {
                InlineNode::Link { href, .. } => Some(href.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            links,
            vec![
                "https://example.com/help",
                "mailto:alice@example.com",
                "https://example.com/a(1)"
            ]
        );

        let tbl = parse_markdown("| Expr | Note |\n| --- | --- |\n| a \\| b |\n");
        let Some(BlockNode::Table { headers, rows }) = tbl.blocks.first() else {
            return Err("expected leading table block".into());
        };
        assert_eq!(headers.len(), 2);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].len(), 2);
        assert_eq!(flatten_inline_text(&rows[0][0]), "a | b");
        assert!(rows[0][1].is_empty());
        Ok(())
    }

    #[test]
    fn strips_unsafe_link_targets_to_label_and_preserves_internal_query_params() {
        assert_eq!(
            parse_inlines("[Click me](javascript:alert(1))"),
            vec![InlineNode::Text("Click me".to_string())]
        );
        assert_eq!(
            sanitize_link("/?space=family&tags=travel"),
            Some(SanitizedLink {
                href: "/?space=family&tag=travel".to_string(),
                internal: true,
            })
        );
        assert_eq!(
            sanitize_link(
                "/?item=01960000-0000-7000-8000-000000000001&view=history&hmode=snapshot&v=3&cmp=2"
            ),
            Some(SanitizedLink {
                href: "/?document=01960000-0000-7000-8000-000000000001&view=history&hmode=snapshot&v=3".to_string(),
                internal: true,
            })
        );
        assert_eq!(
            sanitize_link("/?item=01960000-0000-7000-8000-000000000001&view=history&v=4&cmp=2"),
            Some(SanitizedLink {
                href: "/?document=01960000-0000-7000-8000-000000000001&view=history&v=4&cmp=2"
                    .to_string(),
                internal: true,
            })
        );
    }

    #[test]
    fn truncates_oversized_markdown_cleanly_at_utf8_boundary() {
        // Multi-byte Unicode characters past MAX_PARSE_CHARS (250_000) must truncate without panic.
        let oversized = "\u{00E9}".repeat(MAX_PARSE_CHARS + 50);
        let parsed = parse_markdown(&oversized);
        assert!(parsed.truncated);
        assert!(!parsed.blocks.is_empty());
    }

    #[test]
    fn bounds_block_and_inline_nesting_depth_and_dos_scan_budget() {
        let deep_quote = format!("{}Leaf", "> ".repeat(20));
        let parsed_quote = parse_markdown(&deep_quote);
        assert!(!parsed_quote.blocks.is_empty());

        // Pathological unclosed emphasis delimiters should finish quickly under InlineScanState budget.
        let unclosed = "*a ".repeat(2000);
        let inlines = parse_inlines(&unclosed);
        assert!(!inlines.is_empty());

        // Deeply nested emphasis stops recursing cleanly.
        let deep_inline = format!("{}core{}", "**".repeat(16), "**".repeat(16));
        assert!(!parse_inlines(&deep_inline).is_empty());
    }

    #[test]
    fn parses_blockquotes_ordered_lists_hr_tilde_fences_and_deduped_heading_slugs() {
        let md = "\
## Summary

> Quoted line
>
> Second paragraph

1. First
2. Second

---

~~~python
print(1)
~~~

## Summary

## ???
";
        let parsed = parse_markdown(md);
        assert!(
            parsed
                .blocks
                .iter()
                .any(|b| matches!(b, BlockNode::Blockquote(_)))
        );
        assert!(
            parsed
                .blocks
                .iter()
                .any(|b| matches!(b, BlockNode::List { ordered: true, .. }))
        );
        assert!(parsed.blocks.iter().any(|b| matches!(b, BlockNode::Hr)));
        assert!(parsed.blocks.iter().any(|b| matches!(
            b,
            BlockNode::Code { lang, code } if lang == "python" && code.contains("print(1)")
        )));
        let ids: Vec<&str> = parsed.headings.iter().map(|h| h.id.as_str()).collect();
        assert_eq!(ids, vec!["summary", "summary-2", "section"]);
    }

    #[test]
    fn handles_backslash_escapes_multi_backtick_code_nested_links_and_custom_canonicalizer() {
        assert_eq!(
            parse_inlines(r"\*literal\* and ``code with ` tick``"),
            vec![
                InlineNode::Text("*literal* and ".to_string()),
                InlineNode::Code("code with ` tick".to_string()),
            ]
        );

        // Nested links inside link label must not produce nested InlineNode::Link.
        let nested =
            parse_inlines("[outer [inner](https://example.com/in)](https://example.com/out)");
        assert!(nested.iter().any(|n| matches!(n, InlineNode::Link { .. })));

        fn only_docs(query: &str) -> Option<String> {
            (query == "tab=docs").then(|| "/?tab=docs".to_string())
        }
        let parsed = parse_markdown_with(
            "[ok](/?tab=docs) and [blocked](/?tab=other)",
            Some(only_docs),
        );
        assert!(matches!(
            parsed.blocks.first(),
            Some(BlockNode::Paragraph(inlines))
                if inlines.iter().any(|n| matches!(
                    n,
                    InlineNode::Link { href, internal: true, .. } if href == "/?tab=docs"
                )) && !inlines.iter().any(|n| matches!(
                    n,
                    InlineNode::Link { href, .. } if href.contains("other")
                ))
        ));
    }
}
