use myctx_console_api::records::DocumentDetailQuery;

/// Where the text starts, and how many characters of it to send.
pub fn text_page(query: &DocumentDetailQuery) -> (i32, i32) {
    let offset = query.text_offset.unwrap_or(0);
    let size = query.max_text_chars.unwrap_or(50_000);
    (
        offset.clamp(0, i64::from(i32::MAX - 1)) as i32,
        size.clamp(1_000, 100_000) as i32,
    )
}

#[cfg(test)]
mod tests;
