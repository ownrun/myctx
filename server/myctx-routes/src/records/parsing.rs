use myctx_console_api::content::{DocumentDetailQuery, VersionDetailQuery};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDetailParams {
    pub body_offset: i32,
    pub max_body_chars: i32,
    pub include_archived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVersionDetailParams {
    pub body_offset: i32,
    pub max_body_chars: i32,
}

fn clamp_body_page(offset: Option<i64>, size: Option<i64>) -> (i32, i32) {
    let offset = offset.unwrap_or(0).clamp(0, i64::from(i32::MAX - 1));
    let size = size.unwrap_or(50_000).clamp(1_000, 100_000);
    (offset as i32, size as i32)
}

pub fn parse_detail_params(q: &DocumentDetailQuery) -> ParsedDetailParams {
    let (body_offset, max_body_chars) = clamp_body_page(q.body_offset, q.max_body_chars);
    let include_archived = q.include_archived.unwrap_or(false);

    ParsedDetailParams {
        body_offset,
        max_body_chars,
        include_archived,
    }
}

pub fn parse_version_detail_params(q: &VersionDetailQuery) -> ParsedVersionDetailParams {
    let (body_offset, max_body_chars) = clamp_body_page(q.body_offset, q.max_body_chars);

    ParsedVersionDetailParams {
        body_offset,
        max_body_chars,
    }
}

#[cfg(test)]
mod tests;
