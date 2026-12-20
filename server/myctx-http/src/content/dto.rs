use myctx_store::{DocumentCircleRow, DocumentMemberRow};
pub use myctx_wire::content::*;
pub use myctx_wire::{DocumentCircleView, DocumentMemberView};

pub(crate) fn document_member_view(row: DocumentMemberRow) -> DocumentMemberView {
    DocumentMemberView {
        member: row.member,
        role: row.role,
        from_version: row.from_version,
    }
}

pub(crate) fn document_circle_view(row: DocumentCircleRow) -> DocumentCircleView {
    DocumentCircleView {
        circle: row.circle,
        access: row.access,
        from_version: row.from_version,
    }
}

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
