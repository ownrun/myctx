//! What upload endpoints of the console and of upload links return.
use myctx_console_api::transfers as wire;
use myctx_database::records::files::contents::UploadedFileResult;
use myctx_transfers::{MultipartInitResponse, MultipartPartResponse, MultipartStatusResponse};
use myctx_types::FileStorageKind;

use crate::access::views::cannot_see_view;

pub fn init_view(row: MultipartInitResponse) -> wire::MultipartInitResponse {
    wire::MultipartInitResponse {
        upload_id: row.upload_id,
        version_id: row.version_id,
        document_id: row.document_id,
        filename: row.filename,
        total_size_bytes: row.total_size_bytes,
        part_size_bytes: row.part_size_bytes,
        total_parts: row.total_parts,
        next_part_number: row.next_part_number,
        expires_at: row.expires_at,
    }
}

pub fn part_view(row: MultipartPartResponse) -> wire::MultipartPartResponse {
    wire::MultipartPartResponse {
        upload_id: row.upload_id,
        part_number: row.part_number,
        next_part_number: row.next_part_number,
        total_parts: row.total_parts,
        uploaded_bytes: row.uploaded_bytes,
        total_size_bytes: row.total_size_bytes,
        complete_ready: row.complete_ready,
        resolved_mime_type: row.resolved_mime_type,
    }
}

pub fn status_view(row: MultipartStatusResponse) -> wire::MultipartStatusResponse {
    wire::MultipartStatusResponse {
        upload_id: row.upload_id,
        version_id: row.version_id,
        document_id: row.document_id,
        filename: row.filename,
        status: row.status,
        total_size_bytes: row.total_size_bytes,
        part_size_bytes: row.part_size_bytes,
        total_parts: row.total_parts,
        next_part_number: row.next_part_number,
        uploaded_bytes: row.uploaded_bytes,
        in_flight_part: row.in_flight_part,
        complete_ready: row.complete_ready,
        resolved_mime_type: row.resolved_mime_type,
        computed_sha256: row.computed_sha256,
        expires_at: row.expires_at,
    }
}

pub fn uploaded_file_view(row: UploadedFileResult) -> wire::UploadedFileView {
    wire::UploadedFileView {
        file_id: row.file_id,
        version_id: row.version_id,
        version: row.version,
        revision: row.revision,
        document_id: row.document_id,
        space: row.space,
        prefix: row.prefix,
        filename: row.filename,
        description: row.description.as_ref().expose().to_owned(),
        mime_type: row.mime_type,
        size_bytes: row.size_bytes,
        checksum: row.checksum,
        storage: FileStorageKind::Blob,
        cannot_see: cannot_see_view(row.cannot_see),
        created_by: row.created_by,
        created_at: row.created_at,
    }
}
