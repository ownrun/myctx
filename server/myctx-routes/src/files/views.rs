//! What upload endpoints of the console and of upload links return.
use myctx_access::sharing::CannotSee;
use myctx_console_api::content as wire;
use myctx_records::files::contents::UploadedFileResult;
use myctx_transfers::{MultipartInitResponse, MultipartPartResponse, MultipartStatusResponse};
use myctx_types::FileStorageKind;

pub fn init_view(row: MultipartInitResponse) -> wire::MultipartInitResponse {
    wire::MultipartInitResponse {
        upload_id: row.upload_id,
        version_id: row.version_id,
        document_id: row.document_id,
        store_name: row.store_name,
        filename: row.filename,
        total_size_bytes: row.total_size_bytes,
        part_size_bytes: row.part_size_bytes,
        total_parts: row.total_parts,
        chunks_per_part: row.chunks_per_part,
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
        plaintext_bytes: row.plaintext_bytes,
        ciphertext_bytes: row.ciphertext_bytes,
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
        store_name: row.store_name,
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
        created_at: row.created_at,
        updated_at: row.updated_at,
        expires_at: row.expires_at,
    }
}

/// `None` if everybody can see it.
pub fn cannot_see_view(row: CannotSee) -> Option<wire::CannotSee> {
    let view = wire::CannotSee {
        members: row.members,
        circles: row.circles,
    };
    (!view.is_empty()).then_some(view)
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
        description: row.description,
        mime_type: row.mime_type,
        size_bytes: row.size_bytes,
        checksum: row.checksum,
        storage: FileStorageKind::Blob,
        external_uri: None,
        cannot_see: cannot_see_view(row.cannot_see),
        created_by: row.created_by,
        created_at: row.created_at,
    }
}
