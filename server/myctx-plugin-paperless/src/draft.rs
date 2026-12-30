use myctx_plugin_api::{Content, Draft, DraftFile, DraftMessage, PluginError};
use myctx_types::mime::enforce_mime_extension;
use myctx_types::{
    DocumentTitle, ExternalKey, PaperlessDocId, PaperlessSettings, PluginUuid, Tag, UploadFilename,
    ValidationError,
};
use serde_json::Map;

use crate::documents::PaperlessDocumentDetail;

const MAX_PAPERLESS_OCR_IMPORT_CHARS: usize = 200_000;

/// Sanitize a Paperless document filename to a safe basename (no path traversal or control chars).
pub fn sanitize_pdf_filename(raw: Option<&str>, doc_id: PaperlessDocId) -> String {
    raw.and_then(UploadFilename::sanitize_truncated)
        .map(|name| enforce_mime_extension(&name, "application/pdf"))
        .unwrap_or_else(|| format!("paperless-doc-{doc_id}.pdf"))
}

/// Build clean Markdown body, normalized tags, title, and metadata for importing a Paperless document.
pub fn prepare_paperless_document_for_import(
    plugin_id: PluginUuid,
    plugin_name: &str,
    cfg: &PaperlessSettings,
    doc: &PaperlessDocumentDetail,
    title_override: Option<DocumentTitle>,
    extra_tags: &[String],
) -> Result<Draft<'static>, PluginError> {
    let external_key = ExternalKey::try_new(format_paperless_external_key(plugin_id, doc.doc_id))
        .map_err(|err| PluginError::Other(err.into()))?;
    let external_uri = format_paperless_external_uri(doc.doc_id);

    let title = match title_override {
        Some(title) => title.into_inner(),
        None => {
            let cleaned: String = doc.title.chars().filter(|ch| !ch.is_control()).collect();
            if cleaned.trim().is_empty() {
                format!("Paperless document #{}", doc.doc_id)
            } else {
                DocumentTitle::try_truncated(cleaned)
                    .map_err(ValidationError::from)?
                    .into_inner()
            }
        }
    };
    let tags = Tag::merge_list(
        cfg.default_tags
            .iter()
            .chain(&doc.tags)
            .chain(extra_tags)
            .map(String::as_str)
            .chain(["paperless"]),
        Tag::MAX_PER_DOCUMENT,
    )?;

    // Build crisp 1-2 line summary + structured metadata.
    let mut summary_parts = vec![format!("Paperless-ngx document ({external_uri})")];
    if let Some(ref corr) = doc.correspondent {
        summary_parts.push(format!("from {corr}"));
    }
    if let Some(ref dtype) = doc.document_type {
        summary_parts.push(format!("type {dtype}"));
    }
    if let Some(created) = doc.created {
        summary_parts.push(format!("dated {}", created.strftime("%Y-%m-%d")));
    }

    let mut body = String::new();
    body.push_str(&summary_parts.join(", "));
    body.push_str(".\n\n");
    body.push_str(&format!("- **Source:** {plugin_name}\n"));
    body.push_str(&format!("- **Reference:** `{external_uri}`\n"));
    if let Some(ref corr) = doc.correspondent {
        body.push_str(&format!("- **Correspondent:** {corr}\n"));
    }
    if let Some(ref dtype) = doc.document_type {
        body.push_str(&format!("- **Document Type:** {dtype}\n"));
    }
    if let Some(created) = doc.created {
        body.push_str(&format!(
            "- **Created:** {}\n",
            created.strftime("%Y-%m-%d")
        ));
    }
    if let Some(asn) = doc.archive_serial_number {
        body.push_str(&format!("- **Archive Serial Number:** {asn}\n"));
    }
    if !doc.tags.is_empty() {
        body.push_str(&format!("- **Paperless Tags:** {}\n", doc.tags.join(", ")));
    }

    // File content follows the attachment's permissions, including after protection.
    let ocr = doc
        .content
        .trim()
        .chars()
        .filter(|c| *c != '\0')
        .take(MAX_PAPERLESS_OCR_IMPORT_CHARS)
        .collect();

    Ok(Draft {
        external_key: external_key.clone(),
        label: "document",
        saved_keys: vec![external_key.as_str().to_owned()],
        is_conversation: false,
        title,
        body,
        tags,
        starts_on: doc.created,
        files: vec![DraftFile {
            filename: sanitize_pdf_filename(doc.original_file_name.as_deref(), doc.doc_id),
            mime_type: "application/pdf",
            description: "Paperless-ngx document reference",
            messages: vec![0],
            text: ocr,
            content: Content::Elsewhere,
        }],
        messages: vec![DraftMessage {
            key: external_key,
            sender: doc.correspondent.clone(),
            date: doc.created,
        }],
        noted: Map::from_iter([
            ("kind".to_owned(), "paperless".into()),
            ("doc_id".to_owned(), doc.doc_id.get().into()),
        ]),
        external_uri: Some(external_uri),
    })
}

/// Format the canonical plugin-bound Paperless `external_key`: `paperless:<plugin32>:<doc_id>`.
pub fn format_paperless_external_key(plugin_id: PluginUuid, doc_id: PaperlessDocId) -> String {
    format!("paperless:{}:{doc_id}", plugin_id.as_uuid().simple())
}

/// The address that an imported document keeps of its original: `paperless:doc/<doc_id>`.
pub fn format_paperless_external_uri(doc_id: PaperlessDocId) -> String {
    format!("paperless:doc/{doc_id}")
}

#[cfg(test)]
mod tests {
    use myctx_types::TagError;

    use super::*;

    #[test]
    fn imported_pdf_filenames_preserve_the_extension_and_doc_id_fallback() -> anyhow::Result<()> {
        let doc_7 = PaperlessDocId::try_new(7)?;
        assert_eq!(
            sanitize_pdf_filename(Some("../..."), doc_7),
            "paperless-doc-7.pdf"
        );
        let stem = "界".repeat(UploadFilename::MAX_CHARS);
        let filename = sanitize_pdf_filename(Some(&format!("dir/{stem}.pdf")), doc_7);
        assert_eq!(filename.chars().count(), UploadFilename::MAX_CHARS);
        assert!(filename.ends_with(".pdf"));
        Ok(())
    }

    #[test]
    fn paperless_rejects_invalid_or_excess_tags_instead_of_dropping_them() -> anyhow::Result<()> {
        let cfg: PaperlessSettings =
            serde_json::from_str(r#"{"base_url":"https://paperless.example.com"}"#)?;
        let mut doc = PaperlessDocumentDetail {
            doc_id: PaperlessDocId::try_new(1)?,
            title: "Trip".into(),
            correspondent: None,
            document_type: None,
            tags: vec!["bad\ntag".into()],
            created: None,
            archive_serial_number: None,
            original_file_name: None,
            content: String::new(),
        };
        let prepare = |doc: &PaperlessDocumentDetail, extra: &[String]| {
            prepare_paperless_document_for_import(
                PluginUuid::now_v7(),
                "Docs",
                &cfg,
                doc,
                None,
                extra,
            )
        };
        assert!(matches!(
            prepare(&doc, &[]),
            Err(PluginError::Validation(ValidationError::Tag(
                TagError::ControlCharacters
            )))
        ));
        doc.tags = (1..Tag::MAX_PER_DOCUMENT)
            .map(|i| format!("tag{i}"))
            .collect();
        assert_eq!(
            prepare(&doc, &[" Paperless ".into()])?.tags.len(),
            Tag::MAX_PER_DOCUMENT
        );
        assert!(matches!(
            prepare(&doc, &["extra".into()]),
            Err(PluginError::Validation(ValidationError::TooManyTags { .. }))
        ));
        Ok(())
    }
}
