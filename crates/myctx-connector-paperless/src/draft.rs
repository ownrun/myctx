use myctx_connector_api::{ConnectorError, Content, Draft, DraftFile, DraftMessage};
use myctx_hidden_text::mark_hidden;
use myctx_types::mime::enforce_mime_extension;
use myctx_types::{
    ConnectedAccountName, ConnectedAccountUuid, DocumentTitle, ExternalKey, PaperlessSettings, Tag,
    UploadFilename, ValidationError,
};
use serde_json::Map;

use crate::doc_id::PaperlessDocId;
use crate::documents::Document;

const MAX_TEXT_CHARS: usize = 200_000;

/// Our document for one of theirs. `pdf` gets its file, or leaves it there.
pub fn draft<'a>(
    connected_account: ConnectedAccountUuid,
    connected_account_name: &ConnectedAccountName,
    settings: &PaperlessSettings,
    document: Document,
    title: Option<DocumentTitle>,
    more_tags: &[String],
    pdf: Content<'a>,
) -> Result<Draft<'a>, ConnectorError> {
    let Document {
        doc_id,
        created,
        details,
        ..
    } = document;
    let external_key = key(connected_account, doc_id)?;
    let title = match title {
        Some(title) => title,
        None => DocumentTitle::try_truncated(&document.title).map_err(ValidationError::from)?,
    };
    // Nobody here can correct them, so they are not refused.
    let found_tags: Vec<String> = details.tags.iter().map(|tag| mark_hidden(tag)).collect();
    let tags = Tag::merge_list(
        settings
            .default_tags
            .iter()
            .chain(&found_tags)
            .chain(more_tags)
            .map(String::as_str)
            .chain(["paperless"]),
        Tag::MAX_PER_DOCUMENT,
    )?;

    let uri = &details.external_uri;
    let day = created.map(|created| created.strftime("%Y-%m-%d").to_string());
    let summary = [
        Some(format!("Paperless-ngx document ({uri})")),
        details
            .correspondent
            .as_ref()
            .map(|name| format!("from {name}")),
        details
            .document_type
            .as_ref()
            .map(|name| format!("type {name}")),
        day.as_ref().map(|day| format!("dated {day}")),
    ];
    let summary: Vec<_> = summary.into_iter().flatten().collect();
    let facts = [
        ("Source", Some(connected_account_name.to_string())),
        ("Reference", Some(format!("`{uri}`"))),
        ("Correspondent", details.correspondent.clone()),
        ("Document Type", details.document_type),
        ("Created", day),
        (
            "Archive Serial Number",
            details
                .archive_serial_number
                .map(|number| number.to_string()),
        ),
        (
            "Paperless Tags",
            (!details.tags.is_empty()).then(|| details.tags.join(", ")),
        ),
    ];
    let facts: String = facts
        .into_iter()
        .filter_map(|(name, value)| Some(format!("- **{name}:** {}\n", value?)))
        .collect();

    Ok(Draft {
        external_key: external_key.clone(),
        label: "document",
        saved_keys: vec![external_key.as_str().to_owned()],
        is_conversation: false,
        title: title.into_inner(),
        body: format!("{}.\n\n{facts}", summary.join(", ")),
        tags,
        starts_on: created,
        files: vec![DraftFile {
            filename: pdf_name(details.original_file_name.as_deref(), doc_id),
            mime_type: "application/pdf",
            description: match pdf {
                Content::Elsewhere => "Paperless-ngx document reference",
                Content::Bytes(_) | Content::Download(_) => "Paperless-ngx PDF copy",
            },
            messages: vec![0],
            // It has the rights of the file, so it is not in the body.
            text: document
                .text
                .trim()
                .chars()
                .filter(|c| *c != '\0')
                .take(MAX_TEXT_CHARS)
                .collect(),
            content: pdf,
        }],
        messages: vec![DraftMessage {
            key: external_key,
            sender: details.correspondent,
            date: created,
        }],
        noted: Map::from_iter([
            ("kind".to_owned(), "paperless".into()),
            ("doc_id".to_owned(), doc_id.get().into()),
        ]),
        external_uri: Some(details.external_uri),
    })
}

/// It finds a document that is already imported, so its form must stay: `paperless:<connected_account>:<doc_id>`.
pub fn key(
    connected_account: ConnectedAccountUuid,
    doc_id: PaperlessDocId,
) -> Result<ExternalKey, ConnectorError> {
    ExternalKey::try_new(format!(
        "paperless:{}:{doc_id}",
        connected_account.as_uuid().simple()
    ))
    .map_err(|error| ConnectorError::Other(error.into()))
}

pub fn pdf_name(original: Option<&str>, doc_id: PaperlessDocId) -> String {
    original
        .and_then(UploadFilename::sanitize_truncated)
        .map(|name| enforce_mime_extension(&name, "application/pdf"))
        .unwrap_or_else(|| format!("paperless-doc-{doc_id}.pdf"))
}

#[cfg(test)]
mod tests {
    use myctx_connector_api::DocumentDetails;
    use myctx_types::TagError;

    use super::*;

    #[test]
    fn a_pdf_keeps_its_ending_or_gets_the_number_of_its_document() -> anyhow::Result<()> {
        let doc_7 = PaperlessDocId::try_new(7)?;
        assert_eq!(pdf_name(Some("../..."), doc_7), "paperless-doc-7.pdf");
        let stem = "界".repeat(UploadFilename::MAX_CHARS);
        let name = pdf_name(Some(&format!("dir/{stem}.pdf")), doc_7);
        assert_eq!(name.chars().count(), UploadFilename::MAX_CHARS);
        assert!(name.ends_with(".pdf"));
        Ok(())
    }

    fn draft_of(
        title: &str,
        wanted_title: Option<DocumentTitle>,
        tags: &[String],
        more_tags: &[&str],
    ) -> anyhow::Result<Result<Draft<'static>, ConnectorError>> {
        let document = Document {
            doc_id: PaperlessDocId::try_new(1)?,
            title: title.to_owned(),
            created: None,
            text: String::new(),
            details: DocumentDetails {
                correspondent: None,
                document_type: None,
                tags: tags.to_vec(),
                original_file_name: None,
                external_uri: "paperless:doc/1".to_owned(),
                archive_serial_number: None,
            },
        };
        let more_tags: Vec<_> = more_tags.iter().map(ToString::to_string).collect();
        Ok(draft(
            ConnectedAccountUuid::now_v7(),
            &ConnectedAccountName::try_new("Scans")?,
            &serde_json::from_str(r#"{"base_url":"https://paperless.example.com"}"#)?,
            document,
            wanted_title,
            &more_tags,
            Content::Elsewhere,
        ))
    }

    #[test]
    fn a_wrong_tag_or_too_many_are_refused_and_not_dropped() -> anyhow::Result<()> {
        assert!(matches!(
            draft_of("Trip", None, &["bad\ntag".to_owned()], &[])?,
            Err(ConnectorError::Validation(ValidationError::Tag(
                TagError::ControlCharacters
            )))
        ));
        let marked = draft_of("Trip\u{202E}", None, &["a\u{202E}b".to_owned()], &[])??;
        assert!(marked.tags.contains(&"a\u{FFFD}b".to_owned()));
        assert_eq!(marked.title, "Trip\u{FFFD}");
        let tags: Vec<_> = (1..Tag::MAX_PER_DOCUMENT)
            .map(|i| format!("tag{i}"))
            .collect();
        assert_eq!(
            draft_of("Trip", None, &tags, &[" Paperless "])??.tags.len(),
            Tag::MAX_PER_DOCUMENT
        );
        assert!(matches!(
            draft_of("Trip", None, &tags, &["extra"])?,
            Err(ConnectorError::Validation(
                ValidationError::TooManyTags { .. }
            ))
        ));
        Ok(())
    }

    #[test]
    fn a_title_is_shortened_or_chosen_by_the_person() -> anyhow::Result<()> {
        let full = "界".repeat(DocumentTitle::MAX_CHARS);
        let long = format!("{full} and more");
        assert_eq!(draft_of(&long, None, &[], &[])??.title, full);
        let chosen = DocumentTitle::try_new("Custom title")?;
        assert_eq!(
            draft_of(&long, Some(chosen), &[], &[])??.title,
            "Custom title"
        );
        Ok(())
    }
}
