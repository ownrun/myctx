use std::borrow::Cow;

use myctx_connector_api::{ConnectorError, FileInfo, Wish};
use myctx_email::{Attachment, Email, visible};
use myctx_types::mime::{SniffedMime, enforce_mime_extension, sanitize_filename, sniff_mime};

const MAX_ATTACHMENT_INDICES: usize = 64;
const MAX_ATTACHMENTS_PER_EMAIL: usize = 10;
/// A person chooses a file by its number in the preview. The files after these have none.
const MAX_NUMBERED_ATTACHMENTS: usize = MAX_ATTACHMENTS_PER_EMAIL * 2;

/// A file that an import saves.
#[derive(Debug, Clone)]
pub struct MailFile {
    pub filename: String,
    pub mime_type: &'static str,
    pub bytes: Vec<u8>,
}

/// The attachments that an import saves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Files {
    All,
    No,
    /// Sorted, without repeats.
    Only(Vec<usize>),
}

impl Files {
    pub fn wished(wish: &Wish) -> Result<Self, ConnectorError> {
        match &wish.only_files {
            Some(indices) if indices.len() > MAX_ATTACHMENT_INDICES => {
                Err(ConnectorError::Invalid(format!(
                    "Too many attachment_indices: maximum is {MAX_ATTACHMENT_INDICES}."
                )))
            }
            Some(indices) => {
                let mut indices = indices.clone();
                indices.sort_unstable();
                indices.dedup();
                Ok(Self::Only(indices))
            }
            None if wish.files.unwrap_or(true) => Ok(Self::All),
            None => Ok(Self::No),
        }
    }

    /// Leaves out what myctx does not save, also if somebody chose it.
    pub fn read(&self, email: &Email<'_>, max_bytes: u64) -> Result<Vec<MailFile>, ConnectorError> {
        let chosen = |number: &usize| match self {
            Self::All => true,
            Self::No => false,
            Self::Only(numbers) => numbers.contains(number),
        };
        if let Self::Only(numbers) = self {
            let count = numbered(email).count();
            if let Some(index) = numbers.iter().find(|number| **number >= count) {
                return Err(ConnectorError::Invalid(format!(
                    "Invalid attachment index {index}: email has {count} attachment(s)."
                )));
            }
        }
        Ok(numbered(email)
            .enumerate()
            .filter(|(number, _)| chosen(number))
            .filter_map(|(_, attachment)| {
                let (bytes, SniffedMime { mime }) =
                    importable(&attachment, attachment.size(), max_bytes)?;
                Some(MailFile {
                    filename: importable_name(&attachment, mime),
                    mime_type: mime,
                    bytes: bytes.into_owned(),
                })
            })
            .take(MAX_ATTACHMENTS_PER_EMAIL)
            .collect())
    }
}

/// All files that have a number, also those that myctx does not save.
pub fn list_files(email: &Email<'_>, max_bytes: u64) -> Vec<FileInfo> {
    numbered(email)
        .map(|attachment| {
            let size_bytes = attachment.size();
            let importable = importable(&attachment, size_bytes, max_bytes);
            let (filename, mime_type) = match &importable {
                Some((_, SniffedMime { mime })) => {
                    (importable_name(&attachment, mime), (*mime).to_owned())
                }
                None => {
                    let declared = attachment
                        .declared_type()
                        .map(|declared| visible(&declared))
                        .filter(|declared| !declared.is_empty())
                        .unwrap_or_else(|| "application/octet-stream".to_owned());
                    (sanitize_filename(&name(&attachment), &declared), declared)
                }
            };
            FileInfo {
                filename,
                mime_type,
                size_bytes,
                importable: importable.is_some(),
                is_inline: attachment.is_inline(),
            }
        })
        .collect()
}

fn numbered<'a>(email: &'a Email<'_>) -> impl Iterator<Item = Attachment<'a>> {
    email.attachments().take(MAX_NUMBERED_ATTACHMENTS)
}

/// The bytes and their type, if myctx saves such a file. The bytes decide, not what the sender says.
fn importable<'a>(
    attachment: &Attachment<'a>,
    size: usize,
    max_bytes: u64,
) -> Option<(Cow<'a, [u8]>, SniffedMime)> {
    u64::try_from(size).ok().filter(|size| *size <= max_bytes)?;
    let bytes = attachment.bytes();
    let sniffed = sniff_mime(&bytes)?;
    Some((bytes, sniffed))
}

fn name(attachment: &Attachment<'_>) -> String {
    visible(attachment.name().unwrap_or("attachment"))
}

fn importable_name(attachment: &Attachment<'_>, mime: &str) -> String {
    enforce_mime_extension(&sanitize_filename(&name(attachment), mime), mime)
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    const PDF: &str = "%PDF-1.4 lease";

    fn mail(files: &[(&str, &str)]) -> String {
        let parts: String = files
            .iter()
            .map(|(name, text)| {
                format!(
                    "--B\r\nContent-Type: application/pdf; name={name}\r\nContent-Disposition: attachment\r\n\r\n{text}\r\n"
                )
            })
            .collect();
        format!(
            "From: lee@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n{parts}--B--\r\n"
        )
    }

    fn saved(raw: &str, files: &Files, max_bytes: u64) -> anyhow::Result<Vec<String>> {
        let email = Email::parse(raw.as_bytes()).context("expected an email")?;
        let files = files.read(&email, max_bytes)?;
        Ok(files.into_iter().map(|file| file.filename).collect())
    }

    #[test]
    fn a_file_may_be_as_large_as_the_limit() -> anyhow::Result<()> {
        let raw = mail(&[("lease.pdf", PDF)]);
        let email = Email::parse(raw.as_bytes()).context("expected an email")?;
        let size = u64::try_from(PDF.len())?;
        assert_eq!(saved(&raw, &Files::All, size)?, ["lease.pdf"]);
        assert!(saved(&raw, &Files::All, size - 1)?.is_empty());
        assert!(list_files(&email, size)[0].importable);
        let too_large = &list_files(&email, size - 1)[0];
        assert!(!too_large.importable);
        assert_eq!(too_large.size_bytes, PDF.len());
        Ok(())
    }

    #[test]
    fn a_type_that_nobody_sees_is_no_type() -> anyhow::Result<()> {
        let raw = mail(&[("notes.txt", "Hi")]).replace("application/pdf", "\u{200b}");
        let email = Email::parse(raw.as_bytes()).context("expected an email")?;
        assert_eq!(
            list_files(&email, 1024)[0].mime_type,
            "application/octet-stream"
        );
        Ok(())
    }

    #[test]
    fn at_most_ten_files_are_saved() -> anyhow::Result<()> {
        let raw = mail(&[("scan.pdf", PDF); 12]);
        assert_eq!(saved(&raw, &Files::All, 1024)?.len(), 10);
        let chosen = Files::Only((0..12).collect());
        assert_eq!(saved(&raw, &chosen, 1024)?.len(), 10);
        Ok(())
    }

    #[test]
    fn a_file_that_is_not_saved_keeps_its_number() -> anyhow::Result<()> {
        let raw = mail(&[("tool.exe", "MZ"), ("lease.pdf", PDF)]);
        let email = Email::parse(raw.as_bytes()).context("expected an email")?;
        let listed: Vec<_> = list_files(&email, 1024)
            .into_iter()
            .map(|file| file.importable)
            .collect();
        assert_eq!(listed, [false, true]);
        assert!(saved(&raw, &Files::Only(vec![0]), 1024)?.is_empty());
        assert_eq!(saved(&raw, &Files::Only(vec![1]), 1024)?, ["lease.pdf"]);
        Ok(())
    }
}
