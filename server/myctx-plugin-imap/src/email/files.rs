use std::borrow::Cow;

use myctx_email::{Attachment, Email};
use myctx_plugin_api::{FileInfo, PluginError, Wish};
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
    pub fn wished(wish: &Wish) -> Result<Self, PluginError> {
        match &wish.only_files {
            Some(indices) if indices.len() > MAX_ATTACHMENT_INDICES => Err(PluginError::Invalid(
                format!("Too many attachment_indices: maximum is {MAX_ATTACHMENT_INDICES}."),
            )),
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
    pub fn read(&self, email: &Email<'_>, max_bytes: u64) -> Result<Vec<MailFile>, PluginError> {
        let chosen = |number: &usize| match self {
            Self::All => true,
            Self::No => false,
            Self::Only(numbers) => numbers.contains(number),
        };
        if let Self::Only(numbers) = self {
            let count = numbered(email).count();
            if let Some(index) = numbers.iter().find(|number| **number >= count) {
                return Err(PluginError::Invalid(format!(
                    "Invalid attachment index {index}: email has {count} attachment(s)."
                )));
            }
        }
        Ok(numbered(email)
            .enumerate()
            .filter(|(number, _)| chosen(number))
            .filter_map(|(_, attachment)| {
                let (bytes, SniffedMime { mime }) = importable(&attachment, max_bytes)?;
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
            let importable = importable(&attachment, max_bytes);
            let (filename, mime_type) = match &importable {
                Some((_, SniffedMime { mime })) => {
                    (importable_name(&attachment, mime), (*mime).to_owned())
                }
                None => {
                    let declared = attachment
                        .declared_type()
                        .unwrap_or_else(|| "application/octet-stream".to_owned());
                    (sanitize_filename(name(&attachment), &declared), declared)
                }
            };
            FileInfo {
                filename,
                mime_type,
                size_bytes: attachment.size(),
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
    max_bytes: u64,
) -> Option<(Cow<'a, [u8]>, SniffedMime)> {
    u64::try_from(attachment.size())
        .ok()
        .filter(|size| *size <= max_bytes)?;
    let bytes = attachment.bytes();
    let sniffed = sniff_mime(&bytes)?;
    Some((bytes, sniffed))
}

fn name<'a>(attachment: &Attachment<'a>) -> &'a str {
    attachment.name().unwrap_or("attachment")
}

fn importable_name(attachment: &Attachment<'_>, mime: &str) -> String {
    enforce_mime_extension(&sanitize_filename(name(attachment), mime), mime)
}
