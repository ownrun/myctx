use std::time::Duration;

use myctx_hidden_text::{first_hidden, without_noise};
use myctx_secret::SecretText;
use nutype::nutype;
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

use crate::connected_accounts::{ImapFolder, ImapTlsMode, SyncMode};
use crate::content::RecordText;

/// Mail programs read what follows as encoded text, and would show something else than we do.
const ENCODED: &str = "=?";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "An address must be only the address, such as alice@example.com: ASCII, without a name and without `=?`, and with at most {} characters.",
    MailAddress::MAX_CHARS
)]
pub struct MailAddressError;

/// An address that a new mail names. It has nothing that means something else in a header.
#[nutype(
    validate(with = MailAddress::validate, error = MailAddressError),
    derive(Debug, Clone, PartialEq, Eq, Display, AsRef, Serialize, Deserialize)
)]
pub struct MailAddress(String);

impl MailAddress {
    const MAX_CHARS: usize = 254;

    fn validate(s: &str) -> Result<(), MailAddressError> {
        let in_name = |b: u8| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&b);
        let in_domain = |b: u8| b.is_ascii_alphanumeric() || b".-".contains(&b);
        match s.split_once('@') {
            Some((name, domain))
                if s.len() <= Self::MAX_CHARS
                    && !name.is_empty()
                    && !domain.is_empty()
                    && name.bytes().all(in_name)
                    && !name.contains(ENCODED)
                    && domain.bytes().all(in_domain) =>
            {
                Ok(())
            }
            _ => Err(MailAddressError),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "The subject of a mail must be one line of 1 to {} characters, without hidden characters and without `=?`.",
    MailSubject::MAX_CHARS
)]
pub struct MailSubjectError;

/// The subject of a new mail, on one line.
#[nutype(
    sanitize(with = without_noise, trim),
    validate(with = MailSubject::validate, error = MailSubjectError),
    derive(Debug, Clone, PartialEq, Eq, Display, AsRef, Serialize, Deserialize)
)]
pub struct MailSubject(String);

impl MailSubject {
    const MAX_CHARS: usize = 500;

    fn validate(s: &str) -> Result<(), MailSubjectError> {
        let allowed = !s.is_empty()
            && s.chars().count() <= Self::MAX_CHARS
            && !s.chars().any(char::is_control)
            && first_hidden(s).is_none()
            && !s.contains(ENCODED);
        allowed.then_some(()).ok_or(MailSubjectError)
    }
}

/// All the addresses of a new mail, also after resolving the addresses of an answer.
pub const MAX_MAIL_ADDRESSES: usize = 50;

/// What the owner reads before sending one mail. Only for the owner and the encrypted question.
/// The console needs Debug for its response type. Keep all fields out of it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailPreview {
    pub from: MailAddress,
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    pub subject: Option<MailSubject>,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub text: RecordText,
}

impl std::fmt::Debug for MailPreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailPreview").finish_non_exhaustive()
    }
}

/// The settings of one mailbox, without its login. They are saved as JSON, so the names of the fields must stay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailSettings {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub tls_mode: ImapTlsMode,
    #[serde(default = "default_folders")]
    pub folders: Vec<ImapFolder>,
    #[serde(default = "default_tags")]
    pub default_tags: Vec<String>,
    #[serde(default)]
    pub sender_rules: Vec<SenderRule>,
    /// When true, only emails matching at least one `sender_rules` entry are imported.
    #[serde(default)]
    pub only_matching_rules: bool,
    #[serde(default = "default_save_attachments")]
    pub save_attachments: bool,
    #[serde(default = "default_max_initial")]
    pub max_initial_messages: u32,
    #[serde(
        rename = "poll_interval_secs",
        default = "default_poll_interval",
        with = "duration_secs"
    )]
    pub poll_interval: Duration,
    #[serde(default)]
    pub sync_mode: SyncMode,
}

/// Optional deterministic routing/tagging rule matched against email sender/subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderRule {
    /// Case-insensitive substring matched against `From` address/display name or `List-Id`.
    pub from_contains: String,
    /// Optional case-insensitive substring matched against `Subject`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_contains: Option<String>,
    /// Tags added to imported documents matching this rule (lowercase).
    #[serde(default)]
    pub tags: Vec<String>,
}

#[nutype(derive(Debug, Clone, AsRef, Deserialize))]
pub struct MailPassword(SecretText);

/// The login of one mailbox. It is wiped. The fields keep their order, because a login that did not change must seal to
/// the same value.
#[derive(Debug, Clone, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct MailLogin {
    pub username: String,
    // The console sends it to the server, and the server seals the login as JSON.
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    #[zeroize(skip)] // It wipes itself.
    pub password: MailPassword,
}

fn default_port() -> u16 {
    993
}
fn default_folders() -> Vec<ImapFolder> {
    ImapFolder::try_new("INBOX").into_iter().collect()
}
fn default_tags() -> Vec<String> {
    vec!["email".to_string()]
}
fn default_save_attachments() -> bool {
    true
}
fn default_max_initial() -> u32 {
    50
}
fn default_poll_interval() -> Duration {
    Duration::from_secs(300)
}

mod duration_secs {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u64(value.as_secs())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        u64::deserialize(deserializer).map(Duration::from_secs)
    }
}
