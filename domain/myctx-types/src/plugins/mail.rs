use std::time::Duration;

use nutype::nutype;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::{ImapFolder, ImapTlsMode, SyncMode};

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
pub struct MailPassword(SecretString);

/// The login of one mailbox. It is wiped. The fields keep their order, because a login that did not change must seal to
/// the same value.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MailLogin {
    pub username: String,
    #[serde(serialize_with = "expose_password")]
    #[zeroize(skip)] // It wipes itself.
    pub password: MailPassword,
}

/// The console sends the login to the server, and the server seals it as JSON.
fn expose_password<S: Serializer>(
    password: &MailPassword,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(password.as_ref().expose_secret())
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
