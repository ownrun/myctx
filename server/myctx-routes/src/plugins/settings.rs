//! The saved settings of each kind of plugin, as the console shows and enters them. The plugin of the kind checks them.

use myctx_types::{ImapFolder, ImapTlsMode, SyncMode};
use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailSettings {
    pub host: String,
    pub port: u16,
    pub tls_mode: ImapTlsMode,
    pub folders: Vec<ImapFolder>,
    pub default_tags: Vec<String>,
    pub sender_rules: Vec<SenderRule>,
    pub only_matching_rules: bool,
    pub save_attachments: bool,
    pub max_initial_messages: u32,
    pub poll_interval_secs: u64,
    pub sync_mode: SyncMode,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderRule {
    pub from_contains: String,
    #[serde(default)]
    pub subject_contains: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessSettings {
    pub base_url: String,
    pub default_tags: Vec<String>,
    pub include_tags: Vec<String>,
    pub save_pdf: bool,
    pub sync_mode: SyncMode,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitwardenSettings {
    pub base_url: String,
}

#[derive(Serialize)]
pub struct MailLogin<'a> {
    pub username: &'a str,
    pub password: &'a str,
}

#[derive(Serialize)]
pub struct PaperlessLogin<'a> {
    pub api_token: &'a str,
}

#[derive(Serialize)]
pub struct BitwardenLogin<'a> {
    pub email: &'a str,
    pub client_id: &'a str,
    pub client_secret: &'a str,
}

/// Rules as lines that a person can edit (`from_contains[|subject_contains]=tag1,tag2`).
pub fn format_sender_rules(rules: &[SenderRule]) -> String {
    rules
        .iter()
        .map(|rule| {
            let matcher = match &rule.subject_contains {
                Some(subject) => format!("{}|{subject}", rule.from_contains),
                None => rule.from_contains.clone(),
            };
            if rule.tags.is_empty() {
                matcher
            } else {
                format!("{matcher}={}", rule.tags.join(","))
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Read the lines of [`format_sender_rules`]. Skip empty lines and those that start with `#`.
pub fn parse_sender_rules(raw: &str) -> Vec<SenderRule> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (matcher, tags) = line.split_once('=').unwrap_or((line, ""));
            let (from, subject) = matcher.split_once('|').unwrap_or((matcher, ""));
            SenderRule {
                from_contains: from.trim().to_owned(),
                subject_contains: Some(subject.trim())
                    .filter(|subject| !subject.is_empty())
                    .map(str::to_owned),
                tags: tags
                    .split(',')
                    .map(str::trim)
                    .filter(|tag| !tag.is_empty())
                    .map(str::to_owned)
                    .collect(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_format_sender_rules_roundtrip() {
        let input = "\
# School newsletters
school-portal.example=school,kids
@school.edu|field trip=school,trip

teacher@school.edu
|invoice=money
";
        let rules = parse_sender_rules(input);
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0].from_contains, "school-portal.example");
        assert_eq!(rules[0].subject_contains, None);
        assert_eq!(rules[0].tags, vec!["school", "kids"]);
        assert_eq!(rules[1].from_contains, "@school.edu");
        assert_eq!(rules[1].subject_contains.as_deref(), Some("field trip"));
        assert_eq!(rules[1].tags, vec!["school", "trip"]);
        assert_eq!(rules[2].from_contains, "teacher@school.edu");
        assert!(rules[2].tags.is_empty());
        assert_eq!(rules[3].from_contains, "");
        let lines = format_sender_rules(&rules);
        assert!(lines.contains("school-portal.example=school,kids"));
        assert!(lines.contains("\n|invoice=money"));
        assert_eq!(parse_sender_rules(&lines), rules);
    }
}
