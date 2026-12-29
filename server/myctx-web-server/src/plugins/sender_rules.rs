//! The sender rules of a mailbox as the text that a person edits.

use myctx_types::SenderRule;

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
