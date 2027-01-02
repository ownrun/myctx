use std::collections::HashSet;

pub mod access;
pub(crate) mod auth;
pub mod feed;
pub mod records;
pub mod settings;
pub mod shared;
pub(crate) mod transfers;

fn comma_separated(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(',').map(str::trim).filter(|s| !s.is_empty())
}

fn parse_tags_csv(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    comma_separated(raw)
        .map(str::to_ascii_lowercase)
        .filter(|tag| seen.insert(tag.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_ignore_case_and_keep_the_first_occurrence() {
        assert_eq!(
            parse_tags_csv(" Tax, medical, tax ,  "),
            vec!["tax", "medical"]
        );
    }
}
