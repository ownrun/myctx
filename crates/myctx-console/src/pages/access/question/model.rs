use myctx_console_api::access::{ApprovalTime, QuestionRecordView};
use myctx_types::{RecordKind, RecordLevel, Username};

/// What the person can choose for one record, with the words for it.
pub(super) fn level_choices(kind: RecordKind) -> Vec<(RecordLevel, &'static str)> {
    let edit = match kind {
        RecordKind::Document => "Read and edit",
        RecordKind::File => "Read and replace",
    };
    vec![(RecordLevel::Read, "Only read"), (RecordLevel::Edit, edit)]
}

pub(super) const TIMES: [(ApprovalTime, &str); 3] = [
    (ApprovalTime::TenMinutes, "10 minutes"),
    (ApprovalTime::OneDay, "One day"),
    (ApprovalTime::UntilEnded, "Until I end it"),
];

pub(super) fn count_of_records(count: usize) -> String {
    match count {
        1 => "1 record".to_string(),
        n => format!("{n} records"),
    }
}

pub(super) fn allow_label(chosen: usize, all: usize) -> String {
    match all {
        1 => "Allow".to_string(),
        _ if chosen == all => format!("Allow all {all}"),
        _ => format!("Allow {chosen} of {all}"),
    }
}

/// `Sensitive document in household, House. Shared with dad, lee and the circle family`.
pub(super) fn describe_record(record: &QuestionRecordView, me: &Username) -> String {
    let kind = match (record.sensitive, record.kind) {
        (true, RecordKind::Document) => "Sensitive document",
        (true, RecordKind::File) => "Sensitive file",
        (false, RecordKind::Document) => "Document",
        (false, RecordKind::File) => "File",
    };
    let prefix = record.prefix.as_str();
    let mut place = record.space.to_string();
    if !prefix.is_empty() {
        place += &format!(", {prefix}");
    }
    if record.archived {
        place += ". Archived";
    }
    let people = record
        .access
        .members
        .iter()
        .filter(|row| row.member != *me)
        .map(|row| row.member.to_string());
    let circles = record
        .access
        .circles
        .iter()
        .map(|row| format!("the circle {}", row.circle));
    let others: Vec<String> = people.chain(circles).collect();
    match others.split_last() {
        None => format!("{kind} in {place}"),
        Some((last, [])) => format!("{kind} in {place}. Shared with {last}"),
        Some((last, rest)) => {
            format!(
                "{kind} in {place}. Shared with {} and {last}",
                rest.join(", ")
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use myctx_console_api::Timestamp;
    use myctx_console_api::access::{
        DocumentAccessSummary, DocumentCircleView, DocumentMemberView,
    };
    use myctx_types::{AclRole, CircleAccess, CircleName, RecordPrefix, RecordUuid, SpaceName};

    use super::*;

    #[test]
    fn a_record_says_what_it_is_and_who_else_sees_it() -> anyhow::Result<()> {
        let member = |name: &str| {
            anyhow::Ok(DocumentMemberView {
                member: Username::try_new(name)?,
                role: AclRole::Read,
                added_at: Timestamp::UNIX_EPOCH,
            })
        };
        let mom = Username::try_new("mom")?;
        let mut record = QuestionRecordView {
            id: RecordUuid::now_v7(),
            kind: RecordKind::Document,
            title: "Home Wi-Fi".to_string(),
            space: SpaceName::try_new("household")?,
            prefix: RecordPrefix::try_new("House")?,
            sensitive: true,
            archived: false,
            asked: RecordLevel::Edit,
            most: RecordLevel::Edit,
            access: DocumentAccessSummary {
                members: vec![member("mom")?, member("dad")?, member("lee")?],
                circles: vec![DocumentCircleView {
                    circle: CircleName::try_new("family")?,
                    access: CircleAccess::Read,
                    added_at: Timestamp::UNIX_EPOCH,
                }],
            },
        };
        assert_eq!(
            describe_record(&record, &mom),
            "Sensitive document in household, House. Shared with dad, lee and the circle family"
        );
        record.access.members.truncate(1);
        record.archived = true;
        assert_eq!(
            describe_record(&record, &mom),
            "Sensitive document in household, House. Archived. Shared with the circle family"
        );
        record.archived = false;
        record.access.circles.clear();
        record.prefix = RecordPrefix::default();
        record.kind = RecordKind::File;
        record.sensitive = false;
        assert_eq!(describe_record(&record, &mom), "File in household");
        Ok(())
    }

    #[test]
    fn the_button_counts_what_is_ticked() {
        assert_eq!(allow_label(1, 1), "Allow");
        assert_eq!(allow_label(3, 3), "Allow all 3");
        assert_eq!(allow_label(2, 3), "Allow 2 of 3");
    }
}
