//! The words for what an assistant did. The records stand between the two parts, as links.
use myctx_console_api::access::{ActionEffectView, ActionMailView, ActionRecordView, ActionView};
use myctx_types::{CallAction, CircleName, LinkRelation, MailChangeState, RecordUuid, Username};

/// A change, or what followed from one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub action: CallAction,
    pub records: Vec<ActionRecordView>,
    pub circle: Option<CircleName>,
    pub member: Option<Username>,
    pub other: Option<ActionRecordView>,
    pub relation: Option<LinkRelation>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub changed: Vec<String>,
    pub mails: Vec<ActionMailView>,
    pub item_count: Option<i64>,
}

impl Change {
    pub fn of(action: &ActionView) -> Self {
        Self {
            action: action.action,
            records: action.records.clone(),
            circle: action.circle.clone(),
            member: action.member.clone(),
            other: action.other.clone(),
            relation: action.relation.clone(),
            from: action.from.clone(),
            to: action.to.clone(),
            changed: action.changed.clone(),
            mails: action.mails.clone(),
            item_count: action.item_count,
        }
    }

    pub fn effect(effect: ActionEffectView) -> Self {
        Self {
            action: effect.action,
            records: effect.records,
            circle: effect.circle,
            member: effect.member,
            other: effect.other,
            relation: effect.relation,
            from: None,
            to: effect.to,
            changed: Vec::new(),
            mails: Vec::new(),
            item_count: None,
        }
    }

    fn who(&self) -> &str {
        self.member.as_ref().map_or("somebody", Username::as_str)
    }

    /// Whom the records are shared with. Without records, the change is about the circle itself.
    fn with(&self) -> String {
        match &self.circle {
            Some(circle) if !self.records.is_empty() => format!("the circle {circle}"),
            _ => self.who().to_string(),
        }
    }

    pub fn before(&self) -> String {
        match self.action {
            CallAction::Create => "Created",
            CallAction::Update => "Changed",
            CallAction::RestoreVersion => "Went back to an earlier version of",
            CallAction::Move => "Moved",
            CallAction::Share => "Shared",
            CallAction::Unshare => "Stopped sharing",
            CallAction::SetRole => return format!("Changed the role of {} in", self.with()),
            CallAction::Leave => "Left",
            CallAction::AddMember => return format!("Added {} to", self.who()),
            CallAction::RemoveMember => return format!("Removed {} from", self.who()),
            CallAction::MarkSensitive => "Marked as sensitive:",
            CallAction::MarkOrdinary => "Made ordinary:",
            CallAction::Archive => "Archived",
            CallAction::Restore => "Restored",
            CallAction::Delete => "Deleted",
            CallAction::Link if !self.changed.is_empty() => "Changed the note on the link from",
            CallAction::Link => "Linked",
            CallAction::Unlink => "Removed the link from",
            CallAction::Dismiss | CallAction::Undismiss => {
                let items = match self.item_count {
                    Some(1) => "1 item".to_string(),
                    Some(n) => format!("{n} items"),
                    None => "items".to_string(),
                };
                return if self.action == CallAction::Dismiss {
                    format!("Skipped {items}")
                } else {
                    format!("Showed {items} again")
                };
            }
            CallAction::ArchiveMail => return self.moved("Archived", "archive"),
            CallAction::UnarchiveMail => return self.moved("Moved back", "move back"),
            CallAction::SaveConnectedFile => "Tried to upload a file",
            CallAction::DeleteConnectedFile => "Tried to move files to the trash",
            CallAction::DeleteMail => {
                return format!("{} to the trash", self.moved("Moved", "move"));
            }
            CallAction::SendMail => match self.mails.first().map(|mail| mail.state) {
                Some(MailChangeState::Done) => "Sent a mail",
                Some(MailChangeState::Failed) => "Could not send a mail",
                Some(MailChangeState::Unknown) | None => "Tried to send a mail",
            },
            CallAction::DraftMail => match self.mails.first().map(|mail| mail.state) {
                Some(MailChangeState::Failed | MailChangeState::Unknown) => "Tried to save a draft",
                // The details went with the account.
                Some(MailChangeState::Done) | None => "Saved a draft",
            },
        }
        .to_string()
    }

    /// What stands after the records or the circle, and before the second record of a link.
    pub fn after(&self) -> String {
        let from = |word| self.from.as_ref().map(|from| format!(" {word} {from}"));
        let to = |word| self.to.as_ref().map(|to| format!(" {word} {to}"));
        let was = || self.from.as_ref().map(|from| format!(" (was {from})"));
        match self.action {
            CallAction::Create => to("in"),
            CallAction::Update => (!self.changed.is_empty()).then(|| {
                let fields: Vec<_> = self
                    .changed
                    .iter()
                    .map(|field| field_label(field))
                    .collect();
                format!(": {}", fields.join(", "))
            }),
            CallAction::Move | CallAction::SetRole => {
                Some([from("from"), to("to")].into_iter().flatten().collect())
            }
            CallAction::Share => Some(format!(
                " with {}{}",
                self.with(),
                to("as").unwrap_or_default()
            )),
            CallAction::Unshare => Some(format!(
                " with {}{}",
                self.with(),
                was().unwrap_or_default()
            )),
            CallAction::AddMember => to("as"),
            CallAction::Leave | CallAction::RemoveMember => was(),
            CallAction::Link | CallAction::Unlink => Some(match &self.relation {
                Some(relation) => format!(" ({relation}) to"),
                None => " to".to_string(),
            }),
            CallAction::RestoreVersion
            | CallAction::MarkSensitive
            | CallAction::MarkOrdinary
            | CallAction::Archive
            | CallAction::Restore
            | CallAction::Delete => None,
            CallAction::ArchiveMail
            | CallAction::UnarchiveMail
            | CallAction::DraftMail
            | CallAction::DeleteMail
            | CallAction::SaveConnectedFile
            | CallAction::DeleteConnectedFile
            | CallAction::Dismiss
            | CallAction::Undismiss => to("in"),
            CallAction::SendMail => to("from"),
        }
        .unwrap_or_default()
    }

    fn moved(&self, done_word: &str, word: &str) -> String {
        let all = self.mails.len();
        let mails = if all == 1 { "mail" } else { "mails" };
        let done = |mail: &&ActionMailView| mail.state == MailChangeState::Done;
        match self.mails.iter().filter(done).count() {
            // The details went with the account.
            _ if all == 0 => format!("{done_word} mails"),
            0 => format!("Tried to {word} {all} {mails}"),
            done if done < all => format!("{done_word} {done} of {all} {mails}"),
            _ => format!("{done_word} {all} {mails}"),
        }
    }

    /// The button that moves the mails of this call back, if any can still be in the archive.
    pub fn move_back_label(&self) -> Option<String> {
        let some = self.mails.iter().filter(|mail| mail.can_move_back).count();
        match self.mails.len() {
            _ if some == 0 => None,
            all if some < all => Some(format!("Move {some} of {all} back")),
            _ => Some("Move back".to_string()),
        }
    }

    /// The records of a call that archived several and that can still come back, with their revisions.
    pub fn restorable(&self) -> Vec<(RecordUuid, i32)> {
        if self.records.len() < 2 {
            return Vec::new();
        }
        self.records
            .iter()
            .filter_map(|record| Some((record.id, record.restore_revision?)))
            .collect()
    }

    pub fn restore_label(&self) -> String {
        match (self.restorable().len(), self.records.len()) {
            (some, all) if some < all => format!("Restore {some} of {all}"),
            _ => "Restore all".to_string(),
        }
    }

    /// The same with the titles, because the button can bring back fewer than the entry names.
    pub fn restore_name(&self) -> String {
        let titles: Vec<_> = self
            .records
            .iter()
            .filter(|record| record.restore_revision.is_some())
            .filter_map(|record| record.title.as_deref())
            .collect();
        format!("{}: {}", self.restore_label(), titles.join(", "))
    }
}

fn field_label(field: &str) -> String {
    match field {
        "body" => "text".to_string(),
        other => other.replace('_', " "),
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::RecordKind;

    use super::*;

    fn record(restore_revision: Option<i32>) -> ActionRecordView {
        ActionRecordView {
            id: RecordUuid::now_v7(),
            kind: RecordKind::Document,
            title: Some("Visa".to_string()),
            version: None,
            in_trash: false,
            restore_revision,
        }
    }

    fn change(action: CallAction) -> Change {
        Change {
            action,
            records: vec![record(None)],
            circle: None,
            member: None,
            other: None,
            relation: None,
            from: None,
            to: None,
            changed: Vec::new(),
            mails: Vec::new(),
            item_count: None,
        }
    }

    fn words(change: &Change) -> String {
        let about = if change.records.is_empty() {
            "the circle trip"
        } else {
            "Visa"
        };
        format!("{} {about}{}", change.before(), change.after())
    }

    #[test]
    fn a_change_reads_as_a_sentence() -> anyhow::Result<()> {
        let dad = Some(Username::try_new("dad")?);
        let trip = Some(CircleName::try_new("trip")?);
        let (read, write) = (Some("read".to_string()), Some("write".to_string()));
        let record_change =
            |action, circle: &Option<_>, member: &Option<_>, from: &Option<_>, to: &Option<_>| {
                Change {
                    circle: circle.clone(),
                    member: member.clone(),
                    from: from.clone(),
                    to: to.clone(),
                    ..change(action)
                }
            };
        let circle_change = |action, member: &Option<_>, from: &Option<_>, to: &Option<_>| Change {
            records: Vec::new(),
            ..record_change(action, &trip, member, from, to)
        };
        let mom = Some("mom".to_string());
        [
            (
                record_change(CallAction::Create, &None, &None, &None, &mom),
                "Created Visa in mom",
            ),
            (
                record_change(
                    CallAction::Move,
                    &None,
                    &None,
                    &mom,
                    &Some("trip".to_string()),
                ),
                "Moved Visa from mom to trip",
            ),
            (
                record_change(CallAction::Share, &None, &dad, &None, &read),
                "Shared Visa with dad as read",
            ),
            (
                record_change(CallAction::Unshare, &trip, &None, &write, &None),
                "Stopped sharing Visa with the circle trip (was write)",
            ),
            (
                record_change(CallAction::SetRole, &trip, &None, &read, &write),
                "Changed the role of the circle trip in Visa from read to write",
            ),
            (
                record_change(CallAction::Delete, &None, &None, &None, &None),
                "Deleted Visa",
            ),
            (
                circle_change(CallAction::Create, &None, &None, &None),
                "Created the circle trip",
            ),
            (
                circle_change(CallAction::SetRole, &dad, &read, &write),
                "Changed the role of dad in the circle trip from read to write",
            ),
            (
                circle_change(CallAction::AddMember, &dad, &None, &read),
                "Added dad to the circle trip as read",
            ),
            (
                circle_change(CallAction::RemoveMember, &dad, &read, &None),
                "Removed dad from the circle trip (was read)",
            ),
            (
                Change {
                    changed: vec!["body".to_string(), "starts_on".to_string()],
                    ..change(CallAction::Update)
                },
                "Changed Visa: text, starts on",
            ),
            (
                Change {
                    relation: Some(LinkRelation::try_new("part_of")?),
                    ..change(CallAction::Link)
                },
                "Linked Visa (part_of) to",
            ),
            (
                Change {
                    relation: Some(LinkRelation::try_new("part_of")?),
                    changed: vec!["note".to_string()],
                    ..change(CallAction::Link)
                },
                "Changed the note on the link from Visa (part_of) to",
            ),
        ]
        .into_iter()
        .for_each(|(change, expected)| assert_eq!(words(&change), expected));
        Ok(())
    }

    #[test]
    fn mails_are_counted_by_what_happened() {
        let mail = |state, can_move_back| ActionMailView {
            subject: Some("Offer".to_string()),
            sender: None,
            to: Vec::new(),
            cc: Vec::new(),
            state,
            can_move_back,
        };
        let of = |action, mails| Change {
            records: Vec::new(),
            to: Some("Gmail".to_string()),
            mails,
            ..change(action)
        };
        let (done, failed, unknown) = (
            mail(MailChangeState::Done, true),
            mail(MailChangeState::Failed, false),
            mail(MailChangeState::Unknown, true),
        );
        [
            (
                of(
                    CallAction::DeleteMail,
                    vec![mail(MailChangeState::Done, false)],
                ),
                "Moved 1 mail to the trash in Gmail",
                None,
            ),
            (
                of(CallAction::Dismiss, Vec::new()),
                "Skipped items in Gmail",
                None,
            ),
            (
                of(CallAction::Undismiss, Vec::new()),
                "Showed items again in Gmail",
                None,
            ),
            (
                of(CallAction::ArchiveMail, Vec::new()),
                "Archived mails in Gmail",
                None,
            ),
            (
                of(CallAction::ArchiveMail, vec![done.clone()]),
                "Archived 1 mail in Gmail",
                Some("Move back"),
            ),
            (
                of(CallAction::ArchiveMail, vec![done, failed.clone(), unknown]),
                "Archived 1 of 3 mails in Gmail",
                Some("Move 2 of 3 back"),
            ),
            (
                of(CallAction::UnarchiveMail, vec![failed.clone(), failed]),
                "Tried to move back 2 mails in Gmail",
                None,
            ),
            (
                of(
                    CallAction::DraftMail,
                    vec![mail(MailChangeState::Done, false)],
                ),
                "Saved a draft in Gmail",
                None,
            ),
            (
                of(
                    CallAction::DraftMail,
                    vec![mail(MailChangeState::Unknown, false)],
                ),
                "Tried to save a draft in Gmail",
                None,
            ),
        ]
        .into_iter()
        .for_each(|(change, words, button)| {
            assert_eq!(format!("{}{}", change.before(), change.after()), words);
            assert_eq!(change.move_back_label().as_deref(), button);
        });
    }

    #[test]
    fn an_uncertain_send_has_no_second_action() {
        let mut sent = change(CallAction::SendMail);
        sent.to = Some("Letters".to_string());
        sent.mails = vec![ActionMailView {
            subject: None,
            sender: None,
            to: Vec::new(),
            cc: Vec::new(),
            state: MailChangeState::Unknown,
            can_move_back: false,
        }];
        assert_eq!(sent.before(), "Tried to send a mail");
        assert_eq!(sent.after(), " from Letters");
        assert_eq!(sent.move_back_label(), None);
        sent.mails[0].state = MailChangeState::Failed;
        assert_eq!(sent.before(), "Could not send a mail");
        sent.mails[0].state = MailChangeState::Done;
        assert_eq!(sent.before(), "Sent a mail");
    }

    #[test]
    fn only_a_call_with_several_records_restores_them() {
        let archived = |records| Change {
            records,
            ..change(CallAction::Archive)
        };
        assert!(archived(vec![record(Some(2))]).restorable().is_empty());
        let all = archived(vec![record(Some(2)), record(Some(5))]);
        assert_eq!(
            all.restorable(),
            [(all.records[0].id, 2), (all.records[1].id, 5)]
        );
        assert_eq!(all.restore_label(), "Restore all");
        let mut some = archived(vec![record(Some(2)), record(None)]);
        some.records[1].title = Some("Hotel".to_string());
        assert_eq!(some.restorable(), [(some.records[0].id, 2)]);
        assert_eq!(some.restore_label(), "Restore 1 of 2");
        assert_eq!(some.restore_name(), "Restore 1 of 2: Visa");
    }
}
