//! Who can open records, in words for the person, and who can do more or less with them after a change.
use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use myctx_types::{AclRole, RecordKind, RecordUuid, SERVER_ACTORS, SpaceName};
use serde::Serialize;
use sqlx::Row;
use sqlx::types::Json;

use crate::tx::UserTx;
use crate::{Caller, Database, ErrorCode, ServiceError};
use crate::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};

/// A record as the person sees it before a change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangedRecord {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub revision: i32,
    pub sensitive: bool,
    /// When an assistant last changed it.
    pub by_assistant: Option<Timestamp>,
    /// From the last version of a person, if an assistant made a newer one in the last days. Otherwise it could rename a
    /// record and then ask for it.
    pub title_before: Option<String>,
    /// The earlier version that this is about.
    pub version: Option<i32>,
}

const YOU: &str = "You";

/// A record and what people can do with it, by their name: 1 read, 2 write, 3 owner. The person that is asked is
/// [`YOU`], and a circle that they are not in stands for its members.
#[derive(Debug, Clone)]
pub(crate) struct Readers {
    pub record: ChangedRecord,
    pub space: SpaceName,
    people: BTreeMap<String, i16>,
    /// Since when they have access. They can open what was current then, and what came after it.
    since: BTreeMap<String, Timestamp>,
    /// How many versions the person can open.
    versions: i64,
}

impl Readers {
    /// After the record is deleted, or the person lost it. Nobody knows then what the others can do, so nothing says that
    /// it changed.
    fn gone(&self, deleted: bool) -> Self {
        let mut gone = self.clone();
        gone.people.retain(|name, _| !deleted && name != YOU);
        gone
    }

    /// Whether the person that is asked owns the record.
    pub fn is_yours(&self) -> bool {
        self.people.get(YOU) == Some(&AclRole::Owner.level())
    }
}

/// The records that the person can see, in the order of `ids`.
pub(crate) async fn readers(
    tx: &mut UserTx,
    ids: &[RecordUuid],
) -> Result<Vec<Readers>, ServiceError> {
    sqlx::query(
        "SELECT r.id, r.kind, r.title, r.revision, r.sensitive, r.space, a.at AS by_assistant,
           CASE WHEN p.version < a.latest THEN p.title END AS title_before, (
           SELECT coalesce(jsonb_object_agg(p.name, jsonb_build_array(p.level, p.since)), '{}') FROM (
             SELECT x.name, max(x.level) AS level, min(x.since) AS since FROM (
               SELECT CASE WHEN u.id = context.acting_user_id() THEN $2 ELSE context.person_label(u.username, u.display_name) END AS name, a.level, a.since
               FROM (
                 SELECT m.user_id, context.role_rank(m.role) AS level, m.added_at AS since FROM context.record_members m WHERE m.record_id = r.id
                 UNION ALL
                 SELECT m.user_id, least(context.role_rank(m.role), context.role_rank(l.access)), greatest(l.added_at, m.joined_at)
                 FROM context.record_circles l JOIN context.circles c ON c.name = l.circle AND c.archived_at IS NULL
                 JOIN context.circle_members m ON m.circle = l.circle WHERE l.record_id = r.id
               ) a JOIN context.user_directory u ON u.id = a.user_id
               UNION ALL
               SELECT $4 || l.circle, context.role_rank(l.access), l.added_at
               FROM context.record_circles l WHERE l.record_id = r.id AND context.circle_opens_record(l.circle, r.id) AND NOT EXISTS (
                 SELECT FROM context.circle_members m WHERE m.circle = l.circle AND m.user_id = context.acting_user_id())
             ) x GROUP BY x.name
           ) p) AS people,
           (SELECT count(*) FROM context.record_versions v WHERE v.record_id = r.id) AS versions
         FROM unnest($1::uuid[]) WITH ORDINALITY x (id, position) JOIN context.records r ON r.id = x.id
         LEFT JOIN LATERAL (
           SELECT max(v.created_at) AS at, max(v.version) FILTER (WHERE v.created_at > now() - interval '7 days') AS latest
           FROM context.record_versions v WHERE v.record_id = r.id AND v.actor_app <> ALL($3)
         ) a ON true
         LEFT JOIN LATERAL (
           SELECT v.version, v.title FROM context.record_versions v
           WHERE v.record_id = r.id AND v.actor_app = ANY($3) AND v.purge_at IS NULL ORDER BY v.version DESC LIMIT 1
         ) p ON true
         ORDER BY x.position",
    )
    .bind(to_raw_uuids(ids))
    .bind(YOU)
    .bind(SERVER_ACTORS)
    .bind(MEMBERS_OF)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|row| {
        let Json(people): Json<BTreeMap<String, (i16, Timestamp)>> =
            row.try_get("people").map_err(from_sqlx)?;
        let title: String = row.get("title");
        let before: Option<String> = row.get("title_before");
        Ok(Readers {
            record: ChangedRecord {
                id: row.entity_uuid("id")?,
                kind: row.validated("kind")?,
                revision: row.get("revision"),
                sensitive: row.get("sensitive"),
                by_assistant: row.opt_timestamp("by_assistant"),
                title_before: before.filter(|before| *before != title),
                title,
                version: None,
            },
            space: row.validated("space")?,
            versions: row.get("versions"),
            since: people
                .iter()
                .map(|(name, (_, since))| (name.clone(), *since))
                .collect(),
            people: people
                .into_iter()
                .map(|(name, (level, _))| (name, level))
                .collect(),
        })
    })
    .collect()
}

/// As many as the page shows. More only have a number.
const SHOWN_RECORDS: usize = 100;

/// The records of a circle for the page, and those that it does not show.
pub(crate) async fn listed(
    tx: &mut UserTx,
    ids: &[RecordUuid],
) -> Result<(Vec<ChangedRecord>, Vec<RecordUuid>), ServiceError> {
    let (shown, others) = ids.split_at(ids.len().min(SHOWN_RECORDS));
    let records = readers(tx, shown).await?.into_iter();
    Ok((records.map(|state| state.record).collect(), others.to_vec()))
}

/// The records after a change, in the order from before. One that is missing then is gone for the person.
pub(crate) fn after(before: &[Readers], found: Vec<Readers>, deleted: bool) -> Vec<Readers> {
    let mut found = found.into_iter().peekable();
    before
        .iter()
        .map(|was| {
            found
                .next_if(|now| now.record.id == was.record.id)
                .unwrap_or_else(|| was.gone(deleted))
        })
        .collect()
}

/// `Dad (dad), Lee (lee) and Harvey (harvey)`.
pub(crate) fn in_words(names: &[String]) -> String {
    match names.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// `"Visa", "Bank" and "Alarm"`.
pub(crate) fn titles<'a>(records: impl IntoIterator<Item = &'a Readers>) -> String {
    quoted(records.into_iter().map(|state| &state.record.title))
}

pub(crate) fn quoted<'a>(titles: impl Iterator<Item = &'a String>) -> String {
    let titles: Vec<_> = titles.map(|title| format!("\"{title}\"")).collect();
    in_words(&titles)
}

/// Lines with the records that they are about. A line about all records does not name them.
fn about<K: Ord>(
    records: &[Readers],
    lines: impl Iterator<Item = (K, usize)>,
    say: impl Fn(&K, &str) -> String,
) -> Vec<String> {
    let mut grouped: BTreeMap<K, BTreeSet<usize>> = BTreeMap::new();
    lines.for_each(|(line, record)| {
        grouped.entry(line).or_default().insert(record);
    });
    grouped
        .into_iter()
        .map(|(line, of)| {
            let said = say(&line, if of.len() == 1 { "it" } else { "them" });
            if of.len() == records.len() {
                return said;
            }
            let some = of.into_iter().filter_map(|index| records.get(index));
            format!("{}: {said}", titles(some))
        })
        .collect()
}

/// Everybody with access, when nobody new gets it but it matters who has it.
pub(crate) fn who_can_open(records: &[Readers]) -> Vec<String> {
    let lines = records.iter().enumerate().map(|(index, state)| {
        let others: Vec<String> = state
            .people
            .keys()
            .filter(|name| *name != YOU)
            .cloned()
            .collect();
        (others, index)
    });
    about(records, lines, |others, it| match others.as_slice() {
        [] => format!("Only you can open {it}."),
        [one] => format!("You and {one} can open {it}."),
        more => format!("You, {} can open {it}.", in_words(more)),
    })
}

/// Who can open a record or, with the time when it was replaced, one of its earlier versions.
pub(crate) async fn who_can_open_in_tx(
    tx: &mut UserTx,
    id: RecordUuid,
    replaced_at: Option<Timestamp>,
) -> Result<String, ServiceError> {
    let mut found = readers(tx, &[id]).await?;
    if let (Some(replaced_at), [state]) = (replaced_at, found.as_mut_slice()) {
        let Readers { people, since, .. } = state;
        people.retain(|name, _| since.get(name).is_some_and(|since| *since < replaced_at));
        // Nothing tells when each member of such a circle joined.
        *people = std::mem::take(people)
            .into_iter()
            .map(|(name, level)| {
                if name.starts_with(MEMBERS_OF) {
                    (format!("{name} who were in it before"), level)
                } else {
                    (name, level)
                }
            })
            .collect();
    }
    who_can_open(&found)
        .pop()
        .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Not found."))
}

/// Who can open a record, and for each earlier version who cannot read it now.
#[derive(Debug)]
pub struct VersionReaders {
    pub who_can_open: String,
    pub new_readers: BTreeMap<i32, String>,
}

/// Who can open a record, and who could read an earlier version only after somebody restores it. Nothing if the caller
/// cannot open the record.
pub async fn who_reads_versions(
    Database { pools, .. }: &Database,
    caller: &Caller,
    id: RecordUuid,
) -> Result<Option<VersionReaders>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let found = readers(tx, &[id]).await?;
    let ([state], Some(who_can_open)) = (found.as_slice(), who_can_open(&found).pop()) else {
        return Ok(None);
    };
    let new_readers = sqlx::query(
        "SELECT version, replaced_at FROM context.record_history WHERE record_id = $1 AND replaced_at IS NOT NULL",
    )
    .bind(id.as_uuid())
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .filter_map(|row| {
        let line = new_readers(state, row.timestamp("replaced_at"))?;
        Some((row.get("version"), line))
    })
    .collect();
    Ok(Some(VersionReaders {
        who_can_open,
        new_readers,
    }))
}

/// Who got access only after a version was replaced, so they read it only if somebody restores it. A circle that the
/// person is not in can already let one of them read it. Nothing tells that here.
fn new_readers(state: &Readers, replaced_at: Timestamp) -> Option<String> {
    let names: Vec<String> = state
        .since
        .iter()
        .filter(|(name, _)| *name != YOU)
        .filter_map(|(name, since)| {
            if *since >= replaced_at {
                Some(name.clone())
            } else {
                name.starts_with(MEMBERS_OF)
                    .then(|| format!("{name} who joined later"))
            }
        })
        .collect();
    (!names.is_empty()).then(|| {
        format!(
            "{} cannot read this version now, but can after you restore it.",
            sentence_start(&in_words(&names))
        )
    })
}

/// A circle that the person is not in starts with a small letter.
fn sentence_start(name: &str) -> String {
    name.strip_prefix("the ")
        .map_or_else(|| name.to_string(), |rest| format!("The {rest}"))
}

/// The other circles that have the record and that the person is not in.
const UNSEEN: &str = "a circle that you are not in";
const MEMBERS_OF: &str = "the members of the circle ";

/// The most that such a circle lets its members do. The person cannot see if `name` is one of them.
fn elsewhere(state: &Readers, name: &str) -> i16 {
    let circles = state
        .people
        .iter()
        .filter(|(circle, _)| name != YOU && circle.starts_with(MEMBERS_OF));
    circles.map(|(_, level)| *level).max().unwrap_or_default()
}

/// Who can do more or less with the records than before.
pub(crate) fn differences(before: &[Readers], after: &[Readers]) -> Vec<String> {
    let changes = before
        .iter()
        .zip(after)
        .enumerate()
        .flat_map(|(index, (was, now))| {
            let lost = was
                .people
                .keys()
                .filter(|name| !now.people.contains_key(*name))
                .map(|name| ((name.clone(), None, elsewhere(now, name) >= 1), index));
            let changed = now
                .people
                .iter()
                .filter(|(name, level)| was.people.get(*name) != Some(level))
                .map(|(name, level)| {
                    let more = elsewhere(now, name) > *level;
                    ((name.clone(), AclRole::from_level(*level), more), index)
                });
            changed.chain(lost).collect::<Vec<_>>()
        });
    let mut lines = about(before, changes, |(name, role, more), it| {
        let circle = name.starts_with(MEMBERS_OF);
        let name = sentence_start(name);
        match role {
            // Some of them can have it directly too.
            None if circle => {
                format!("{name} lose their access to {it} through that circle.")
            }
            Some(AclRole::Read) if circle => {
                format!("{name} can only read {it} through that circle.")
            }
            None if *more => {
                format!("{name} loses this access to {it}, but {UNSEEN} can still give some.")
            }
            None => format!("{name} can no longer open {it}."),
            Some(AclRole::Owner) if name == YOU => format!("You become an owner of {it}."),
            Some(AclRole::Owner) => {
                format!("{name} becomes an owner: can change, share and delete {it}.")
            }
            Some(AclRole::Write) if name == YOU => {
                format!("You can only read and change {it}, and no longer share or delete {it}.")
            }
            Some(AclRole::Write) => format!("{name} can read and change {it}."),
            Some(AclRole::Read) if *more => {
                format!("{name} can read {it}, and {UNSEEN} can allow more.")
            }
            Some(AclRole::Read) => format!("{name} can only read {it}."),
        }
    });
    // What is left can be newer than what is gone, such as a circle that got the record later.
    let fewer = before
        .iter()
        .zip(after)
        .enumerate()
        .filter(|(_, (was, now))| {
            now.people.contains_key(YOU)
                && now.since.get(YOU) > was.since.get(YOU)
                && now.versions < was.versions
        })
        .map(|(index, _)| ((), index));
    lines.extend(about(before, fewer, |(), it| {
        format!(
            "You can still open {it}, but no longer the versions from before your other access."
        )
    }));
    lines
}

/// The same for the page, which also says that there is nothing.
pub(crate) fn differences_or_none(before: &[Readers], after: &[Readers]) -> Vec<String> {
    let lines = differences(before, after);
    if lines.is_empty() {
        return vec!["Nobody gets or loses access now.".into()];
    }
    lines
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Lasting {
    Owner(String),
    Closed,
    NotOwned,
}

/// What the person cannot undo afterwards: a new owner, and the loss of their own rights.
pub(crate) fn not_yours_again(before: &[Readers], after: &[Readers]) -> Vec<String> {
    let owner = AclRole::Owner.level();
    let owns = |state: &Readers, name: &str| state.people.get(name) == Some(&owner);
    let changes = before
        .iter()
        .zip(after)
        .enumerate()
        .flat_map(|(index, (was, now))| {
            let new = now
                .people
                .keys()
                .filter(|name| *name != YOU && owns(now, name) && !owns(was, name));
            let closed = was.people.contains_key(YOU) && !now.people.contains_key(YOU);
            let lost = if closed {
                Some(Lasting::Closed)
            } else {
                (owns(was, YOU) && !owns(now, YOU)).then_some(Lasting::NotOwned)
            };
            new.map(|name| Lasting::Owner(name.clone()))
                .chain(lost)
                .map(|lasting| (lasting, index))
                .collect::<Vec<_>>()
        });
    about(before, changes, |lasting, it| match lasting {
        Lasting::Owner(name) => format!("You cannot take {it} away from {name} again."),
        Lasting::Closed => {
            format!("You cannot give yourself access to {it} again. Only an owner can.")
        }
        Lasting::NotOwned => {
            format!("You cannot make yourself an owner of {it} again. Only an owner can.")
        }
    })
}

/// Whether somebody owns one of the records who did not own it before.
pub(crate) fn has_new_owner(before: &[Readers], after: &[Readers]) -> bool {
    before.iter().zip(after).any(|(was, now)| {
        let owner = AclRole::Owner.level();
        now.people
            .iter()
            .any(|(name, level)| *level == owner && was.people.get(name) != Some(level))
    })
}

/// A record that is no longer shared with the circle that it is in goes to another space.
pub(crate) fn moved(before: &[Readers], after: &[Readers]) -> Vec<String> {
    let moves = before
        .iter()
        .zip(after)
        .enumerate()
        .filter(|(_, (was, now))| was.space != now.space)
        .map(|(index, (was, now))| ((was.space.to_string(), now.space.to_string()), index));
    about(before, moves, |(from, to), it| {
        format!("This moves {it} from {from} to {to}.")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_does_not_promise_what_an_unseen_circle_can_give() -> anyhow::Result<()> {
        let team = "the members of the circle team";
        let states = |bob: Option<i16>, of_team: i16| {
            let bob = bob.map(|level| ("bob", level));
            let people: Vec<_> = bob.into_iter().chain([(YOU, 3), (team, of_team)]).collect();
            anyhow::Ok([state(&people)?])
        };
        [
            (
                (Some(1), None, 1),
                "bob loses this access to it, but a circle that you are not in can still give some.",
            ),
            (
                (Some(2), Some(1), 2),
                "bob can read it, and a circle that you are not in can allow more.",
            ),
            ((Some(2), Some(1), 1), "bob can only read it."),
            ((Some(1), Some(2), 2), "bob can read and change it."),
        ]
        .into_iter()
        .try_for_each(|((before, after, of_team), said)| {
            let (before, after) = (states(before, of_team)?, states(after, of_team)?);
            assert_eq!(differences(&before, &after), [said]);
            anyhow::Ok(())
        })?;
        // Some of its members can own it.
        assert_eq!(
            differences(&[state(&[(YOU, 3), (team, 1)])?], &[state(&[(YOU, 3)])?]),
            ["The members of the circle team lose their access to it through that circle."]
        );
        Ok(())
    }

    fn state(people: &[(&str, i16)]) -> anyhow::Result<Readers> {
        Ok(Readers {
            record: ChangedRecord {
                id: RecordUuid::now_v7(),
                kind: RecordKind::Document,
                title: "Bank".into(),
                revision: 1,
                sensitive: true,
                by_assistant: None,
                title_before: None,
                version: None,
            },
            space: SpaceName::try_new("mom")?,
            people: people
                .iter()
                .map(|(name, level)| ((*name).to_string(), *level))
                .collect(),
            since: BTreeMap::new(),
            versions: 0,
        })
    }

    #[test]
    fn it_names_who_cannot_read_an_earlier_version_yet() -> anyhow::Result<()> {
        let at = Timestamp::from_second;
        let mut bank = state(&[(YOU, 3)])?;
        let team = "the members of the circle team".to_string();
        bank.since = [(YOU.to_string(), at(9)?), ("Dad (dad)".to_string(), at(5)?)].into();
        assert_eq!(new_readers(&bank, at(6)?), None);
        // Whoever comes at that moment sees only what replaced it.
        let dad = "Dad (dad) cannot read this version now, but can after you restore it.";
        assert_eq!(new_readers(&bank, at(5)?).as_deref(), Some(dad));
        bank.since.insert(team, at(4)?);
        let both = "Dad (dad) and the members of the circle team who joined later cannot read this version now, but can after you restore it.";
        assert_eq!(new_readers(&bank, at(5)?).as_deref(), Some(both));
        let circle = "Dad (dad) and the members of the circle team cannot read this version now, but can after you restore it.";
        assert_eq!(new_readers(&bank, at(3)?).as_deref(), Some(circle));
        Ok(())
    }

    #[test]
    fn it_says_who_gets_and_who_loses_access() -> anyhow::Result<()> {
        let before = [state(&[("Dad (dad)", 1), ("lee", 2), ("harvey", 1)])?];
        let after = [state(&[
            ("Dad (dad)", 3),
            ("lee", 1),
            ("harvey", 1),
            ("alice", 2),
        ])?];
        assert_eq!(
            differences(&before, &after),
            [
                "Dad (dad) becomes an owner: can change, share and delete it.",
                "alice can read and change it.",
                "lee can only read it.",
            ]
        );
        assert_eq!(
            differences(&after, &before[..]).last().map(String::as_str),
            Some("lee can read and change it.")
        );
        assert_eq!(
            differences_or_none(&before, &before),
            ["Nobody gets or loses access now."]
        );
        assert_eq!(
            not_yours_again(&before, &after),
            ["You cannot take it away from Dad (dad) again."]
        );
        assert_eq!(not_yours_again(&after, &before), [""; 0]);
        let mine = [state(&[(YOU, 3), ("lee", 1)])?];
        let lost = [mine[0].gone(false)];
        assert_eq!(differences(&mine, &lost), ["You can no longer open it."]);
        assert_eq!(
            not_yours_again(&mine, &lost),
            ["You cannot give yourself access to it again. Only an owner can."]
        );
        Ok(())
    }

    #[test]
    fn it_names_the_person_unseen_circles_and_single_records() -> anyhow::Result<()> {
        let mut bank = state(&[(YOU, 3), ("lee", 1)])?;
        bank.record.title = "Visa".into();
        let team = "the members of the circle team";
        let before = [state(&[(YOU, 3), (team, 1)])?, bank.clone()];
        let after = [state(&[(YOU, 2)])?, bank];
        assert_eq!(
            differences(&before, &after),
            [
                "\"Bank\": You can only read and change it, and no longer share or delete it.",
                "\"Bank\": The members of the circle team lose their access to it through that circle.",
            ]
        );
        assert_eq!(
            not_yours_again(&before, &after),
            ["\"Bank\": You cannot make yourself an owner of it again. Only an owner can."]
        );
        assert_eq!(
            who_can_open(&before),
            [
                "\"Visa\": You and lee can open it.",
                "\"Bank\": You and the members of the circle team can open it.",
            ]
        );
        assert_eq!(who_can_open(&after[..1]), ["Only you can open it."]);
        Ok(())
    }
}
