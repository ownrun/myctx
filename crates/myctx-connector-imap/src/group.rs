use std::cmp::{Ordering, Reverse};
use std::collections::{HashMap, HashSet};

use myctx_connector_api::{ConnectorError, Conversation, ItemRef, ListedItem, Member};
use myctx_email::{Headers, MessageId};
use myctx_types::{ConnectedAccountUuid, ExternalKey, ImapFolder};
use serde::{Deserialize, Serialize};

use crate::email::{
    MailHead, ThreadIdMember, compute_external_key_from_message_id,
    compute_thread_id_for_sorted_members, normalize_message_id_token, normalize_thread_subject,
    short_sender_name, shown_id, subject_has_reply_or_forward_prefix,
};
use crate::place::{ImapMessageFetchRef, ImapUid, ImapUidValidity};
use crate::search::ImapSearchHit;

/// The own ID, the one that the mail answers, and 32 earlier ones.
const MAX_CONVERSATION_IDS: usize = 34;

/// How a list names a mail.
#[derive(Serialize, Deserialize)]
pub(crate) struct MailItem {
    #[serde(flatten)]
    place: ImapMessageFetchRef,
    /// The end of its import key, to hide it without asking the server. In a list, only a mail with a `Message-ID` has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

impl MailItem {
    pub(crate) fn new(place: ImapMessageFetchRef, key: Option<&ExternalKey>) -> Self {
        Self {
            place,
            hash: key
                .and_then(|key| key.rsplit_once(':'))
                .map(|(_, hash)| hash.to_owned()),
        }
    }

    /// The same mail in another folder.
    pub(crate) fn moved_to(self, place: ImapMessageFetchRef) -> Self {
        Self { place, ..self }
    }
}

/// One message of a list, before it is part of a conversation.
pub(crate) struct Listed {
    item: ItemRef,
    uid: ImapUid,
    size_bytes: u32,
    unseen: bool,
    head: MailHead,
    conversation_ids: Vec<String>,
    key: Option<ExternalKey>,
}

impl Listed {
    pub(crate) fn new(
        connected_account_id: ConnectedAccountUuid,
        folder: &ImapFolder,
        uidvalidity: ImapUidValidity,
        hit: ImapSearchHit,
    ) -> Result<Self, ConnectorError> {
        let headers = Headers::parse(&hit.raw_headers);
        let conversation_ids = conversation_ids(&headers);
        let head = MailHead::from(headers);
        let key = head
            .message_id
            .as_ref()
            .map(|id| compute_external_key_from_message_id(connected_account_id, id))
            .and_then(|key| ExternalKey::try_new(key).ok());
        let place = ImapMessageFetchRef {
            folder: folder.clone(),
            uid: hit.uid,
            uidvalidity,
        };
        let item = ItemRef::of(&MailItem::new(place, key.as_ref()))?;
        Ok(Self {
            item,
            uid: hit.uid,
            size_bytes: hit.size_bytes,
            unseen: hit.unseen,
            head,
            conversation_ids,
            key,
        })
    }

    fn into_item(self, conversation: Option<Conversation>) -> ListedItem {
        let Self {
            item,
            uid,
            size_bytes,
            unseen,
            head,
            conversation_ids: _,
            key,
        } = self;
        ListedItem {
            item,
            key,
            title: head.subject,
            from: head.from_display,
            to: head.to_display,
            date: head.date,
            order: uid.get().into(),
            message_id: head.message_id.map(|id| shown_id(id.as_ref())),
            size_bytes,
            unseen,
            has_files: head.has_attachments,
            conversation,
            document: None,
        }
    }
}

/// Mails with a common ID belong to one conversation. Unlike the IDs in [`MailHead`], these are not cut to what a
/// document shows, because the mails would not find each other then.
pub(crate) fn conversation_ids(headers: &Headers) -> Vec<String> {
    let own = headers.message_id.as_ref().map(MessageId::as_ref);
    let before = headers
        .in_reply_to
        .iter()
        .take(1)
        .chain(&headers.references);
    let mut seen = HashSet::new();
    let before = before.map(MessageId::as_ref).flat_map(|text| {
        // Without brackets, several IDs are one text here. A sentence is one text too, but its words are no IDs.
        let is_list = text.split_whitespace().all(|word| word.contains('@'));
        let is_id = text.contains('@') || !text.contains(char::is_whitespace);
        let words = text.split_whitespace().filter(move |_| is_list);
        words.chain(is_id.then_some(text))
    });
    own.into_iter()
        .chain(before)
        .filter_map(normalize_message_id_token)
        .filter(|id| seen.insert(id.clone()))
        .take(MAX_CONVERSATION_IDS)
        .collect()
}

/// Deterministic Disjoint-Set (Union-Find) keeping the smaller index as canonical root.
struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
        }
    }

    fn find(&mut self, x: usize) -> usize {
        std::iter::successors(Some(x), |&at| {
            let parent = self.parent[at];
            (parent != at).then(|| {
                self.parent[at] = self.parent[parent];
                self.parent[at]
            })
        })
        .last()
        .unwrap_or(x)
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        if ra < rb {
            self.parent[rb] = ra;
        } else {
            self.parent[ra] = rb;
        }
    }
}

fn oldest_first(a: &Listed, b: &Listed) -> Ordering {
    (a.head.date, a.uid).cmp(&(b.head.date, b.uid))
}

/// Group IMAP hits for ONE `connected_account_id` using deterministic Union-Find threading:
/// 1. Primary: union messages sharing any normalized `Message-ID`, `In-Reply-To`, or `References` token.
/// 2. Fallback: union messages in the same `connected_account_id` sharing a non-empty `normalize_thread_subject`
///    (`len >= 4`, excluding `"(no subject)"`) AND (at least one has a `Re:`/`Fwd:`/`Fw:`/`Aw:`/`Sv:`
///    prefix OR their dates are within 30 days of each other).
///
/// `matched` says that the messages are the answer to a search.
pub(crate) fn group_into_conversations(
    connected_account_id: ConnectedAccountUuid,
    mut members: Vec<Listed>,
    matched: bool,
) -> Vec<ListedItem> {
    if members.is_empty() {
        return Vec::new();
    }

    // Sort deterministically before Union-Find so component roots and ordering never depend on
    // IMAP server response order.
    members.sort_by(oldest_first);
    let n = members.len();
    let mut uf = UnionFind::new(n);

    // Pass 1: Primary RFC 5322 Message-ID / In-Reply-To / References unioning.
    let mut token_owner: HashMap<&str, usize> = HashMap::new();
    members.iter().enumerate().for_each(|(idx, member)| {
        member.conversation_ids.iter().for_each(|id| {
            if let Some(&first_idx) = token_owner.get(id.as_str()) {
                uf.union(idx, first_idx);
            } else {
                token_owner.insert(id, idx);
            }
        });
    });

    // Pass 2: Fallback subject grouping within the same `connected_account_id`.
    let mut subject_buckets: HashMap<String, Vec<usize>> = HashMap::new();
    members.iter().enumerate().for_each(|(idx, member)| {
        let norm_subj = normalize_thread_subject(&member.head.subject);
        if norm_subj.chars().count() < 4 || norm_subj == "(no subject)" {
            return;
        }
        subject_buckets.entry(norm_subj).or_default().push(idx);
    });

    let max_window = jiff::SignedDuration::from_hours(30 * 24);
    subject_buckets.into_values().for_each(|bucket| {
        if bucket.len() < 2 {
            return;
        }
        let any_reply_prefix = bucket
            .iter()
            .any(|&idx| subject_has_reply_or_forward_prefix(&members[idx].head.subject));
        if any_reply_prefix {
            let first = bucket[0];
            bucket[1..].iter().for_each(|&other| {
                uf.union(first, other);
            });
        } else {
            // `members` is already sorted chronologically (`date ASC NULLS FIRST, uid ASC`).
            bucket.windows(2).for_each(|pair| {
                let (a, b) = (pair[0], pair[1]);
                if let (Some(da), Some(db)) = (members[a].head.date, members[b].head.date)
                    && (db - da) <= max_window
                {
                    uf.union(a, b);
                }
            });
        }
    });

    // Extract connected components while preserving chronological member order.
    let mut components: HashMap<usize, Vec<Listed>> = HashMap::new();
    members.into_iter().enumerate().for_each(|(idx, member)| {
        let root = uf.find(idx);
        components.entry(root).or_default().push(member);
    });

    let mut out = Vec::with_capacity(components.len());

    components.into_values().for_each(|mut group| {
        let id_members: Vec<ThreadIdMember<'_>> = group
            .iter()
            .map(|m| ThreadIdMember {
                message_id: m.head.message_id.as_ref().map(MessageId::as_ref),
                in_reply_to: m.head.in_reply_to.first().map(String::as_str),
                references: &m.head.references,
                external_key: m.key.as_ref().map(ExternalKey::as_str),
                subject: &m.head.raw_subject,
                uid: m.uid,
            })
            .collect();
        let thread_id = compute_thread_id_for_sorted_members(connected_account_id, &id_members);

        let mut participants = Vec::new();
        let mut seen_participants = HashSet::new();
        group.iter().for_each(|m| {
            let short = short_sender_name(&m.head.from_display);
            if seen_participants.insert(short.to_lowercase()) && participants.len() < 25 {
                participants.push(short);
            }
        });

        let unseen = group.iter().any(|m| m.unseen);
        let has_files = group.iter().any(|m| m.head.has_attachments);
        let members = group
            .iter()
            .map(|m| Member {
                item: m.item.clone(),
                key: m.key.clone(),
                from: m.head.from_display.clone(),
                title: m.head.subject.clone(),
                date: m.head.date,
                has_files: m.head.has_attachments,
                matched,
            })
            .collect::<Vec<_>>();
        let conversation = (members.len() > 1).then_some(Conversation {
            key: thread_id,
            participants,
            members,
        });
        out.extend(group.pop().map(|newest| ListedItem {
            unseen,
            has_files,
            ..newest.into_item(conversation)
        }));
    });

    out.sort_by_key(|item| Reverse((item.date, item.order)));
    out
}

#[cfg(test)]
mod tests;
