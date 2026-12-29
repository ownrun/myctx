use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;

use myctx_console_api::Timestamp;
use myctx_console_api::plugins::{
    EmailFeedCountsView, EmailFeedHitView, EmailFeedPluginStatusView, EmailImportStatusWire,
    EmailThreadMemberView, PluginKindWire,
};
use myctx_types::{
    DocumentTitle, DocumentTitleError, LinkRelation, LinkRelationError, MAX_THREAD_IMPORT_MESSAGES,
    PluginItem, PluginUuid, RecordPrefix, RecordPrefixError, RecordUuid, ShortDescription,
    ShortDescriptionError, SpaceName,
};

use crate::pages::settings::plugins::parse_csv_list;
use crate::routes::{FeedStatusFilter, LinkRelationPreset};

pub const MAX_BATCH_SELECT: usize = 50;
pub(super) const DEFAULT_PREVIEW_BODY_CHARS: usize = 20_000;

pub(super) fn default_attachment_selection(
    attachments: &[myctx_console_api::plugins::EmailAttachmentMetaView],
) -> HashSet<usize> {
    attachments
        .iter()
        .enumerate()
        .filter(|(_, a)| a.importable && !a.is_inline)
        .map(|(idx, _)| idx)
        .collect()
}

pub(super) fn next_triage_candidate(
    visible: &[EmailFeedHitView],
    current_key: &PluginItem,
) -> Option<EmailFeedHitView> {
    let pos = visible.iter().position(|h| &h.item == current_key)?;
    visible
        .get(pos + 1)
        .or_else(|| pos.checked_sub(1).and_then(|prev| visible.get(prev)))
        .cloned()
}

pub(super) fn feed_date_group_label_from_ms(ts_ms: f64, start_of_today_ms: f64) -> &'static str {
    if !ts_ms.is_finite() || !start_of_today_ms.is_finite() {
        return "EARLIER";
    }
    if ts_ms >= start_of_today_ms {
        "TODAY"
    } else if ts_ms >= start_of_today_ms - 6.0 * 86_400_000.0 {
        "THIS WEEK"
    } else {
        "EARLIER"
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) fn format_thread_member_date(ts: Option<Timestamp>) -> String {
    let Some(ts) = ts else {
        return "Unknown".to_string();
    };
    let ts_ms = ts.as_millisecond() as f64;
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ts_ms));
    let mon = crate::ui::SHORT_MONTHS
        .get(d.get_month() as usize)
        .copied()
        .unwrap_or("");
    let day = d.get_date();
    let hour24 = d.get_hours();
    let min = d.get_minutes();
    let ampm = if hour24 >= 12 { "PM" } else { "AM" };
    let hour12 = match hour24 % 12 {
        0 => 12,
        h => h,
    };
    format!("{mon} {day} \u{00B7} {hour12}:{min:02} {ampm}")
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn format_thread_member_date(ts: Option<Timestamp>) -> String {
    ts.map_or_else(|| "Unknown".to_string(), crate::ui::format_ts_iso)
}

#[cfg(target_arch = "wasm32")]
pub(super) fn feed_date_group_label(ts: Option<Timestamp>) -> &'static str {
    let Some(ts) = ts else {
        return "EARLIER";
    };
    feed_date_group_label_from_ms(ts.as_millisecond() as f64, crate::ui::start_of_today_ms())
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn feed_date_group_label(_ts: Option<Timestamp>) -> &'static str {
    "EARLIER"
}

pub(super) fn feed_table_group_label(split_label: &'static str) -> &'static str {
    match split_label {
        "TODAY" => "Today",
        "THIS WEEK" => "This Week",
        _ => "Earlier",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum FeedListKey {
    Group(&'static str, usize),
    Hit {
        key: PluginItem,
        status: EmailImportStatusWire,
        mails: Vec<(PluginItem, EmailImportStatusWire)>,
        thread_count: usize,
    },
}

#[derive(Clone)]
pub(super) enum FeedListEntry {
    Group(&'static str, usize),
    Hit(Box<EmailFeedHitView>),
}

impl FeedListEntry {
    pub(super) fn key(&self) -> FeedListKey {
        match self {
            Self::Group(lbl, occ) => FeedListKey::Group(lbl, *occ),
            Self::Hit(hit) => {
                let mails = hit.thread_messages.iter();
                FeedListKey::Hit {
                    key: hit.item.clone(),
                    status: hit.import_status,
                    mails: mails.map(|m| (m.item.clone(), m.import_status)).collect(),
                    thread_count: chain_count(hit),
                }
            }
        }
    }
}

pub(super) fn build_feed_list_entries_with(
    rows: Vec<EmailFeedHitView>,
    group_for_date: impl Fn(Option<Timestamp>) -> &'static str,
) -> Vec<FeedListEntry> {
    let mut last_group: Option<&'static str> = None;
    let mut group_counts: HashMap<&'static str, usize> = HashMap::new();
    let mut out = Vec::with_capacity(rows.len() + 3);
    rows.into_iter().for_each(|hit| {
        let grp = group_for_date(hit.date);
        if last_group != Some(grp) {
            last_group = Some(grp);
            let occ = group_counts.entry(grp).or_insert(0);
            let idx = *occ;
            *occ += 1;
            out.push(FeedListEntry::Group(grp, idx));
        }
        out.push(FeedListEntry::Hit(Box::new(hit)));
    });
    out
}

/// Typed validation errors for Feed import customization options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedImportError {
    Title(DocumentTitleError),
    LinkRelation(LinkRelationError),
    LinkNote(ShortDescriptionError),
    Prefix(RecordPrefixError),
}

impl fmt::Display for FeedImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Title(err) => write!(f, "{err}"),
            Self::LinkRelation(err) => write!(f, "{err}"),
            Self::LinkNote(err) => write!(f, "{err}"),
            Self::Prefix(err) => write!(f, "{err}"),
        }
    }
}

impl Error for FeedImportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Title(err) => Some(err),
            Self::LinkRelation(err) => Some(err),
            Self::LinkNote(err) => Some(err),
            Self::Prefix(err) => Some(err),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FeedToast {
    pub(super) text: String,
    /// Rows of the list, each with what was hidden there.
    pub(super) undo_items: Vec<(PluginItem, Vec<PluginItem>)>,
    pub(super) open_document_id: Option<RecordUuid>,
}

pub fn is_email_chain(hit: &EmailFeedHitView) -> bool {
    hit.kind != PluginKindWire::Paperless
        && (hit.thread_count >= 2 || hit.thread_messages.len() >= 2)
}

pub fn chain_count(hit: &EmailFeedHitView) -> usize {
    if !is_email_chain(hit) {
        1
    } else {
        hit.thread_count.max(hit.thread_messages.len()).max(1)
    }
}

pub fn is_batch_selectable(hit: &EmailFeedHitView) -> bool {
    matches!(
        hit.import_status,
        EmailImportStatusWire::New | EmailImportStatusWire::Dismissed
    )
}

pub fn extract_sender_display(from: &str) -> String {
    let trimmed = from.trim();
    if trimmed.is_empty() {
        return "(Unknown sender)".to_string();
    }
    if let Some((before_lt, _)) = trimmed.split_once('<') {
        let name = before_lt.trim().trim_matches(|c| c == '"' || c == '\'');
        if !name.is_empty() {
            return name.to_string();
        }
    }
    trimmed.trim_matches(|c| c == '<' || c == '>').to_string()
}

pub fn hit_sender_label(hit: &EmailFeedHitView) -> String {
    if hit.kind == PluginKindWire::Paperless {
        return hit
            .correspondent
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Paperless")
            .to_string();
    }
    if is_email_chain(hit) {
        let mut seen = HashSet::new();
        let mut names = Vec::new();
        let raw_list: Vec<String> = if !hit.thread_participants.is_empty() {
            hit.thread_participants.clone()
        } else {
            hit.thread_messages
                .iter()
                .map(|m| extract_sender_display(&m.from))
                .collect()
        };
        raw_list.into_iter().for_each(|p| {
            let clean = p.trim();
            if clean.is_empty() {
                return;
            }
            if seen.insert(clean.to_ascii_lowercase()) {
                names.push(clean.to_string());
            }
        });
        if names.is_empty() {
            return extract_sender_display(&hit.from);
        }
        if names.len() <= 3 {
            return names.join(", ");
        }
        return format!("{}, {}, +{}", names[0], names[1], names.len() - 2);
    }
    extract_sender_display(&hit.from)
}

pub fn compute_thread_status(members: &[EmailThreadMemberView]) -> EmailImportStatusWire {
    if members
        .iter()
        .any(|m| m.import_status == EmailImportStatusWire::New)
    {
        return EmailImportStatusWire::New;
    }
    if members
        .iter()
        .any(|m| m.import_status == EmailImportStatusWire::Imported)
    {
        return EmailImportStatusWire::Imported;
    }
    if !members.is_empty()
        && members
            .iter()
            .all(|m| m.import_status == EmailImportStatusWire::Dismissed)
    {
        return EmailImportStatusWire::Dismissed;
    }
    EmailImportStatusWire::Archived
}

pub(super) fn recompute_thread_aggregate(msg: &mut EmailFeedHitView) {
    if msg.thread_messages.is_empty() {
        return;
    }
    msg.import_status = compute_thread_status(&msg.thread_messages);
    if let Some(imported) = msg
        .thread_messages
        .iter()
        .rev()
        .find(|m| m.existing_document_id.is_some())
    {
        msg.existing_document_id = imported.existing_document_id;
        msg.existing_space = imported.existing_space.clone();
    }
}

/// Apply a bounded thread import result strictly to the submitted mails while preserving
/// existing independently imported member associations and keeping uncovered members untouched.
/// An archived conversation gets no new mails, so nothing changes.
pub fn apply_thread_import_result(
    msg: &mut EmailFeedHitView,
    covered_items: &[PluginItem],
    next_status: EmailImportStatusWire,
    doc_id: RecordUuid,
    space: &SpaceName,
) {
    if next_status == EmailImportStatusWire::Archived {
        return;
    }
    msg.thread_messages.iter_mut().for_each(|m| {
        if !covered_items.contains(&m.item) {
            return;
        }
        // Preserve already-imported member associations instead of overwriting them.
        if m.existing_document_id.is_none() {
            m.import_status = next_status;
            m.existing_document_id = Some(doc_id);
            m.existing_space = Some(space.clone());
        }
    });
    recompute_thread_aggregate(msg);
    if msg.existing_document_id.is_none() {
        msg.existing_document_id = Some(doc_id);
        msg.existing_space = Some(space.clone());
    }
}

pub fn filter_visible_hits(
    messages: &[EmailFeedHitView],
    status: FeedStatusFilter,
    has_attachments_only: bool,
) -> Vec<EmailFeedHitView> {
    messages
        .iter()
        .filter(|m| {
            let status_ok = match status {
                FeedStatusFilter::All => true,
                FeedStatusFilter::New => m.import_status == EmailImportStatusWire::New,
                FeedStatusFilter::Imported => matches!(
                    m.import_status,
                    EmailImportStatusWire::Imported | EmailImportStatusWire::Archived
                ),
                FeedStatusFilter::Dismissed => m.import_status == EmailImportStatusWire::Dismissed,
            };
            let att_ok = !has_attachments_only || m.has_attachments;
            status_ok && att_ok
        })
        .cloned()
        .collect()
}

pub fn compute_status_counts(messages: &[EmailFeedHitView]) -> EmailFeedCountsView {
    let mut counts = EmailFeedCountsView {
        total: messages.len(),
        ..EmailFeedCountsView::default()
    };
    messages.iter().for_each(|m| match m.import_status {
        EmailImportStatusWire::New => counts.new += 1,
        EmailImportStatusWire::Imported => counts.imported += 1,
        EmailImportStatusWire::Dismissed => counts.dismissed += 1,
        EmailImportStatusWire::Archived => counts.archived += 1,
    });
    counts
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedRouteParams {
    pub plugin: Option<PluginUuid>,
    pub status: FeedStatusFilter,
    pub query: Option<String>,
    pub link: Option<RecordUuid>,
}

#[derive(Debug, Clone)]
pub(super) struct CustomImportInput<'a> {
    pub(super) target_space: SpaceName,
    pub(super) base_title: &'a str,
    pub(super) use_custom: bool,
    pub(super) custom_title_raw: &'a str,
    pub(super) custom_tags_csv: &'a str,
    pub(super) link_to_id: Option<RecordUuid>,
    pub(super) link_relation: LinkRelationPreset,
    pub(super) link_note_raw: &'a str,
    pub(super) prefix_raw: &'a str,
}

#[derive(Debug, Clone)]
pub(super) struct CustomImportFields {
    pub(super) space: Option<SpaceName>,
    pub(super) prefix: Option<RecordPrefix>,
    pub(super) title: Option<DocumentTitle>,
    pub(super) tags: Vec<String>,
    pub(super) link_to_id: Option<RecordUuid>,
    pub(super) link_relation: Option<LinkRelation>,
    pub(super) link_note: Option<ShortDescription>,
}

pub(super) fn build_custom_import_fields(
    input: &CustomImportInput<'_>,
) -> Result<CustomImportFields, FeedImportError> {
    let space = Some(input.target_space.clone());

    let title = if input.use_custom {
        let trimmed = input.custom_title_raw.trim();
        if !trimmed.is_empty() && trimmed != input.base_title.trim() {
            Some(DocumentTitle::try_new(trimmed).map_err(FeedImportError::Title)?)
        } else {
            None
        }
    } else {
        None
    };

    let tags = if input.use_custom {
        parse_csv_list(input.custom_tags_csv, true)
    } else {
        Vec::new()
    };

    let (link_relation, link_note) = if input.link_to_id.is_some() {
        let preset = if input.use_custom {
            input.link_relation
        } else {
            LinkRelationPreset::EvidenceFor
        };
        let rel = preset
            .to_link_relation()
            .map_err(FeedImportError::LinkRelation)?;
        let note = if input.use_custom {
            let trimmed = input.link_note_raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(ShortDescription::try_new(trimmed).map_err(FeedImportError::LinkNote)?)
            }
        } else {
            None
        };
        (Some(rel), note)
    } else {
        (None, None)
    };

    let prefix = if input.use_custom {
        Some(RecordPrefix::try_new(input.prefix_raw).map_err(FeedImportError::Prefix)?)
            .filter(|p| !p.is_empty())
    } else {
        None
    };

    Ok(CustomImportFields {
        space,
        prefix,
        title,
        tags,
        link_to_id: input.link_to_id,
        link_relation,
        link_note,
    })
}

/// Where the document is, the person may read it but not add files.
pub(super) fn left_out_note(names: &[String]) -> String {
    if names.is_empty() {
        return String::new();
    }
    format!(
        " \u{00B7} Left out, because you cannot add files there: {}",
        names.join(", ")
    )
}

/// The mails of a conversation that the list shows as one row.
pub(super) fn mails(hit: &EmailFeedHitView) -> Option<&[EmailThreadMemberView]> {
    (is_email_chain(hit) && hit.thread_messages.len() >= 2).then_some(&hit.thread_messages)
}

/// What an import of this row saves as one document.
pub(super) fn items_to_import(hit: &EmailFeedHitView) -> Vec<PluginItem> {
    mails(hit).map_or_else(
        || vec![hit.item.clone()],
        |mails| {
            let mails = mails.iter().take(MAX_THREAD_IMPORT_MESSAGES);
            mails.map(|m| m.item.clone()).collect()
        },
    )
}

/// What of this row has this status: some mails of a conversation, or its only item.
pub(super) fn items_with_status(
    hit: &EmailFeedHitView,
    status: EmailImportStatusWire,
) -> Vec<PluginItem> {
    mails(hit).map_or_else(
        || {
            let item = (hit.import_status == status).then(|| hit.item.clone());
            item.into_iter().collect()
        },
        |mails| {
            let mails = mails.iter().filter(|m| m.import_status == status);
            mails.map(|m| m.item.clone()).collect()
        },
    )
}

/// Whether Skip has something to do here.
pub(super) fn has_new(hit: &EmailFeedHitView) -> bool {
    !items_with_status(hit, EmailImportStatusWire::New).is_empty()
}

/// Whether two rows with the same item show the same mails. A search can leave only one mail of a conversation.
pub(super) fn same_mails(a: &EmailFeedHitView, b: &EmailFeedHitView) -> bool {
    let items = |hit: &EmailFeedHitView| -> Vec<PluginItem> {
        hit.thread_messages.iter().map(|m| m.item.clone()).collect()
    };
    items(a) == items(b)
}

/// A later page asks only the plugins that have more, so what the others said stays, such as an error.
pub(super) fn merge_plugin_statuses(
    known: &mut Vec<EmailFeedPluginStatusView>,
    page: Vec<EmailFeedPluginStatusView>,
) {
    known.retain(|old| page.iter().all(|new| new.plugin_id != old.plugin_id));
    known.extend(page);
}

/// Show what the server answered about `items` of this row, in their order.
pub(super) fn apply_statuses(
    hit: &mut EmailFeedHitView,
    items: &[PluginItem],
    statuses: &[EmailImportStatusWire],
) {
    let status_of = |item: &PluginItem| {
        let place = items.iter().position(|asked| asked == item)?;
        statuses.get(place).copied()
    };
    if mails(hit).is_some() {
        hit.thread_messages.iter_mut().for_each(|mail| {
            mail.import_status = status_of(&mail.item).unwrap_or(mail.import_status);
        });
        recompute_thread_aggregate(hit);
    } else {
        hit.import_status = status_of(&hit.item).unwrap_or(hit.import_status);
    }
}
