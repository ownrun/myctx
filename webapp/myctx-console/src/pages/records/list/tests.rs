use myctx_console_api::Timestamp;
use myctx_console_api::access::AclRole;
use myctx_console_api::search::ContentDocumentSummary;
use myctx_types::{DocumentSortOrder, RecordKind, RecordPrefix, RecordUuid, SpaceName, Tag};
use uuid::Uuid;

use super::model::{
    DocTableEntry, DocTableKey, build_doc_table_entries_with, date_group_label_from_ms,
    default_sort_for_view, expiry_group_label, into_request, is_archivable_row,
    resolve_effective_sort, toggle_tag_list, validate_staged_file_size,
};
use super::toolbar::filter_chips;
use crate::pages::records::append_new;
use crate::routes::ListFilter;

fn doc_id(n: u128) -> anyhow::Result<RecordUuid> {
    Ok(RecordUuid::from_non_nil(Uuid::from_u128(n))?)
}

fn sample_summary(
    my_access: AclRole,
    archived_at: Option<Timestamp>,
) -> anyhow::Result<ContentDocumentSummary> {
    Ok(ContentDocumentSummary {
        id: doc_id(1)?,
        kind: RecordKind::Document,
        space: SpaceName::try_new("alice")?,
        prefix: RecordPrefix::default(),
        title: "Policy".to_string(),
        snippet: String::new(),
        snippet_segments: None,
        tags: Vec::new(),
        external_key: None,
        starts_on: None,
        ends_on: None,
        days_left: None,
        revision: 1,
        updated_at: Timestamp::UNIX_EPOCH,
        archived_at,
        file_count: 0,
        sensitive: false,
        my_access,
        score: None,
        match_type: None,
        page: None,
        excerpt: None,
        file: None,
        attached_to: Vec::new(),
    })
}

#[test]
fn is_archivable_row_requires_active_owner() -> anyhow::Result<()> {
    assert!(is_archivable_row(&sample_summary(AclRole::Owner, None)?));
    assert!(!is_archivable_row(&sample_summary(AclRole::Write, None)?));
    assert!(!is_archivable_row(&sample_summary(AclRole::Read, None)?));
    assert!(!is_archivable_row(&sample_summary(
        AclRole::Owner,
        Some(Timestamp::UNIX_EPOCH),
    )?));
    let mut file = sample_summary(AclRole::Owner, None)?;
    file.kind = RecordKind::File;
    assert!(is_archivable_row(&file));
    Ok(())
}

#[test]
fn date_group_and_expiry_group_labels_bucket_boundaries() {
    let today_start = 1_760_000_000_000.0;
    let day = 86_400_000.0;
    assert_eq!(date_group_label_from_ms(today_start, today_start), "Today");
    assert_eq!(
        date_group_label_from_ms(today_start + 3_600_000.0, today_start),
        "Today"
    );
    assert_eq!(
        date_group_label_from_ms(today_start - 1.0, today_start),
        "This Week"
    );
    assert_eq!(
        date_group_label_from_ms(today_start - day, today_start),
        "This Week"
    );
    assert_eq!(
        date_group_label_from_ms(today_start - 6.0 * day, today_start),
        "This Week"
    );
    assert_eq!(
        date_group_label_from_ms(today_start - 6.0 * day - 1.0, today_start),
        "This Month"
    );
    assert_eq!(
        date_group_label_from_ms(today_start - 7.0 * day, today_start),
        "This Month"
    );
    assert_eq!(
        date_group_label_from_ms(today_start - 29.0 * day, today_start),
        "This Month"
    );
    assert_eq!(
        date_group_label_from_ms(today_start - 29.0 * day - 1.0, today_start),
        "Earlier"
    );
    assert_eq!(
        date_group_label_from_ms(today_start - 30.0 * day, today_start),
        "Earlier"
    );
    assert_eq!(date_group_label_from_ms(f64::NAN, today_start), "Earlier");
    assert_eq!(
        date_group_label_from_ms(f64::INFINITY, today_start),
        "Earlier"
    );
    assert_eq!(
        date_group_label_from_ms(f64::NEG_INFINITY, today_start),
        "Earlier"
    );
    assert_eq!(date_group_label_from_ms(today_start, f64::NAN), "Earlier");
    assert_eq!(
        date_group_label_from_ms(today_start, f64::INFINITY),
        "Earlier"
    );

    assert_eq!(expiry_group_label(Some(-1)), "Expired");
    assert_eq!(expiry_group_label(Some(0)), "Next 30 days");
    assert_eq!(expiry_group_label(Some(30)), "Next 30 days");
    assert_eq!(expiry_group_label(Some(31)), "Later");
    assert_eq!(expiry_group_label(None), "No expiry");
}

#[test]
fn sort_resolution_drops_relevance_outside_search_and_respects_expiring() {
    assert_eq!(
        default_sort_for_view(true, true),
        DocumentSortOrder::Relevance
    );
    assert_eq!(
        default_sort_for_view(false, true),
        DocumentSortOrder::Expiring
    );
    assert_eq!(
        default_sort_for_view(false, false),
        DocumentSortOrder::Updated
    );

    assert_eq!(
        resolve_effective_sort(false, false, Some(DocumentSortOrder::Relevance)),
        DocumentSortOrder::Updated
    );
    assert_eq!(
        resolve_effective_sort(false, true, Some(DocumentSortOrder::Relevance)),
        DocumentSortOrder::Expiring
    );
    assert_eq!(
        resolve_effective_sort(true, false, Some(DocumentSortOrder::Title)),
        DocumentSortOrder::Title
    );
    assert_eq!(
        resolve_effective_sort(true, false, None),
        DocumentSortOrder::Relevance
    );
}

#[test]
fn toggle_tag_list_adds_removes_and_caps_at_max_filter_tags() {
    let added = toggle_tag_list(vec!["tax".to_string()], "home".to_string());
    assert_eq!(added, Some(vec!["tax".to_string(), "home".to_string()]));

    let removed = toggle_tag_list(
        vec!["tax".to_string(), "home".to_string()],
        "tax".to_string(),
    );
    assert_eq!(removed, Some(vec!["home".to_string()]));

    let full: Vec<String> = (0..Tag::MAX_PER_DOCUMENT)
        .map(|i| format!("tag{i}"))
        .collect();
    assert_eq!(toggle_tag_list(full.clone(), "extra".to_string()), None);
    let after_remove = toggle_tag_list(full, "tag0".to_string());
    assert_eq!(
        after_remove.as_ref().map(Vec::len),
        Some(Tag::MAX_PER_DOCUMENT - 1)
    );
}

#[test]
fn build_doc_table_entries_groups_by_date_or_expiry_and_preserves_stable_keys() -> anyhow::Result<()>
{
    let today_ts: Timestamp = "2026-12-20T12:00:00Z".parse()?;
    let earlier_ts: Timestamp = "2026-01-01T00:00:00Z".parse()?;

    let mut doc_a = sample_summary(AclRole::Owner, None)?;
    doc_a.id = doc_id(10)?;
    doc_a.days_left = Some(5);
    doc_a.updated_at = today_ts;

    let mut doc_b = sample_summary(AclRole::Owner, None)?;
    doc_b.id = doc_id(20)?;
    doc_b.days_left = Some(-2);
    doc_b.updated_at = earlier_ts;

    let by_expiry = build_doc_table_entries_with(
        vec![doc_a.clone(), doc_b.clone()],
        DocumentSortOrder::Expiring,
        false,
        3,
        |_| "Earlier",
    );
    let expiry_keys: Vec<DocTableKey> = by_expiry.iter().map(DocTableEntry::key).collect();
    assert_eq!(
        expiry_keys,
        vec![
            DocTableKey::Group("Expired"),
            DocTableKey::Doc {
                id: doc_id(20)?,
                revision: 1,
                archived: false,
                is_search: false,
                search_gen: 0,
            },
            DocTableKey::Group("Next 30 days"),
            DocTableKey::Doc {
                id: doc_id(10)?,
                revision: 1,
                archived: false,
                is_search: false,
                search_gen: 0,
            },
        ]
    );

    let flat_title = build_doc_table_entries_with(
        vec![doc_a.clone(), doc_b.clone()],
        DocumentSortOrder::Title,
        true,
        7,
        |_| "Today",
    );
    assert_eq!(flat_title.len(), 2);
    assert!(matches!(
        flat_title[0].key(),
        DocTableKey::Doc {
            is_search: true,
            search_gen: 7,
            ..
        }
    ));

    // The rows only know when they changed, so this order has no groups.
    let by_creation = build_doc_table_entries_with(
        vec![doc_b.clone(), doc_a.clone()],
        DocumentSortOrder::Created,
        false,
        8,
        |ts| if ts == today_ts { "Today" } else { "Earlier" },
    );
    let ids: Vec<_> = by_creation
        .iter()
        .map(|entry| match entry.key() {
            DocTableKey::Doc { id, .. } => Some(id),
            DocTableKey::Group(_) => None,
        })
        .collect();
    assert_eq!(ids, [Some(doc_b.id), Some(doc_a.id)]);

    let by_date = build_doc_table_entries_with(
        vec![doc_b, doc_a],
        DocumentSortOrder::Updated,
        false,
        9,
        |ts| if ts == today_ts { "Today" } else { "Earlier" },
    );
    assert_eq!(by_date[0].key(), DocTableKey::Group("Today"));
    assert_eq!(by_date[2].key(), DocTableKey::Group("Earlier"));
    Ok(())
}

#[test]
fn doc_table_key_tracks_search_gen_only_in_search_mode() -> anyhow::Result<()> {
    let mut doc = sample_summary(AclRole::Owner, None)?;
    doc.id = doc_id(42)?;

    let search_gen_1 = build_doc_table_entries_with(
        vec![doc.clone()],
        DocumentSortOrder::Relevance,
        true,
        1,
        |_| "Today",
    );
    let search_gen_2 = build_doc_table_entries_with(
        vec![doc.clone()],
        DocumentSortOrder::Relevance,
        true,
        2,
        |_| "Today",
    );
    assert_ne!(search_gen_1[0].key(), search_gen_2[0].key());
    assert_eq!(
        search_gen_2[0].key(),
        DocTableKey::Doc {
            id: doc_id(42)?,
            revision: 1,
            archived: false,
            is_search: true,
            search_gen: 2,
        }
    );

    let browse_gen_1 = build_doc_table_entries_with(
        vec![doc.clone()],
        DocumentSortOrder::Updated,
        false,
        1,
        |_| "Today",
    );
    let browse_gen_2 =
        build_doc_table_entries_with(vec![doc], DocumentSortOrder::Updated, false, 2, |_| "Today");
    assert_eq!(browse_gen_1[1].key(), browse_gen_2[1].key());
    assert_eq!(
        browse_gen_2[1].key(),
        DocTableKey::Doc {
            id: doc_id(42)?,
            revision: 1,
            archived: false,
            is_search: false,
            search_gen: 0,
        }
    );
    Ok(())
}

#[test]
fn a_page_adds_only_new_records() -> anyhow::Result<()> {
    let mut doc_a = sample_summary(AclRole::Owner, None)?;
    doc_a.id = doc_id(1)?;
    let mut doc_b = sample_summary(AclRole::Owner, None)?;
    doc_b.id = doc_id(2)?;
    let mut doc_c = sample_summary(AclRole::Owner, None)?;
    doc_c.id = doc_id(3)?;

    let mut all = vec![doc_a, doc_b.clone()];
    append_new(&mut all, vec![doc_b, doc_c.clone(), doc_c]);

    let ids: Vec<RecordUuid> = all.iter().map(|d| d.id).collect();
    assert_eq!(ids, vec![doc_id(1)?, doc_id(2)?, doc_id(3)?]);
    Ok(())
}

#[test]
fn a_list_asks_for_what_its_address_shows() {
    let filter = ListFilter {
        kind: Some(RecordKind::File),
        unattached: true,
        sensitive: true,
        tags: vec!["home".to_string(), "heating, water".to_string()],
        expiring: true,
        ..ListFilter::default()
    };
    let request = into_request(filter.clone(), None);
    assert_eq!(request.kind, Some(RecordKind::File));
    assert_eq!(request.attached, Some(false));
    assert_eq!(request.sensitive, Some(true));
    assert_eq!(request.archived, None);
    assert_eq!(request.tags.as_deref(), Some("home\nheating, water"));
    assert_eq!(request.expiring_within_days, Some(90));
    assert_eq!(request.sort, Some(DocumentSortOrder::Expiring));

    let all = into_request(ListFilter::default(), None);
    assert_eq!((all.kind, all.attached, all.sensitive), (None, None, None));

    // Each chip removes one filter, and the kind takes along what needs it.
    let chips = filter_chips(&filter);
    let labels: Vec<_> = chips.iter().map(|(label, _)| label.as_str()).collect();
    assert_eq!(
        labels,
        [
            "Files",
            "On no document",
            "Sensitive",
            "Expiring soon",
            "#home",
            "#heating, water"
        ]
    );
    assert!(!chips[0].1.unattached);
    assert_eq!(chips[4].1.tags, ["heating, water"]);
}

#[test]
fn another_space_keeps_the_filters_but_not_the_prefix() -> anyhow::Result<()> {
    let family = SpaceName::try_new("family")?;
    let filter = ListFilter {
        kind: Some(RecordKind::File),
        sensitive: true,
        query: Some("lease".to_string()),
        space: Some(SpaceName::try_new("alice")?),
        prefix: Some(RecordPrefix::try_new("Home")?),
        ..ListFilter::default()
    };
    let moved = filter.clone().with_space(Some(family.clone()));
    assert_eq!(
        moved,
        ListFilter {
            space: Some(family),
            prefix: None,
            ..filter
        }
    );
    Ok(())
}

#[test]
fn validate_staged_file_size_rejects_empty_and_oversized_files() {
    assert_eq!(
        validate_staged_file_size(0, 1024).as_deref(),
        Some("Choose a non-empty file up to 1.0 KB.")
    );
    assert_eq!(
        validate_staged_file_size(0, 0).as_deref(),
        Some("Choose a non-empty file within the upload limit.")
    );
    assert_eq!(validate_staged_file_size(1024, 1024), None);
    assert_eq!(
        validate_staged_file_size(1025, 1024).as_deref(),
        Some("Choose a non-empty file up to 1.0 KB.")
    );
    assert_eq!(validate_staged_file_size(500, 0), None);
}
