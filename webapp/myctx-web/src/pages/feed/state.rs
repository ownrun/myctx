use std::collections::{HashMap, HashSet};
use std::time::Duration;

use leptos::prelude::*;
use myctx_types::{DocumentUuid, SourceUuid, SpaceName};
use myctx_wire::Date;
use myctx_wire::content::ContentDocumentSummary;
use myctx_wire::sources::{
    EmailFeedCountsView, EmailFeedHitView, EmailFeedSourceStatusView, GetEmailOutcomeView,
    PaperlessPreviewOutcomeView, SourceKindWire, SourceView,
};

use super::model::{
    FeedItemKey, FeedRouteParams, FeedToast, compute_status_counts, filter_visible_hits, hit_key,
    is_batch_selectable,
};
use crate::api::{ApiClientError, ConsoleApi};
use crate::routes::{FeedStatusFilter, FlashMessage, LinkRelationPreset};
use crate::ui::{AliveGuard, GenCounter, TimerSlot};

pub(super) fn check_wide_split() -> bool {
    web_sys::window()
        .and_then(|w| w.match_media("(min-width: 1200px)").ok().flatten())
        .is_some_and(|m| m.matches())
}

#[derive(Clone, Copy)]
pub(super) struct FeedState {
    pub alive: AliveGuard,
    pub api_store: StoredValue<ConsoleApi, LocalStorage>,
    pub default_space_store: StoredValue<SpaceName, LocalStorage>,
    pub feed_gen: GenCounter,
    pub feed_mutation_rev: GenCounter,
    pub preview_gen: GenCounter,
    pub doc_search_gen: GenCounter,
    pub sources: ReadSignal<Vec<SourceView>>,
    pub selected_source_id: Signal<Option<SourceUuid>>,
    pub status_filter: Signal<FeedStatusFilter>,
    pub route_query: Signal<Option<String>>,
    pub route_link_id: Signal<Option<DocumentUuid>>,
    pub allowed_spaces: Signal<Vec<SpaceName>>,
    pub on_update_route: Callback<FeedRouteParams>,
    pub on_open_doc: Callback<DocumentUuid>,
    pub on_open_sources_settings: Callback<()>,
    pub on_imported_doc: Callback<()>,
    pub on_flash: Callback<FlashMessage>,
    pub on_auth_err: Callback<ApiClientError>,
    pub selected_kind: ReadSignal<Option<SourceKindWire>>,
    pub set_selected_kind: WriteSignal<Option<SourceKindWire>>,
    pub selected_folder: ReadSignal<String>,
    pub set_selected_folder: WriteSignal<String>,
    pub has_attachments_only: ReadSignal<bool>,
    pub set_has_attachments_only: WriteSignal<bool>,
    pub search_input: ReadSignal<String>,
    pub set_search_input: WriteSignal<String>,
    pub set_all_messages: WriteSignal<Vec<EmailFeedHitView>>,
    pub source_statuses: ReadSignal<Vec<EmailFeedSourceStatusView>>,
    pub set_source_statuses: WriteSignal<Vec<EmailFeedSourceStatusView>>,
    pub next_before: ReadSignal<Option<Date>>,
    pub set_next_before: WriteSignal<Option<Date>>,
    pub has_more: ReadSignal<bool>,
    pub set_has_more: WriteSignal<bool>,
    pub loading: ReadSignal<bool>,
    pub set_loading: WriteSignal<bool>,
    pub refreshing: ReadSignal<bool>,
    pub set_refreshing: WriteSignal<bool>,
    pub loading_more: ReadSignal<bool>,
    pub set_loading_more: WriteSignal<bool>,
    pub feed_error: ReadSignal<Option<String>>,
    pub set_feed_error: WriteSignal<Option<String>>,
    pub selected_key: ReadSignal<Option<FeedItemKey>>,
    pub set_selected_key: WriteSignal<Option<FeedItemKey>>,
    pub email_preview: ReadSignal<Option<GetEmailOutcomeView>>,
    pub set_email_preview: WriteSignal<Option<GetEmailOutcomeView>>,
    pub paperless_preview: ReadSignal<Option<PaperlessPreviewOutcomeView>>,
    pub set_paperless_preview: WriteSignal<Option<PaperlessPreviewOutcomeView>>,
    pub preview_loading: ReadSignal<bool>,
    pub set_preview_loading: WriteSignal<bool>,
    pub preview_error: ReadSignal<Option<String>>,
    pub set_preview_error: WriteSignal<Option<String>>,
    pub email_cache: ReadSignal<HashMap<FeedItemKey, GetEmailOutcomeView>>,
    pub set_email_cache: WriteSignal<HashMap<FeedItemKey, GetEmailOutcomeView>>,
    pub paperless_cache: ReadSignal<HashMap<FeedItemKey, PaperlessPreviewOutcomeView>>,
    pub set_paperless_cache: WriteSignal<HashMap<FeedItemKey, PaperlessPreviewOutcomeView>>,
    pub expanded_members: ReadSignal<HashSet<FeedItemKey>>,
    pub set_expanded_members: WriteSignal<HashSet<FeedItemKey>>,
    pub thread_previews: ReadSignal<HashMap<FeedItemKey, GetEmailOutcomeView>>,
    pub set_thread_previews: WriteSignal<HashMap<FeedItemKey, GetEmailOutcomeView>>,
    pub thread_loading: ReadSignal<HashSet<FeedItemKey>>,
    pub set_thread_loading: WriteSignal<HashSet<FeedItemKey>>,
    pub thread_errors: ReadSignal<HashMap<FeedItemKey, String>>,
    pub set_thread_errors: WriteSignal<HashMap<FeedItemKey, String>>,
    pub selected_attachments: ReadSignal<HashSet<usize>>,
    pub set_selected_attachments: WriteSignal<HashSet<usize>>,
    pub paperless_save_pdf: ReadSignal<bool>,
    pub set_paperless_save_pdf: WriteSignal<bool>,
    pub customize_open: ReadSignal<bool>,
    pub set_customize_open: WriteSignal<bool>,
    pub import_space: ReadSignal<SpaceName>,
    pub set_import_space: WriteSignal<SpaceName>,
    pub import_title: ReadSignal<String>,
    pub set_import_title: WriteSignal<String>,
    pub import_tags: ReadSignal<String>,
    pub set_import_tags: WriteSignal<String>,
    pub link_target_id: ReadSignal<Option<DocumentUuid>>,
    pub set_link_target_id: WriteSignal<Option<DocumentUuid>>,
    pub link_target_label: ReadSignal<Option<String>>,
    pub set_link_target_label: WriteSignal<Option<String>>,
    pub link_relation: ReadSignal<LinkRelationPreset>,
    pub set_link_relation: WriteSignal<LinkRelationPreset>,
    pub link_note: ReadSignal<String>,
    pub set_link_note: WriteSignal<String>,
    pub doc_search_q: ReadSignal<String>,
    pub set_doc_search_q: WriteSignal<String>,
    pub doc_search_results: ReadSignal<Vec<ContentDocumentSummary>>,
    pub set_doc_search_results: WriteSignal<Vec<ContentDocumentSummary>>,
    pub doc_search_loading: ReadSignal<bool>,
    pub set_doc_search_loading: WriteSignal<bool>,
    pub doc_search_error: ReadSignal<Option<String>>,
    pub set_doc_search_error: WriteSignal<Option<String>>,
    pub select_mode: ReadSignal<bool>,
    pub set_select_mode: WriteSignal<bool>,
    pub batch_keys: ReadSignal<HashSet<FeedItemKey>>,
    pub set_batch_keys: WriteSignal<HashSet<FeedItemKey>>,
    pub batch_busy: ReadSignal<bool>,
    pub set_batch_busy: WriteSignal<bool>,
    pub batch_progress: ReadSignal<String>,
    pub set_batch_progress: WriteSignal<String>,
    pub mutating: ReadSignal<bool>,
    pub set_mutating: WriteSignal<bool>,
    pub row_busy_key: ReadSignal<Option<FeedItemKey>>,
    pub set_row_busy_key: WriteSignal<Option<FeedItemKey>>,
    pub action_error: ReadSignal<Option<String>>,
    pub set_action_error: WriteSignal<Option<String>>,
    pub toast: ReadSignal<Option<FeedToast>>,
    set_toast_raw: WriteSignal<Option<FeedToast>>,
    pub toast_undoing: ReadSignal<bool>,
    pub set_toast_undoing: WriteSignal<bool>,
    toast_timer: TimerSlot,
    pub doc_search_timer: TimerSlot,
    pub is_wide_split_viewport: ReadSignal<bool>,
    pub set_is_wide_split_viewport: WriteSignal<bool>,
    pub split_preview_enabled: ReadSignal<bool>,
    pub set_split_preview_enabled: WriteSignal<bool>,
    pub keyword_filter_open: ReadSignal<bool>,
    pub set_keyword_filter_open: WriteSignal<bool>,
    pub dest_menu_open: ReadSignal<bool>,
    pub set_dest_menu_open: WriteSignal<bool>,
    pub visible_messages: Memo<Vec<EmailFeedHitView>>,
    pub selected_visible_hits: Memo<Vec<EmailFeedHitView>>,
    pub status_counts: Memo<EmailFeedCountsView>,
    pub selected_hit: Memo<Option<EmailFeedHitView>>,
    pub is_split_active: Signal<bool>,
    pub is_focused_reader: Signal<bool>,
    pub has_batch_selectable: Signal<bool>,
}

impl FeedState {
    #[allow(
        clippy::too_many_arguments,
        reason = "initializes feed state from FeedView route signals and parent callbacks"
    )]
    pub(super) fn new(
        api: ConsoleApi,
        sources: ReadSignal<Vec<SourceView>>,
        selected_source_id: Signal<Option<SourceUuid>>,
        status_filter: Signal<FeedStatusFilter>,
        route_query: Signal<Option<String>>,
        route_link_id: Signal<Option<DocumentUuid>>,
        allowed_spaces: Signal<Vec<SpaceName>>,
        target_space: SpaceName,
        on_update_route: Callback<FeedRouteParams>,
        on_open_doc: Callback<DocumentUuid>,
        on_open_sources_settings: Callback<()>,
        on_imported_doc: Callback<()>,
        on_flash: Callback<FlashMessage>,
        on_auth_err: Callback<ApiClientError>,
    ) -> Self {
        let alive = AliveGuard::new();
        let api_store = StoredValue::new_local(api);
        let default_space_store = StoredValue::new_local(target_space.clone());
        let feed_gen = GenCounter::new();
        let feed_mutation_rev = GenCounter::new();
        let preview_gen = GenCounter::new();
        let doc_search_gen = GenCounter::new();

        let (selected_kind, set_selected_kind) = signal(Option::<SourceKindWire>::None);
        let (selected_folder, set_selected_folder) = signal(String::new());
        let (has_attachments_only, set_has_attachments_only) = signal(false);
        let (search_input, set_search_input) =
            signal(route_query.get_untracked().unwrap_or_default());

        let (all_messages, set_all_messages) = signal(Vec::<EmailFeedHitView>::new());
        let (source_statuses, set_source_statuses) =
            signal(Vec::<EmailFeedSourceStatusView>::new());
        let (next_before, set_next_before) = signal(Option::<Date>::None);
        let (has_more, set_has_more) = signal(false);
        let (loading, set_loading) = signal(false);
        let (refreshing, set_refreshing) = signal(false);
        let (loading_more, set_loading_more) = signal(false);
        let (feed_error, set_feed_error) = signal(Option::<String>::None);

        let (selected_key, set_selected_key) = signal(Option::<FeedItemKey>::None);
        let (email_preview, set_email_preview) = signal(Option::<GetEmailOutcomeView>::None);
        let (paperless_preview, set_paperless_preview) =
            signal(Option::<PaperlessPreviewOutcomeView>::None);
        let (preview_loading, set_preview_loading) = signal(false);
        let (preview_error, set_preview_error) = signal(Option::<String>::None);
        let (email_cache, set_email_cache) =
            signal(HashMap::<FeedItemKey, GetEmailOutcomeView>::new());
        let (paperless_cache, set_paperless_cache) =
            signal(HashMap::<FeedItemKey, PaperlessPreviewOutcomeView>::new());

        let (expanded_members, set_expanded_members) = signal(HashSet::<FeedItemKey>::new());
        let (thread_previews, set_thread_previews) =
            signal(HashMap::<FeedItemKey, GetEmailOutcomeView>::new());
        let (thread_loading, set_thread_loading) = signal(HashSet::<FeedItemKey>::new());
        let (thread_errors, set_thread_errors) = signal(HashMap::<FeedItemKey, String>::new());

        let (selected_attachments, set_selected_attachments) = signal(HashSet::<usize>::new());
        let (paperless_save_pdf, set_paperless_save_pdf) = signal(false);

        let (customize_open, set_customize_open) = signal(false);
        let (import_space, set_import_space) = signal(target_space);
        let (import_title, set_import_title) = signal(String::new());
        let (import_tags, set_import_tags) = signal(String::new());
        let (link_target_id, set_link_target_id) = signal(route_link_id.get_untracked());
        let (link_target_label, set_link_target_label) = signal(Option::<String>::None);
        let (link_relation, set_link_relation) = signal(LinkRelationPreset::EvidenceFor);
        let (link_note, set_link_note) = signal(String::new());
        let (doc_search_q, set_doc_search_q) = signal(String::new());
        let (doc_search_results, set_doc_search_results) =
            signal(Vec::<ContentDocumentSummary>::new());
        let (doc_search_loading, set_doc_search_loading) = signal(false);
        let (doc_search_error, set_doc_search_error) = signal(Option::<String>::None);

        let (select_mode, set_select_mode) = signal(false);
        let (batch_keys, set_batch_keys) = signal(HashSet::<FeedItemKey>::new());
        let (batch_busy, set_batch_busy) = signal(false);
        let (batch_progress, set_batch_progress) = signal(String::new());
        let (mutating, set_mutating) = signal(false);
        let (row_busy_key, set_row_busy_key) = signal(Option::<FeedItemKey>::None);
        let (action_error, set_action_error) = signal(Option::<String>::None);
        let (toast, set_toast_raw) = signal(Option::<FeedToast>::None);
        let (toast_undoing, set_toast_undoing) = signal(false);
        let toast_timer = TimerSlot::new();
        let doc_search_timer = TimerSlot::new();

        let (is_wide_split_viewport, set_is_wide_split_viewport) = signal(check_wide_split());
        let (split_preview_enabled, set_split_preview_enabled) = signal(true);
        let (keyword_filter_open, set_keyword_filter_open) = signal(false);
        let (dest_menu_open, set_dest_menu_open) = signal(false);

        // Sync route query / link_id into local inputs when those specific Memo signals change.
        Effect::new(move || {
            set_search_input.set(route_query.get().unwrap_or_default());
        });
        Effect::new(move || {
            set_link_target_id.set(route_link_id.get());
        });
        // Clear folder filter only when the selected source actually changes.
        Effect::new(move || {
            let _ = selected_source_id.get();
            set_selected_folder.set(String::new());
        });

        let visible_messages = Memo::new(move |_| {
            filter_visible_hits(
                &all_messages.get(),
                status_filter.get(),
                has_attachments_only.get(),
            )
        });

        // Derive eligible batch selection strictly from currently visible selectable rows so the
        // displayed count and batch execution always operate on the exact same set.
        let selected_visible_hits = Memo::new(move |_| {
            let keys = batch_keys.get();
            visible_messages
                .get()
                .into_iter()
                .filter(|m| is_batch_selectable(m) && keys.contains(&hit_key(m)))
                .collect::<Vec<_>>()
        });

        // Prune stale keys from `batch_keys` whenever visible/eligible rows change.
        Effect::new(move || {
            let eligible: HashSet<FeedItemKey> = visible_messages
                .get()
                .iter()
                .filter(|m| is_batch_selectable(m))
                .map(hit_key)
                .collect();
            let cur = batch_keys.get_untracked();
            if cur.iter().any(|k| !eligible.contains(k)) {
                set_batch_keys.set(cur.into_iter().filter(|k| eligible.contains(k)).collect());
            }
        });

        let status_counts = Memo::new(move |_| compute_status_counts(&all_messages.get()));

        let selected_hit = Memo::new(move |_| {
            let key = selected_key.get()?;
            all_messages.get().into_iter().find(|m| hit_key(m) == key)
        });

        let is_split_active = Signal::derive(move || {
            is_wide_split_viewport.get() && split_preview_enabled.get() && !select_mode.get()
        });
        let is_focused_reader =
            Signal::derive(move || !is_split_active.get() && selected_key.get().is_some());
        let has_batch_selectable =
            Signal::derive(move || visible_messages.get().iter().any(is_batch_selectable));

        Self {
            alive,
            api_store,
            default_space_store,
            feed_gen,
            feed_mutation_rev,
            preview_gen,
            doc_search_gen,
            sources,
            selected_source_id,
            status_filter,
            route_query,
            route_link_id,
            allowed_spaces,
            on_update_route,
            on_open_doc,
            on_open_sources_settings,
            on_imported_doc,
            on_flash,
            on_auth_err,
            selected_kind,
            set_selected_kind,
            selected_folder,
            set_selected_folder,
            has_attachments_only,
            set_has_attachments_only,
            search_input,
            set_search_input,
            set_all_messages,
            source_statuses,
            set_source_statuses,
            next_before,
            set_next_before,
            has_more,
            set_has_more,
            loading,
            set_loading,
            refreshing,
            set_refreshing,
            loading_more,
            set_loading_more,
            feed_error,
            set_feed_error,
            selected_key,
            set_selected_key,
            email_preview,
            set_email_preview,
            paperless_preview,
            set_paperless_preview,
            preview_loading,
            set_preview_loading,
            preview_error,
            set_preview_error,
            email_cache,
            set_email_cache,
            paperless_cache,
            set_paperless_cache,
            expanded_members,
            set_expanded_members,
            thread_previews,
            set_thread_previews,
            thread_loading,
            set_thread_loading,
            thread_errors,
            set_thread_errors,
            selected_attachments,
            set_selected_attachments,
            paperless_save_pdf,
            set_paperless_save_pdf,
            customize_open,
            set_customize_open,
            import_space,
            set_import_space,
            import_title,
            set_import_title,
            import_tags,
            set_import_tags,
            link_target_id,
            set_link_target_id,
            link_target_label,
            set_link_target_label,
            link_relation,
            set_link_relation,
            link_note,
            set_link_note,
            doc_search_q,
            set_doc_search_q,
            doc_search_results,
            set_doc_search_results,
            doc_search_loading,
            set_doc_search_loading,
            doc_search_error,
            set_doc_search_error,
            select_mode,
            set_select_mode,
            batch_keys,
            set_batch_keys,
            batch_busy,
            set_batch_busy,
            batch_progress,
            set_batch_progress,
            mutating,
            set_mutating,
            row_busy_key,
            set_row_busy_key,
            action_error,
            set_action_error,
            toast,
            set_toast_raw,
            toast_undoing,
            set_toast_undoing,
            toast_timer,
            doc_search_timer,
            is_wide_split_viewport,
            set_is_wide_split_viewport,
            split_preview_enabled,
            set_split_preview_enabled,
            keyword_filter_open,
            set_keyword_filter_open,
            dest_menu_open,
            set_dest_menu_open,
            visible_messages,
            selected_visible_hits,
            status_counts,
            selected_hit,
            is_split_active,
            is_focused_reader,
            has_batch_selectable,
        }
    }

    pub(super) fn set_toast(self, next: Option<FeedToast>) {
        self.toast_timer.clear();
        let has_toast = next.is_some();
        let _ = self.set_toast_raw.try_set(next);
        if has_toast {
            self.toast_timer
                .schedule(Duration::from_millis(6500), move || {
                    let _ = self.set_toast_raw.try_set(None);
                });
        }
    }

    pub(super) fn clear_preview(self) {
        let _ = self.preview_gen.next_token();
        self.set_selected_key.set(None);
        self.set_email_preview.set(None);
        self.set_paperless_preview.set(None);
        self.set_paperless_save_pdf.set(false);
        self.set_selected_attachments.set(HashSet::new());
        self.set_preview_loading.set(false);
        self.set_preview_error.set(None);
        self.set_expanded_members.set(HashSet::new());
        self.set_thread_previews.set(HashMap::new());
        self.set_thread_loading.set(HashSet::new());
        self.set_thread_errors.set(HashMap::new());
        self.set_action_error.set(None);
        self.set_customize_open.set(false);
    }

    pub(super) fn clear_all_filters(self) {
        self.set_selected_kind.set(None);
        self.set_selected_folder.set(String::new());
        self.set_has_attachments_only.set(false);
        self.set_search_input.set(String::new());
        self.set_keyword_filter_open.set(false);
        let _ = self.on_update_route.try_run(FeedRouteParams {
            source: self.selected_source_id.get_untracked(),
            status: FeedStatusFilter::New,
            query: None,
            link: self.route_link_id.get_untracked(),
        });
    }
}
