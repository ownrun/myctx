use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::auth::{AuthProviderView, MeResponse, UploadCapabilitiesView};
use myctx_console_api::connected_accounts::{ConnectedAccountDefaultsView, ConnectedAccountView};
use myctx_console_api::search::{
    ContentDocumentSummary, ContentOverviewResponse, RecordsQuery, TagSummary,
};
use myctx_types::{QuestionUuid, RecordKind, RecordUuid, SpaceName, UserId, Username};

use super::browser::{
    is_mobile_viewport, load_saved_theme, push_browser_route_indexed, read_browser_route,
    read_history_idx, read_initial_draft_token, read_initial_url_flash,
    replace_browser_route_indexed, set_document_title, strip_flash_params_preserve_url,
};
use crate::api::transfers::upload::clear_stored_sessions;
use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::records::trash::TrashDays;
use crate::pages::settings::connected_accounts::{
    AccountWork, BoundConnectedAccountDraft, bind_connected_account_draft,
};
use crate::routes::{
    ConsoleRoute, FlashKind, FlashMessage, SettingsRoute, SettingsTab, ThemeMode,
    is_auth_redirect_error, is_safe_external_nav_url,
};
use crate::search_preview::PreviewHandoffSlot;
use crate::systems::feed_of;
use crate::ui::focus_inline_filter_input;
use crate::ui::{GenCounter, TimerSlot, has_blocking_dialog, is_typing_target, trap_dialog_tab};

/// Shared read-only signal for coordinating overlays across the app shell.
#[derive(Clone, Copy)]
pub struct AppOverlayState {
    pub search_open: Signal<bool>,
}

/// Shared shell layout & navigation callbacks provided to pages so each view can
/// render its contextual `.canvas-topbar`.
#[derive(Clone, Copy)]
pub struct ShellContext {
    pub is_desktop_rail: Signal<bool>,
    pub show_rail_expand: Signal<bool>,
    pub on_expand_rail: Callback<()>,
    pub on_open_mobile_menu: Callback<()>,
    pub on_open_command_palette: Callback<()>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ActivePage {
    Records,
    Record { id: RecordUuid, kind: RecordKind },
    Trash,
    Shared,
    Actions,
    Question { id: QuestionUuid },
    Feed,
    Circles,
    Settings,
}

impl ActivePage {
    pub(super) fn from_route(route: &ConsoleRoute) -> Self {
        match route {
            ConsoleRoute::Records(_) => Self::Records,
            ConsoleRoute::Record { id, kind, .. } => Self::Record {
                id: *id,
                kind: *kind,
            },
            ConsoleRoute::Trash => Self::Trash,
            ConsoleRoute::Shared { .. } => Self::Shared,
            ConsoleRoute::Actions { .. } => Self::Actions,
            ConsoleRoute::Question { id } => Self::Question { id: *id },
            ConsoleRoute::Feed { .. } => Self::Feed,
            ConsoleRoute::Circles { .. } => Self::Circles,
            ConsoleRoute::Settings(_) => Self::Settings,
        }
    }
}

const LEAVING_LOSES: &str =
    "Finish or cancel your changes or your upload before leaving this page.";

/// Another filter of the list keeps the page, with an upload there and its form.
fn stays_in_list(now: &ConsoleRoute, next: &ConsoleRoute) -> bool {
    matches!(
        (now, next),
        (ConsoleRoute::Records(_), ConsoleRoute::Records(_))
    )
}

#[derive(Clone)]
pub(super) struct SignedInSession {
    pub user_id: UserId,
    pub username: Username,
    pub raw_display_name: String,
    pub account_label: String,
    pub account_initial: String,
    pub target_space: SpaceName,
    pub csrf_token: String,
    pub connectors_enabled: bool,
    pub oidc_display_name: String,
    pub uploads: UploadCapabilitiesView,
    pub trash_days: TrashDays,
    pub connected_account_defaults: ConnectedAccountDefaultsView,
    pub api: ConsoleApi,
}

#[derive(Clone, Copy)]
pub(super) struct AppState {
    pub overview_gen: GenCounter,
    pub nav_gen: GenCounter,
    pub recent_docs_gen: GenCounter,
    pub space_tags_gen: GenCounter,
    pub preview_handoff: PreviewHandoffSlot,
    pub history_idx: StoredValue<i32>,
    pub suppress_next_popstate: StoredValue<bool>,
    pub settings_return_route: StoredValue<ConsoleRoute>,
    flash_timer: TimerSlot,
    pub me: ReadSignal<Option<Result<MeResponse, ApiClientError>>>,
    pub set_me: WriteSignal<Option<Result<MeResponse, ApiClientError>>>,
    pub auth_providers: ReadSignal<Vec<AuthProviderView>>,
    pub set_auth_providers: WriteSignal<Vec<AuthProviderView>>,
    pub route: ReadSignal<ConsoleRoute>,
    pub set_route: WriteSignal<ConsoleRoute>,
    pub theme: ReadSignal<ThemeMode>,
    pub set_theme: WriteSignal<ThemeMode>,
    pub overview: ReadSignal<Option<Result<ContentOverviewResponse, ApiClientError>>>,
    pub set_overview: WriteSignal<Option<Result<ContentOverviewResponse, ApiClientError>>>,
    pub expanded_spaces: ReadSignal<BTreeSet<SpaceName>>,
    pub set_expanded_spaces: WriteSignal<BTreeSet<SpaceName>>,
    pub space_tags: ReadSignal<BTreeMap<SpaceName, Vec<TagSummary>>>,
    pub set_space_tags: WriteSignal<BTreeMap<SpaceName, Vec<TagSummary>>>,
    pub loading_space_tags: ReadSignal<BTreeSet<SpaceName>>,
    pub set_loading_space_tags: WriteSignal<BTreeSet<SpaceName>>,
    pub open_question_count: ReadSignal<usize>,
    pub set_open_question_count: WriteSignal<usize>,
    pub signing_out: ReadSignal<bool>,
    pub set_signing_out: WriteSignal<bool>,
    pub palette_open: ReadSignal<bool>,
    pub set_palette_open: WriteSignal<bool>,
    pub shortcuts_open: ReadSignal<bool>,
    pub set_shortcuts_open: WriteSignal<bool>,
    pub sidebar_collapsed: ReadSignal<bool>,
    pub set_sidebar_collapsed: WriteSignal<bool>,
    pub is_mobile: ReadSignal<bool>,
    pub set_is_mobile: WriteSignal<bool>,
    pub mobile_drawer_open: ReadSignal<bool>,
    pub set_mobile_drawer_open: WriteSignal<bool>,
    pub mobile_settings_root: ReadSignal<bool>,
    pub set_mobile_settings_root: WriteSignal<bool>,
    pub feed_expanded: ReadSignal<bool>,
    pub set_feed_expanded: WriteSignal<bool>,
    pub recent_documents: ReadSignal<Vec<ContentDocumentSummary>>,
    pub set_recent_documents: WriteSignal<Vec<ContentDocumentSummary>>,
    pub recent_documents_fetched: ReadSignal<bool>,
    pub set_recent_documents_fetched: WriteSignal<bool>,
    /// The records whose links led here, with their titles.
    pub doc_traversal_stack: ReadSignal<Vec<(ConsoleRoute, String)>>,
    pub set_doc_traversal_stack: WriteSignal<Vec<(ConsoleRoute, String)>>,
    pub flash: ReadSignal<Option<FlashMessage>>,
    pub set_flash_state: WriteSignal<Option<FlashMessage>>,
    pub editor_unsaved: ReadSignal<bool>,
    pub set_editor_unsaved: WriteSignal<bool>,
    pub connected_accounts: ReadSignal<Vec<ConnectedAccountView>>,
    pub set_connected_accounts: WriteSignal<Vec<ConnectedAccountView>>,
    pub account_work: AccountWork,
    pub pending_draft_token: ReadSignal<Option<String>>,
    pub set_pending_draft_token: WriteSignal<Option<String>>,
    pub pending_draft: ReadSignal<Option<BoundConnectedAccountDraft>>,
    pub set_pending_draft: WriteSignal<Option<BoundConnectedAccountDraft>>,
    pub sidebar_ref: NodeRef<leptos::html::Aside>,
    pub drawer_close_ref: NodeRef<leptos::html::Button>,
    pub mobile_menu_btn_ref: NodeRef<leptos::html::Button>,
    pub drawer_was_open: StoredValue<bool>,
    pub drawer_previous_focus: StoredValue<Option<web_sys::HtmlElement>, LocalStorage>,
    pub modal_open: Signal<bool>,
    pub overlay_open: Signal<bool>,
}

impl AppState {
    pub(super) fn new() -> Self {
        let overview_gen = GenCounter::new();
        let nav_gen = GenCounter::new();
        let recent_docs_gen = GenCounter::new();
        let space_tags_gen = GenCounter::new();
        let preview_handoff = PreviewHandoffSlot::new();
        let initial_route = read_browser_route();
        let initial_draft_token = read_initial_draft_token();
        let initial_flash = read_initial_url_flash();
        let initial_history_idx = read_history_idx().unwrap_or(0);
        // Stamp the initial history entry with its index and strip only `?err=` / `?msg=`,
        // preserving `?draft=` and any non-route params until `/api/me` resolves.
        strip_flash_params_preserve_url(initial_history_idx);

        let history_idx = StoredValue::new(initial_history_idx);
        let suppress_next_popstate = StoredValue::new(false);
        let settings_return_route = StoredValue::new(ConsoleRoute::all_records());
        let flash_timer = TimerSlot::new();

        let (me, set_me) = signal(Option::<Result<MeResponse, ApiClientError>>::None);
        let (auth_providers, set_auth_providers) = signal(Vec::<AuthProviderView>::new());
        let (route, set_route) = signal(initial_route);
        let (theme, set_theme) = signal(load_saved_theme());
        let (overview, set_overview) =
            signal(Option::<Result<ContentOverviewResponse, ApiClientError>>::None);
        let (expanded_spaces, set_expanded_spaces) = signal(BTreeSet::<SpaceName>::new());
        let (space_tags, set_space_tags) = signal(BTreeMap::<SpaceName, Vec<TagSummary>>::new());
        let (loading_space_tags, set_loading_space_tags) = signal(BTreeSet::<SpaceName>::new());
        let (open_question_count, set_open_question_count) = signal(0usize);
        let (signing_out, set_signing_out) = signal(false);
        let (palette_open, set_palette_open) = signal(false);
        let (shortcuts_open, set_shortcuts_open) = signal(false);
        let (sidebar_collapsed, set_sidebar_collapsed) = signal(false);
        let (is_mobile, set_is_mobile) = signal(is_mobile_viewport());
        let (mobile_drawer_open, set_mobile_drawer_open) = signal(false);
        let (mobile_settings_root, set_mobile_settings_root) = signal(false);
        let (feed_expanded, set_feed_expanded) = signal(false);
        let (recent_documents, set_recent_documents) = signal(Vec::<ContentDocumentSummary>::new());
        let (recent_documents_fetched, set_recent_documents_fetched) = signal(false);
        let (doc_traversal_stack, set_doc_traversal_stack) =
            signal(Vec::<(ConsoleRoute, String)>::new());
        let (flash, set_flash_state) = signal(initial_flash);
        let (editor_unsaved, set_editor_unsaved) = signal(false);
        let (connected_accounts, set_connected_accounts) =
            signal(Vec::<ConnectedAccountView>::new());
        let (pending_draft_token, set_pending_draft_token) = signal(initial_draft_token);
        let (pending_draft, set_pending_draft) = signal(Option::<BoundConnectedAccountDraft>::None);

        let sidebar_ref = NodeRef::<leptos::html::Aside>::new();
        let drawer_close_ref = NodeRef::<leptos::html::Button>::new();
        let mobile_menu_btn_ref = NodeRef::<leptos::html::Button>::new();
        let drawer_was_open = StoredValue::new(false);
        let drawer_previous_focus = StoredValue::new_local(Option::<web_sys::HtmlElement>::None);

        let modal_open = Signal::derive(move || palette_open.get() || shortcuts_open.get());
        let overlay_open = Signal::derive(move || {
            palette_open.get() || shortcuts_open.get() || mobile_drawer_open.get()
        });

        Self {
            overview_gen,
            nav_gen,
            recent_docs_gen,
            space_tags_gen,
            preview_handoff,
            history_idx,
            suppress_next_popstate,
            settings_return_route,
            flash_timer,
            me,
            set_me,
            auth_providers,
            set_auth_providers,
            route,
            set_route,
            theme,
            set_theme,
            overview,
            set_overview,
            expanded_spaces,
            set_expanded_spaces,
            space_tags,
            set_space_tags,
            loading_space_tags,
            set_loading_space_tags,
            open_question_count,
            set_open_question_count,
            signing_out,
            set_signing_out,
            palette_open,
            set_palette_open,
            shortcuts_open,
            set_shortcuts_open,
            sidebar_collapsed,
            set_sidebar_collapsed,
            is_mobile,
            set_is_mobile,
            mobile_drawer_open,
            set_mobile_drawer_open,
            mobile_settings_root,
            set_mobile_settings_root,
            feed_expanded,
            set_feed_expanded,
            recent_documents,
            set_recent_documents,
            recent_documents_fetched,
            set_recent_documents_fetched,
            doc_traversal_stack,
            set_doc_traversal_stack,
            flash,
            set_flash_state,
            editor_unsaved,
            set_editor_unsaved,
            connected_accounts,
            set_connected_accounts,
            account_work: AccountWork::new(),
            pending_draft_token,
            set_pending_draft_token,
            pending_draft,
            set_pending_draft,
            sidebar_ref,
            drawer_close_ref,
            mobile_menu_btn_ref,
            drawer_was_open,
            drawer_previous_focus,
            modal_open,
            overlay_open,
        }
    }

    pub(super) fn dismiss_flash(self) {
        self.flash_timer.clear();
        let _ = self.set_flash_state.try_set(None);
    }

    pub(super) fn show_flash(self, kind: FlashKind, text: String) {
        self.show_flash_message(FlashMessage { kind, text });
    }

    pub(super) fn show_flash_message(self, flash: FlashMessage) {
        self.flash_timer.clear();
        let is_ok = flash.kind == FlashKind::Ok;
        let _ = self.set_flash_state.try_set(Some(flash));
        if is_ok {
            self.flash_timer.schedule(Duration::from_secs(8), move || {
                let _ = self.set_flash_state.try_set(None);
            });
        }
    }

    pub(super) fn load_overview(self, csrf_token: String) {
        let Some((req_gen, gen_arc)) = self.overview_gen.next_token() else {
            return;
        };
        spawn_local(async move {
            let client = ConsoleApi::new(csrf_token);
            let res = client.overview(None).await;
            if gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            if res.is_ok() {
                // The rail loads those of the open spaces again.
                self.space_tags_gen.bump();
                let _ = self.set_loading_space_tags.try_set(BTreeSet::new());
                let _ = self.set_space_tags.try_set(BTreeMap::new());
            }
            let _ = self.set_overview.try_set(Some(res));
        });
    }

    pub(super) fn load_open_questions(self, csrf_token: String) {
        spawn_local(async move {
            let client = ConsoleApi::new(csrf_token);
            match client.open_questions().await {
                Ok(list) => {
                    let _ = self.set_open_question_count.try_set(list.len());
                }
                res => crate::ui::report_browser_error(res, "load open questions"),
            }
        });
    }

    pub(super) fn load_session(self) {
        let nav_start = self.nav_gen.current_token();
        self.set_me.set(None);
        spawn_local(async move {
            let client = ConsoleApi::default();
            let res = client.me().await;
            let signed_in_info = match &res {
                Ok(MeResponse::SignedIn {
                    user,
                    csrf_token,
                    connectors_enabled,
                    connected_accounts: initial_connected_accounts,
                    ..
                }) => {
                    set_document_title(&format!("myctx - {user}"));
                    Some((
                        csrf_token.clone(),
                        *connectors_enabled,
                        initial_connected_accounts.clone(),
                    ))
                }
                Ok(MeResponse::SignedOut { .. }) => {
                    set_document_title("myctx");
                    spawn_local(async move {
                        match ConsoleApi::default().auth_providers().await {
                            Ok(resp) => {
                                let _ = self.set_auth_providers.try_set(resp.providers);
                            }
                            res => crate::ui::report_browser_error(res, "load sign-in providers"),
                        }
                    });
                    None
                }
                Err(_) => {
                    set_document_title("myctx");
                    None
                }
            };
            if let Some((_, _, initial_connected_accounts)) = &signed_in_info {
                let _ = self
                    .set_connected_accounts
                    .try_set(initial_connected_accounts.clone());
            }
            let _ = self.set_me.try_set(Some(res));
            if let Some((token, connectors_enabled, initial_connected_accounts)) = signed_in_info {
                self.load_overview(token.clone());
                let cur_route = self.route.get_untracked();
                if !matches!(
                    cur_route,
                    ConsoleRoute::Settings(SettingsRoute {
                        tab: SettingsTab::Agents,
                        ..
                    })
                ) {
                    self.load_open_questions(token.clone());
                }
                if let Some(draft_tok) = self.pending_draft_token.get_untracked() {
                    let _ = self.set_pending_draft_token.try_set(None);
                    let nav_unchanged = || {
                        nav_start
                            .as_ref()
                            .is_some_and(|(seq, arc)| arc.load(Ordering::Acquire) == *seq)
                    };
                    if !connectors_enabled {
                        if nav_unchanged() {
                            let fallback = ConsoleRoute::all_records();
                            replace_browser_route_indexed(&fallback, self.history_idx.get_value());
                            let _ = self.set_route.try_set(fallback);
                        }
                        self.show_flash(
                            FlashKind::Err,
                            "Connected accounts are not enabled on this server.".to_string(),
                        );
                    } else {
                        let authed_client = ConsoleApi::new(token);
                        match authed_client
                            .consume_connected_account_draft(&draft_tok)
                            .await
                        {
                            Ok(env) => {
                                if !nav_unchanged() {
                                    return;
                                }
                                match bind_connected_account_draft(
                                    env.draft,
                                    &initial_connected_accounts,
                                ) {
                                    Ok(bound) => {
                                        let target = bound.target;
                                        let next = ConsoleRoute::Settings(
                                            SettingsRoute::connected_accounts(Some(target)),
                                        );
                                        let _ = self.set_pending_draft.try_set(Some(bound));
                                        replace_browser_route_indexed(
                                            &next,
                                            self.history_idx.get_value(),
                                        );
                                        let _ = self.set_route.try_set(next);
                                    }
                                    Err(err) => {
                                        self.show_flash(FlashKind::Err, err.to_string());
                                    }
                                }
                            }
                            Err(err) => {
                                if is_auth_redirect_error(&err) {
                                    self.handle_auth_error(err);
                                    return;
                                }
                                self.show_flash(FlashKind::Err, err.message);
                            }
                        }
                    }
                }
            }
        });
    }

    /// Nothing of the person stays on the page after they are signed out.
    fn forget_person(self) {
        self.overview_gen.bump();
        self.forget_recent_documents();
        self.space_tags_gen.bump();
        clear_stored_sessions();
        crate::pages::records::page::clear_all_local_drafts();
        self.preview_handoff.clear();
        // A message can name a file.
        self.dismiss_flash();
        self.set_editor_unsaved.set(false);
        self.set_overview.set(None);
        self.set_connected_accounts.set(Vec::new());
        self.set_expanded_spaces.set(BTreeSet::new());
        self.set_space_tags.set(BTreeMap::new());
        self.set_loading_space_tags.set(BTreeSet::new());
        self.set_open_question_count.set(0);
        self.set_pending_draft.set(None);
        self.set_doc_traversal_stack.set(Vec::new());
        self.set_palette_open.set(false);
        self.set_shortcuts_open.set(false);
        self.set_mobile_drawer_open.set(false);
        self.set_mobile_settings_root.set(false);
        self.set_sidebar_collapsed.set(false);
        set_document_title("myctx");
    }

    pub(super) fn handle_auth_error(self, err: ApiClientError) {
        if is_auth_redirect_error(&err) {
            self.forget_person();
            self.set_me.set(Some(Err(err)));
        }
    }

    pub(super) fn complete_sign_out(
        self,
        connectors_enabled: bool,
        oidc_display_name: String,
        logout_url: Option<String>,
    ) {
        self.forget_person();
        self.set_me.set(Some(Ok(MeResponse::SignedOut {
            authenticated: false,
            connectors_enabled,
            oidc_display_name,
        })));
        // Provider navigation can fail or leave this document loaded.
        if let Some(url) = logout_url {
            if is_safe_external_nav_url(&url)
                && web_sys::window().is_some_and(|w| w.location().assign(url.trim()).is_ok())
            {
                return;
            }
            self.show_flash(
                FlashKind::Err,
                "Signed out here. Could not open the provider sign-out page.".to_string(),
            );
        }
        spawn_local(async move {
            match ConsoleApi::default().auth_providers().await {
                Ok(resp) => {
                    let _ = self.set_auth_providers.try_set(resp.providers);
                }
                res => crate::ui::report_browser_error(res, "load sign-in providers"),
            }
        });
    }

    /// The quick search loads them again when it opens.
    pub(super) fn forget_recent_documents(self) {
        self.recent_docs_gen.bump();
        self.set_recent_documents.set(Vec::new());
        self.set_recent_documents_fetched.set(false);
    }

    pub(super) fn open_palette_checked(self) {
        if self.editor_unsaved.get_untracked() {
            self.show_flash(
                FlashKind::Err,
                "Finish or cancel your changes or your upload before switching views.".to_string(),
            );
            return;
        }
        if self.mobile_drawer_open.get_untracked() {
            self.set_mobile_drawer_open.set(false);
            if let Some(btn) = self.mobile_menu_btn_ref.get_untracked() {
                crate::ui::try_focus(&btn);
            }
        }
        if self.recent_documents.get_untracked().is_empty()
            && !self.recent_documents_fetched.get_untracked()
            // That list loads them itself.
            && self.route.get_untracked() != ConsoleRoute::all_records()
            && let Some(Ok(MeResponse::SignedIn { csrf_token, .. })) = self.me.get_untracked()
            && let Some((req_gen, gen_arc)) = self.recent_docs_gen.next_token()
        {
            self.set_recent_documents_fetched.set(true);
            spawn_local(async move {
                let client = ConsoleApi::new(csrf_token);
                let res = client.records(&RecordsQuery::default()).await;
                if gen_arc.load(Ordering::Acquire) != req_gen {
                    return;
                }
                match res {
                    Ok(resp) => {
                        if self.recent_documents.get_untracked().is_empty() {
                            let _ = self.set_recent_documents.try_set(resp.records);
                        }
                    }
                    Err(err) if is_auth_redirect_error(&err) => {
                        self.handle_auth_error(err);
                    }
                    Err(_) => {
                        let _ = self.set_recent_documents_fetched.try_set(false);
                    }
                }
            });
        }
        self.set_palette_open.set(true);
    }

    pub(super) fn open_shortcuts_checked(self) {
        if self.mobile_drawer_open.get_untracked() {
            self.set_mobile_drawer_open.set(false);
            if let Some(btn) = self.mobile_menu_btn_ref.get_untracked() {
                crate::ui::try_focus(&btn);
            }
        }
        self.set_shortcuts_open.set(true);
    }

    /// The connected accounts that have something for the feed.
    pub(super) fn feed_connected_accounts(self) -> Vec<ConnectedAccountView> {
        let mut connected_accounts = self.connected_accounts.get();
        connected_accounts.retain(|connected_account| feed_of(connected_account.kind()).is_some());
        connected_accounts
    }

    /// Going to `next` would lose what the person typed or chose, or stop an upload.
    fn would_lose(self, next: &ConsoleRoute) -> bool {
        self.editor_unsaved.get_untracked()
            && !self.route.with_untracked(|now| stays_in_list(now, next))
    }

    pub(super) fn navigate_checked(self, next: ConsoleRoute) -> bool {
        if self.would_lose(&next) {
            self.show_flash(FlashKind::Err, LEAVING_LOSES.to_string());
            return false;
        }
        self.go_to(next);
        true
    }

    /// Without asking about unsaved edits.
    pub(super) fn go_to(self, next: ConsoleRoute) {
        let prev = self.route.get_untracked();
        if ActivePage::from_route(&next) != ActivePage::from_route(&prev) {
            self.set_doc_traversal_stack.set(Vec::new());
        }
        if !prev.is_settings_rail_route() && next.is_settings_rail_route() {
            self.settings_return_route.set_value(prev);
        }
        if !matches!(&next, ConsoleRoute::Records(now) if now.query.is_some()) {
            self.preview_handoff.clear();
        }
        let _ = self.nav_gen.next_token();
        self.set_mobile_drawer_open.set(false);
        self.set_mobile_settings_root.set(false);
        let next_idx = self.history_idx.get_value().saturating_add(1);
        self.history_idx.set_value(next_idx);
        push_browser_route_indexed(&next, next_idx);
        self.set_route.set(next);
    }

    pub(super) fn navigate(self, next: ConsoleRoute) {
        let _ = self.navigate_checked(next);
    }

    /// Opens what a record links to. The button at the top and Escape lead back.
    pub(super) fn follow_link(self, next: ConsoleRoute, title: String) {
        let from = self.route.get_untracked();
        let mut stack = self.doc_traversal_stack.get_untracked();
        if self.navigate_checked(next) {
            if stack.len() >= 10 {
                stack.remove(0);
            }
            stack.push((from, title));
            self.set_doc_traversal_stack.set(stack);
        }
    }

    /// Back to the record whose link led here, if there is one.
    pub(super) fn follow_back(self) -> bool {
        let mut stack = self.doc_traversal_stack.get_untracked();
        let Some((prev, _)) = stack.pop() else {
            return false;
        };
        if self.navigate_checked(prev) {
            self.set_doc_traversal_stack.set(stack);
        }
        true
    }

    pub(super) fn replace_route(self, next: ConsoleRoute) {
        if self.editor_unsaved.get_untracked() {
            return;
        }
        self.replace_with(next);
    }

    /// Without asking about unsaved edits.
    pub(super) fn replace_with(self, next: ConsoleRoute) {
        let _ = self.nav_gen.next_token();
        self.set_mobile_drawer_open.set(false);
        replace_browser_route_indexed(&next, self.history_idx.get_value());
        self.set_route.set(next);
    }

    pub(super) fn open_record(self, (id, kind): (RecordUuid, RecordKind)) {
        if self.editor_unsaved.get_untracked() {
            self.show_flash(FlashKind::Err, LEAVING_LOSES.to_string());
            return;
        }
        let _ = self.navigate_checked(ConsoleRoute::record(id, kind));
    }

    pub(super) fn sync_from_browser_location(self) {
        if self.suppress_next_popstate.get_value() {
            self.suppress_next_popstate.set_value(false);
            return;
        }
        let next = read_browser_route();
        let prev = self.route.get_untracked();
        let observed_idx = read_history_idx();
        let prev_idx = self.history_idx.get_value();
        if next != prev && self.would_lose(&next) {
            // Reverse the traversal with `history.go(delta)` so the Forward stack stays intact.
            let delta = observed_idx.map_or(1, |target_idx| {
                let d = prev_idx.saturating_sub(target_idx);
                if d == 0 { 1 } else { d }
            });
            self.suppress_next_popstate.set_value(true);
            if let Some(window) = web_sys::window()
                && let Ok(history) = window.history()
            {
                crate::ui::report_browser_error(
                    history.go_with_delta(delta),
                    "update browser history",
                );
            }
            self.show_flash(FlashKind::Err, LEAVING_LOSES.to_string());
            return;
        }
        if let Some(idx) = observed_idx {
            self.history_idx.set_value(idx);
        }
        let _ = self.nav_gen.next_token();
        self.preview_handoff.clear();
        if ActivePage::from_route(&next) != ActivePage::from_route(&prev) {
            self.set_editor_unsaved.set(false);
            self.set_doc_traversal_stack.set(Vec::new());
        }
        self.set_mobile_drawer_open.set(false);
        self.set_route.set(next);
    }

    pub(super) fn install_listeners(self) {
        let beforeunload_handle =
            window_event_listener(ev::beforeunload, move |ev: web_sys::BeforeUnloadEvent| {
                if self.editor_unsaved.get_untracked() {
                    ev.prevent_default();
                    ev.set_return_value("");
                }
            });
        let resize_handle = window_event_listener(ev::resize, move |_| {
            self.set_is_mobile.set(is_mobile_viewport());
        });
        let popstate_handle = window_event_listener(ev::popstate, move |_| {
            self.sync_from_browser_location();
        });
        let hashchange_handle = window_event_listener(ev::hashchange, move |_| {
            self.sync_from_browser_location();
        });
        let keydown_handle =
            window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
                let signed_in = matches!(
                    self.me.get_untracked(),
                    Some(Ok(MeResponse::SignedIn { .. }))
                );
                if !signed_in {
                    return;
                }

                let key = ev.key();
                if (ev.meta_key() || ev.ctrl_key())
                    && !ev.alt_key()
                    && key.eq_ignore_ascii_case("k")
                {
                    ev.prevent_default();
                    if self.palette_open.get_untracked() {
                        self.set_palette_open.set(false);
                    } else if self.shortcuts_open.get_untracked() {
                        self.set_shortcuts_open.set(false);
                        self.open_palette_checked();
                    } else if !has_blocking_dialog() {
                        self.open_palette_checked();
                    }
                    return;
                }

                if self.mobile_drawer_open.get_untracked() {
                    if key == "Tab"
                        && let Some(aside) = self.sidebar_ref.get_untracked()
                    {
                        trap_dialog_tab(aside.as_ref(), &ev);
                        return;
                    }
                    if key == "Escape"
                        || (key == "[" && !ev.meta_key() && !ev.ctrl_key() && !ev.alt_key())
                    {
                        ev.prevent_default();
                        ev.stop_propagation();
                        self.set_mobile_drawer_open.set(false);
                    }
                    return;
                }

                if key == "Escape" {
                    if ev.default_prevented()
                        || self.palette_open.get_untracked()
                        || self.shortcuts_open.get_untracked()
                        || has_blocking_dialog()
                    {
                        return;
                    }
                    if is_typing_target(ev.target()) || self.editor_unsaved.get_untracked() {
                        return;
                    }
                    match self.route.get_untracked() {
                        ConsoleRoute::Record { .. } => {
                            ev.prevent_default();
                            if !self.follow_back() {
                                self.navigate(ConsoleRoute::all_records());
                            }
                        }
                        ConsoleRoute::Circles { circle: Some(_) } => {
                            ev.prevent_default();
                            self.navigate(ConsoleRoute::Circles { circle: None });
                        }
                        ConsoleRoute::Settings(SettingsRoute {
                            tab: SettingsTab::ConnectedAccounts,
                            connected_account: Some(_),
                            ..
                        }) => {
                            ev.prevent_default();
                            self.navigate(ConsoleRoute::Settings(
                                SettingsRoute::connected_accounts(None),
                            ));
                        }
                        r if r.is_settings_rail_route() => {
                            ev.prevent_default();
                            if self.is_mobile.get_untracked()
                                && !self.mobile_settings_root.get_untracked()
                            {
                                self.set_mobile_settings_root.set(true);
                            } else {
                                self.set_mobile_settings_root.set(false);
                                let back = self.settings_return_route.get_value();
                                self.navigate(if back.is_settings_rail_route() {
                                    ConsoleRoute::all_records()
                                } else {
                                    back
                                });
                            }
                        }
                        _ => {}
                    }
                    return;
                }

                if ev.meta_key()
                    || ev.ctrl_key()
                    || ev.alt_key()
                    || self.palette_open.get_untracked()
                    || self.shortcuts_open.get_untracked()
                    || has_blocking_dialog()
                    || is_typing_target(ev.target())
                {
                    return;
                }

                if key == "?" {
                    ev.prevent_default();
                    self.open_shortcuts_checked();
                    return;
                }

                if key == "[" {
                    if self.route.get_untracked().is_settings_rail_route() {
                        return;
                    }
                    ev.prevent_default();
                    if self.is_mobile.get_untracked() {
                        self.set_mobile_drawer_open.update(|open| *open = !*open);
                    } else {
                        self.set_sidebar_collapsed
                            .update(|collapsed| *collapsed = !*collapsed);
                    }
                    return;
                }

                if key == "/" {
                    ev.prevent_default();
                    if !focus_inline_filter_input()
                        && !matches!(
                            self.route.get_untracked(),
                            ConsoleRoute::Records(_) | ConsoleRoute::Feed { .. }
                        )
                    {
                        self.open_palette_checked();
                    }
                }
            });

        on_cleanup(move || {
            beforeunload_handle.remove();
            resize_handle.remove();
            popstate_handle.remove();
            hashchange_handle.remove();
            keydown_handle.remove();
            self.preview_handoff.clear();
        });
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::{CircleName, SpaceName};

    use super::*;
    use crate::routes::{
        CircleRouteTarget, ConnectedAccountRouteTarget, DocPanel, FeedStatusFilter, HistoryMode,
        ListFilter,
    };

    #[test]
    fn only_a_change_within_the_list_keeps_its_page() -> anyhow::Result<()> {
        let list = ConsoleRoute::all_records();
        let space = ConsoleRoute::records_in(Some(SpaceName::try_new("family")?), None);
        assert!(stays_in_list(&list, &space));
        assert!(stays_in_list(&space, &list));
        let circle = |name| {
            anyhow::Ok(ConsoleRoute::Circles {
                circle: Some(CircleRouteTarget::Detail(CircleName::try_new(name)?)),
            })
        };
        assert!(!stays_in_list(&list, &ConsoleRoute::Trash));
        // The form of a circle is gone in the next one.
        assert!(!stays_in_list(&circle("home")?, &circle("school")?));
        Ok(())
    }

    #[test]
    fn maps_every_console_route_variant_to_active_page() -> anyhow::Result<()> {
        assert_eq!(
            ActivePage::from_route(&ConsoleRoute::all_records()),
            ActivePage::Records
        );
        assert_eq!(
            ActivePage::from_route(&ConsoleRoute::Records(ListFilter {
                space: Some(SpaceName::try_new("family")?),
                query: Some("taxes".to_string()),
                ..ListFilter::default()
            })),
            ActivePage::Records
        );

        let doc_a = RecordUuid::from_non_nil(uuid::Uuid::from_u128(1))?;
        let doc_b = RecordUuid::from_non_nil(uuid::Uuid::from_u128(2))?;
        let document_a = ActivePage::Record {
            id: doc_a,
            kind: RecordKind::Document,
        };
        assert_eq!(
            ActivePage::from_route(&ConsoleRoute::document(doc_a)),
            document_a
        );
        assert_eq!(
            ActivePage::from_route(&ConsoleRoute::Record {
                id: doc_a,
                kind: RecordKind::Document,
                view: DocPanel::History,
                hmode: HistoryMode::Snapshot,
                version: Some(3),
                compare_from: None,
            }),
            document_a
        );
        assert_ne!(
            ActivePage::from_route(&ConsoleRoute::document(doc_a)),
            ActivePage::from_route(&ConsoleRoute::document(doc_b))
        );

        let question = QuestionUuid::from_non_nil(uuid::Uuid::from_u128(4))?;
        [
            (
                ConsoleRoute::file(doc_a),
                ActivePage::Record {
                    id: doc_a,
                    kind: RecordKind::File,
                },
            ),
            (ConsoleRoute::Trash, ActivePage::Trash),
            (ConsoleRoute::Shared { with: None }, ActivePage::Shared),
            (
                ConsoleRoute::Actions {
                    assistant: None,
                    access_only: true,
                },
                ActivePage::Actions,
            ),
            (
                ConsoleRoute::Question { id: question },
                ActivePage::Question { id: question },
            ),
        ]
        .into_iter()
        .for_each(|(route, page)| assert_eq!(ActivePage::from_route(&route), page));

        assert_eq!(
            ActivePage::from_route(&ConsoleRoute::Feed {
                connected_account: Some(myctx_types::ConnectedAccountUuid::from_non_nil(
                    uuid::Uuid::from_u128(3),
                )?),
                status: FeedStatusFilter::New,
                query: None,
                link: None,
            }),
            ActivePage::Feed
        );

        assert_eq!(
            ActivePage::from_route(&ConsoleRoute::Circles { circle: None }),
            ActivePage::Circles
        );
        assert_eq!(
            ActivePage::from_route(&ConsoleRoute::Circles {
                circle: Some(CircleRouteTarget::Detail(CircleName::try_new("family")?)),
            }),
            ActivePage::Circles
        );

        assert_eq!(
            ActivePage::from_route(&ConsoleRoute::Settings(SettingsRoute::account())),
            ActivePage::Settings
        );
        assert_eq!(
            ActivePage::from_route(&ConsoleRoute::Settings(SettingsRoute::connected_accounts(
                Some(ConnectedAccountRouteTarget::New)
            ))),
            ActivePage::Settings
        );
        assert_eq!(
            ActivePage::from_route(&ConsoleRoute::Settings(SettingsRoute::agents(None))),
            ActivePage::Settings
        );
        assert_eq!(
            ActivePage::from_route(&ConsoleRoute::Settings(SettingsRoute::agent_approvals(
                myctx_types::AgentId::try_new("a".repeat(64))?
            ))),
            ActivePage::Settings
        );
        Ok(())
    }
}
