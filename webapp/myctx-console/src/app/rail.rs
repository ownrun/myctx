use std::collections::BTreeSet;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::sources::SourceKindWire;
use myctx_types::{CircleName, SpaceName};

use super::state::{AppState, SignedInSession};
use crate::api::ConsoleApi;
use crate::components::{KnownPrefixes, PrefixNode, holds_prefix, same_prefix};
use crate::routes::{ConsoleRoute, FeedStatusFilter, FlashKind, SettingsRoute, SettingsTab};
use crate::ui::{Icon, IconName, IconSize, consume_spa_click};

#[derive(Clone, PartialEq, Eq)]
struct RailSpaceItem {
    space: SpaceName,
    label: String,
    is_circle: bool,
}

#[component]
pub(super) fn PrimaryRail(
    state: AppState,
    session: SignedInSession,
    drawer_mode: bool,
    is_settings_rail: Memo<bool>,
    can_import: Signal<bool>,
    has_source_errors: Signal<bool>,
    has_non_imap_source: Signal<bool>,
) -> impl IntoView {
    let api_for_space_tags = session.api.clone();
    let toggle_space_expand = Callback::new(move |space_name: SpaceName| {
        let mut now_expanded = false;
        state.set_expanded_spaces.update(|set| {
            if set.contains(&space_name) {
                set.remove(&space_name);
            } else {
                set.insert(space_name.clone());
                now_expanded = true;
            }
        });
        if now_expanded
            && !state.space_tags.get_untracked().contains_key(&space_name)
            && !state
                .loading_space_tags
                .get_untracked()
                .contains(&space_name)
            && let Some((req_gen, gen_arc)) = state.space_tags_gen.next_token()
        {
            state.set_loading_space_tags.update(|s| {
                s.insert(space_name.clone());
            });
            let client = api_for_space_tags.clone();
            spawn_local(async move {
                let res = client.overview(Some(&space_name)).await;
                if gen_arc.load(std::sync::atomic::Ordering::Acquire) != req_gen {
                    return;
                }
                let _ = state.set_loading_space_tags.try_update(|s| {
                    s.remove(&space_name);
                });
                match res {
                    Ok(ov) => {
                        let _ = state.set_space_tags.try_update(|m| {
                            m.insert(space_name, ov.tags);
                        });
                    }
                    Err(err) => {
                        if err.requires_auth_redirect() {
                            state.handle_auth_error(err);
                        } else {
                            state.show_flash(
                                FlashKind::Err,
                                format!("Could not load topics: {}", err.message),
                            );
                        }
                    }
                }
            });
        }
    });

    let active_space = move || match state.route.get() {
        ConsoleRoute::Documents { space, .. } => space,
        _ => None,
    };
    let active_prefix = move || match state.route.get() {
        ConsoleRoute::Documents { prefix, .. } => prefix,
        _ => None,
    };
    // A link with a prefix opens the tree at this place.
    Effect::new(move || {
        if let ConsoleRoute::Documents {
            space: Some(space),
            prefix: Some(_),
            ..
        }
        | ConsoleRoute::Files {
            space: Some(space),
            prefix: Some(_),
            ..
        } = state.route.get()
            && !state
                .expanded_spaces
                .with_untracked(|set| set.contains(&space))
        {
            toggle_space_expand.run(space);
        }
    });
    let active_doc_tags = move || match state.route.get() {
        ConsoleRoute::Documents { tags, .. } => tags,
        _ => Vec::new(),
    };

    let rail_spaces = Memo::new(move |_| match state.overview.get() {
        Some(Ok(ov)) => {
            let circle_names: BTreeSet<CircleName> =
                ov.circles.into_iter().map(|c| c.circle).collect();
            // A single record from the space of somebody else is under "Shared with me".
            let mine = ov.allowed_spaces;
            ov.spaces
                .into_iter()
                .filter(|s| mine.contains(&s.space))
                .map(|s| {
                    let is_circle = circle_names.iter().any(|c| c.as_str() == s.space.as_str());
                    let label = s.space.as_str().to_string();
                    RailSpaceItem {
                        space: s.space,
                        label,
                        is_circle,
                    }
                })
                .collect::<Vec<_>>()
        }
        _ => Vec::new(),
    });

    let overview_status = Memo::new(move |_| match state.overview.get() {
        None => 0u8,
        Some(Err(_)) => 1u8,
        Some(Ok(_)) => 2u8,
    });

    let acc_initial = session.account_initial;
    let acc_label = session.account_label;
    let retry_tok = StoredValue::new(session.csrf_token);
    let sources_enabled = session.sources_enabled;
    let rail_aside_ref = if drawer_mode {
        state.sidebar_ref
    } else {
        NodeRef::new()
    };
    let close_btn_ref = if drawer_mode {
        state.drawer_close_ref
    } else {
        NodeRef::new()
    };

    view! {
        <aside
            node_ref=rail_aside_ref
            class=if drawer_mode { "app-rail app-rail-drawer" } else { "app-rail" }
            aria-label="Primary navigation"
        >
            <div class="rail-brand-bar">
                <button
                    type="button"
                    class="rail-brand-trigger"
                    title="All spaces"
                    on:click=move |_| state.navigate(ConsoleRoute::documents_all())
                >
                    <Icon name=IconName::Brand size=IconSize::Brand />
                    <span class="brand-name">"myctx"</span>
                </button>
                <div class="rail-brand-actions">
                    <button
                        node_ref=close_btn_ref
                        type="button"
                        class="rail-icon-btn"
                        aria-label=if drawer_mode {
                            "Close navigation menu"
                        } else {
                            "Collapse sidebar"
                        }
                        title=if drawer_mode {
                            "Close menu (Esc)"
                        } else {
                            "Toggle sidebar ([)"
                        }
                        on:click=move |_| {
                            if drawer_mode {
                                state.set_mobile_drawer_open.set(false);
                            } else {
                                state.set_sidebar_collapsed.update(|c| *c = !*c);
                            }
                        }
                    >
                        <Icon
                            name=if drawer_mode { IconName::Close } else { IconName::Sidebar }
                            size=IconSize::Sm
                        />
                    </button>
                </div>
            </div>

            <nav class="rail-nav-scroll" aria-label="Library, spaces, connectors and AI access">
                <div class="rail-group">
                    <div class="rail-group-label">"Library"</div>
                    <button
                        type="button"
                        class="rail-nav-item"
                        class:rail-nav-item-active=move || matches!(
                            state.route.get(),
                            ConsoleRoute::Documents { space: None, .. }
                                | ConsoleRoute::Document { .. }
                        )
                        aria-current=move || {
                            matches!(
                                state.route.get(),
                                ConsoleRoute::Documents { space: None, .. }
                                    | ConsoleRoute::Document { .. }
                            )
                            .then_some("page")
                        }
                        on:click=move |_| state.navigate(ConsoleRoute::documents_all())
                    >
                        <span class="rail-nav-left">
                            <Icon name=IconName::FileText size=IconSize::Sm />
                            <span class="rail-nav-label">"All documents"</span>
                        </span>
                    </button>
                    <button
                        type="button"
                        class="rail-nav-item"
                        class:rail-nav-item-active=move || matches!(
                            state.route.get(),
                            ConsoleRoute::File { .. } | ConsoleRoute::Files { .. }
                        )
                        on:click=move |_| state.navigate(ConsoleRoute::files_all())
                    >
                        <span class="rail-nav-left">
                            <Icon name=IconName::Paperclip size=IconSize::Sm />
                            <span class="rail-nav-label">"Files"</span>
                        </span>
                    </button>
                    <button
                        type="button"
                        class="rail-nav-item"
                        class:rail-nav-item-active=move || matches!(state.route.get(), ConsoleRoute::Shared { .. })
                        on:click=move |_| state.navigate(ConsoleRoute::Shared { with: None })
                    >
                        <span class="rail-nav-left">
                            <Icon name=IconName::Users size=IconSize::Sm />
                            <span class="rail-nav-label">"Shared with me"</span>
                        </span>
                    </button>
                    <button
                        type="button"
                        class="rail-nav-item"
                        class:rail-nav-item-active=move || state.route.get() == ConsoleRoute::Trash
                        on:click=move |_| state.navigate(ConsoleRoute::Trash)
                    >
                        <span class="rail-nav-left">
                            <Icon name=IconName::Trash size=IconSize::Sm />
                            <span class="rail-nav-label">"Trash"</span>
                        </span>
                    </button>
                </div>

                <div class="rail-group">
                    <div class="rail-group-label">"Spaces"</div>
                    {move || match overview_status.get() {
                        0 => view! { <div class="rail-child-empty">"Loading spaces..."</div> }.into_any(),
                        1 => {
                            let err_msg = state
                                .overview
                                .with_untracked(|o| match o {
                                    Some(Err(err)) => err.message.clone(),
                                    _ => String::new(),
                                });
                            view! {
                                <div class="u-p-4-8">
                                    <div class="field-error">{err_msg}</div>
                                    <button
                                        type="button"
                                        class="btn btn-sm u-mt-6"
                                        on:click=move |_| state.load_overview(retry_tok.get_value())
                                    >
                                        "Retry"
                                    </button>
                                </div>
                            }
                            .into_any()
                        }
                        _ => view! {
                            <For
                                each=move || rail_spaces.get()
                                key=|item| (item.label.clone(), item.is_circle)
                                children=move |item| {
                                    let sp = item.space;
                                    let label = item.label;
                                    let is_circle = item.is_circle;
                                    let sp_active = sp.clone();
                                    let sp_click = sp.clone();
                                    let sp_exp = sp.clone();
                                    let sp_btn = sp.clone();
                                    let sp_tree = sp.clone();
                                    let sp_for_tag = sp;
                                    let label_aria = label.clone();
                                    let kind_hint = if is_circle { "Circle" } else { "Personal" };
                                    let is_exp = Signal::derive(move || {
                                        state.expanded_spaces.get().contains(&sp_exp)
                                    });
                                    let space_row_active = move || {
                                        active_space().as_ref() == Some(&sp_active)
                                            && active_prefix().is_none()
                                            && active_doc_tags().is_empty()
                                    };
                                    view! {
                                        <div class="rail-space-node">
                                            <div
                                                class="rail-space-row"
                                                class:rail-nav-item-active=space_row_active
                                            >
                                                <button
                                                    type="button"
                                                    class="rail-space-chevron"
                                                    class:rail-space-chevron-open=move || is_exp.get()
                                                    aria-expanded=move || if is_exp.get() { "true" } else { "false" }
                                                    aria-label=move || {
                                                        if is_exp.get() {
                                                            format!("Collapse {label_aria}")
                                                        } else {
                                                            format!("Expand {label_aria}")
                                                        }
                                                    }
                                                    on:click=move |_| toggle_space_expand.run(sp_btn.clone())
                                                >
                                                    <Icon name=IconName::Chevron size=IconSize::Sm />
                                                </button>
                                                <button
                                                    type="button"
                                                    class="rail-space-trigger"
                                                    title=format!("{kind_hint} space")
                                                    on:click=move |_| state.navigate(ConsoleRoute::documents_in(Some(sp_click.clone()), None))
                                                >
                                                    <span class="rail-nav-left">
                                                        <Icon name=if is_circle { IconName::Users } else { IconName::User } size=IconSize::Sm />
                                                        <span class="rail-nav-label">{label}</span>
                                                    </span>
                                                    <span class="rail-space-kind">{kind_hint}</span>
                                                </button>
                                            </div>
                                            <Show when=move || is_exp.get()>
                                                <PrefixTree state space=sp_tree.clone() />
                                                {
                                                    let sp_t = sp_for_tag.clone();
                                                    move || {
                                                        let is_loading = state.loading_space_tags.get().contains(&sp_t);
                                                        let lower = sp_t.as_str().to_ascii_lowercase();
                                                        let tags: Vec<String> = state
                                                            .space_tags
                                                            .get()
                                                            .get(&sp_t)
                                                            .cloned()
                                                            .unwrap_or_default()
                                                            .into_iter()
                                                            .filter(|t| t.tag.to_ascii_lowercase() != lower)
                                                            .take(6)
                                                            .map(|t| t.tag)
                                                            .collect();
                                                        let has_prefixes = state
                                                            .prefixes
                                                            .with(|list| list.iter().any(|p| p.space == sp_t));
                                                        if tags.is_empty() && has_prefixes {
                                                            return ().into_any();
                                                        }
                                                        view! {
                                                            <div class="rail-space-children" role="group" aria-label="Topics">
                                                                {if is_loading && tags.is_empty() {
                                                                    view! { <div class="rail-child-empty">"Loading..."</div> }.into_any()
                                                                } else if tags.is_empty() {
                                                                    view! { <div class="rail-child-empty">"No prefixes or topics"</div> }.into_any()
                                                                } else {
                                                                    tags
                                                                        .into_iter()
                                                                        .map(|tag_name| {
                                                                            let sp_tag_click = sp_t.clone();
                                                                            let sp_tag_act = sp_t.clone();
                                                                            let t_click = tag_name.clone();
                                                                            let t_act = tag_name.clone();
                                                                            view! {
                                                                                <button
                                                                                    type="button"
                                                                                    class="rail-child-item"
                                                                                    class:rail-nav-item-active=move || {
                                                                                        let t = active_doc_tags();
                                                                                        active_space().as_ref() == Some(&sp_tag_act)
                                                                                            && t.len() == 1
                                                                                            && t[0] == t_act
                                                                                    }
                                                                                    on:click=move |_| state.navigate(ConsoleRoute::Documents {
                                                                                        space: Some(sp_tag_click.clone()),
                                                                                        prefix: None,
                                                                                        query: None,
                                                                                        tags: vec![t_click.clone()],
                                                                                        origin: None,
                                                                                        source_prefix: None,
                                                                                        sort: None,
                                                                                        expiring: false,
                                                                                        archived: false,
                                                                                    })
                                                                                >
                                                                                    <span class="rail-child-label">{format!("#{tag_name}")}</span>
                                                                                </button>
                                                                            }
                                                                        })
                                                                        .collect_view()
                                                                        .into_any()
                                                                }}
                                                            </div>
                                                        }
                                                        .into_any()
                                                    }
                                                }
                                            </Show>
                                        </div>
                                    }
                                }
                            />
                        }
                        .into_any(),
                    }}
                </div>

                <Show when=move || can_import.get()>
                    <div class="rail-group">
                        <div class="rail-group-label">"Connectors"</div>
                        <div class="rail-space-node">
                            <div
                                class="rail-space-row"
                                class:rail-nav-item-active=move || matches!(
                                    state.route.get(),
                                    ConsoleRoute::Feed { source: None, .. }
                                )
                            >
                                <button
                                    type="button"
                                    class="rail-space-chevron"
                                    class:rail-space-chevron-open=move || state.feed_expanded.get()
                                    aria-expanded=move || if state.feed_expanded.get() { "true" } else { "false" }
                                    aria-label=move || {
                                        if state.feed_expanded.get() {
                                            "Collapse connected sources"
                                        } else {
                                            "Expand connected sources"
                                        }
                                    }
                                    on:click=move |_| state.set_feed_expanded.update(|v| *v = !*v)
                                >
                                    <Icon name=IconName::Chevron size=IconSize::Sm />
                                </button>
                                <button
                                    type="button"
                                    class="rail-space-trigger"
                                    on:click=move |_| state.navigate(ConsoleRoute::Feed {
                                        source: None,
                                        status: FeedStatusFilter::New,
                                        query: None,
                                        link: None,
                                    })
                                >
                                    <span class="rail-nav-left">
                                        {move || if has_non_imap_source.get() {
                                            view! { <Icon name=IconName::Layers size=IconSize::Sm /> }.into_any()
                                        } else {
                                            view! { <Icon name=IconName::Mail size=IconSize::Sm /> }.into_any()
                                        }}
                                        <span class="rail-nav-label">"Feed"</span>
                                    </span>
                                </button>
                            </div>
                            <Show when=move || state.feed_expanded.get()>
                                <div class="rail-space-children" role="group" aria-label="Connected connectors">
                                    <For
                                        each=move || state.sources.get()
                                        key=|src| {
                                            (
                                                src.id,
                                                src.name.clone(),
                                                src.kind,
                                                src.last_error.is_some(),
                                            )
                                        }
                                        children=move |src| {
                                            let sid = src.id;
                                            let has_err = src.last_error.is_some();
                                            let is_pl = src.kind == SourceKindWire::Paperless;
                                            view! {
                                                <button
                                                    type="button"
                                                    class="rail-child-item"
                                                    class:rail-nav-item-active=move || matches!(
                                                        state.route.get(),
                                                        ConsoleRoute::Feed { source: Some(id), .. } if id == sid
                                                    )
                                                    on:click=move |_| state.navigate(ConsoleRoute::Feed {
                                                        source: Some(sid),
                                                        status: FeedStatusFilter::New,
                                                        query: None,
                                                        link: None,
                                                    })
                                                >
                                                    <span class="rail-child-left">
                                                        <Icon name=if is_pl { IconName::FileText } else { IconName::Mail } size=IconSize::Sm />
                                                        <span class="rail-child-label">{src.name}</span>
                                                    </span>
                                                    {has_err.then(|| view! {
                                                        <span class="status-dot status-dot-err" aria-label="Sync error"></span>
                                                    })}
                                                </button>
                                            }
                                        }
                                    />
                                </div>
                            </Show>
                        </div>
                    </div>
                </Show>

                <div class="rail-group rail-group-separated">
                    <div class="rail-group-label">"AI access"</div>
                    <a
                        href="/?tab=agents"
                        class="rail-nav-item"
                        class:rail-nav-item-active=move || matches!(
                            state.route.get(),
                            ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Agents, .. })
                        )
                        aria-current=move || matches!(
                            state.route.get(),
                            ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Agents, .. })
                        ).then_some("page")
                        title="Connected AI assistants, what they may do and what they ask for"
                        on:click=move |ev: web_sys::MouseEvent| {
                            if !consume_spa_click(&ev) {
                                return;
                            }
                            state.navigate(ConsoleRoute::Settings(SettingsRoute::agents(None)));
                        }
                    >
                        <span class="rail-nav-left">
                            <Icon name=IconName::Shield size=IconSize::Sm />
                            <span class="rail-nav-label">"Assistants"</span>
                        </span>
                        <Show when=move || state.open_question_count.get() != 0>
                            <span
                                class="rail-badge tabular"
                                aria-label=move || format!("{} open questions", state.open_question_count.get())
                            >
                                {move || state.open_question_count.get()}
                            </span>
                        </Show>
                    </a>
                </div>
            </nav>

            <div class="rail-footer">
                <button
                    type="button"
                    class="rail-account-trigger"
                    class:rail-nav-item-active=move || is_settings_rail.get()
                    aria-label=format!("Settings and account for {acc_label}")
                    title=format!("Settings \u{00B7} Signed in as {acc_label}")
                    on:click=move |_| {
                        if state.navigate_checked(ConsoleRoute::Settings(SettingsRoute::account()))
                            && state.is_mobile.get_untracked()
                        {
                            state.set_mobile_settings_root.set(true);
                        }
                    }
                >
                    <span class="rail-account-id">
                        <span class="rail-avatar" aria-hidden="true">{acc_initial}</span>
                        <span class="rail-account-name">{acc_label.clone()}</span>
                    </span>
                    <span class="rail-account-end">
                        <Show when=move || sources_enabled && has_source_errors.get()>
                            <span class="status-dot status-dot-err" aria-label="Source has sync error"></span>
                        </Show>
                        <span class="rail-account-gear" aria-hidden="true">
                            <Icon name=IconName::Settings size=IconSize::Sm />
                        </span>
                    </span>
                </button>
            </div>
        </aside>
    }
}

/// The prefixes of one space. What is below a prefix shows once this one is chosen.
#[component]
fn PrefixTree(state: AppState, space: SpaceName) -> impl IntoView {
    let known = use_context::<KnownPrefixes>();
    let space = StoredValue::new(space);
    let active = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Documents {
            space: Some(at),
            prefix,
            ..
        }
        | ConsoleRoute::Files {
            space: Some(at),
            prefix,
            ..
        } if at == space.get_value() => prefix,
        _ => None,
    });
    let nodes = Memo::new(move |_| {
        let open = active.get();
        known
            .map(|k| space.with_value(|s| k.tree(Some(s))))
            .unwrap_or_default()
            .into_iter()
            .filter(|node| {
                node.parent().is_none_or(|above| {
                    open.as_ref().is_some_and(|open| holds_prefix(&above, open))
                })
            })
            .collect::<Vec<_>>()
    });
    let open_node = move |node: &PrefixNode| {
        let (space, prefix) = (Some(space.get_value()), Some(node.prefix.clone()));
        let on_files = matches!(state.route.get_untracked(), ConsoleRoute::Files { .. });
        // Stay with files or documents, unless there are only others here.
        state.navigate(if node.documents == 0 || on_files && node.files > 0 {
            ConsoleRoute::files_in(space, prefix)
        } else {
            ConsoleRoute::documents_in(space, prefix)
        });
    };
    view! {
        <Show when=move || nodes.with(|n| !n.is_empty())>
            <div class="rail-space-children" role="group" aria-label="Prefixes">
                <For
                    each=move || nodes.get()
                    key=|node| (node.prefix.clone(), node.has_children, node.documents, node.files)
                    children=move |node| {
                        let node = StoredValue::new(node);
                        let PrefixNode { prefix, has_children, documents, files } = node.get_value();
                        let label = prefix.rsplit('/').next().unwrap_or_default().to_string();
                        let is_open = move || {
                            active.get().is_some_and(|open| node.with_value(|n| holds_prefix(&n.prefix, &open)))
                        };
                        let is_active = move || {
                            active.get().is_some_and(|open| node.with_value(|n| same_prefix(&n.prefix, &open)))
                        };
                        view! {
                            <button
                                type="button"
                                class="rail-child-item rail-prefix-item"
                                class:rail-nav-item-active=is_active
                                style=("--depth", prefix.matches('/').count().to_string())
                                title=format!("{prefix}: documents {documents}, files {files}")
                                aria-current=move || is_active().then_some("page")
                                aria-expanded=move || {
                                    has_children.then(|| if is_open() { "true" } else { "false" })
                                }
                                on:click=move |_| node.with_value(open_node)
                            >
                                <span class="rail-child-left">
                                    <span
                                        class="rail-prefix-chevron"
                                        class:rail-space-chevron-open=is_open
                                        aria-hidden="true"
                                    >
                                        {has_children.then(|| view! {
                                            <Icon name=IconName::Chevron size=IconSize::Sm />
                                        })}
                                    </span>
                                    <span class="rail-child-label">{label}</span>
                                </span>
                            </button>
                        }
                    }
                />
            </div>
        </Show>
    }
}

#[component]
pub(super) fn SettingsRail(
    state: AppState,
    sources_enabled: bool,
    has_source_errors: Signal<bool>,
    on_logout: Callback<()>,
) -> impl IntoView {
    view! {
        <aside class="app-rail settings-rail" aria-label="Settings navigation">
            <div class="rail-brand-bar">
                <button
                    type="button"
                    class="rail-brand-trigger settings-rail-back"
                    on:click=move |_| {
                        let back = state.settings_return_route.get_value();
                        state.navigate(if back.is_settings_rail_route() {
                            ConsoleRoute::documents_all()
                        } else {
                            back
                        });
                    }
                >
                    <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                    <span>"Back"</span>
                </button>
            </div>

            <nav class="rail-nav-scroll" aria-label="Settings sections">
                <div class="rail-group">
                    <div class="rail-group-label">"Settings"</div>
                    <button
                        type="button"
                        class="rail-nav-item"
                        class:rail-nav-item-active=move || matches!(
                            state.route.get(),
                            ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Account, .. })
                        )
                        on:click=move |_| state.navigate(ConsoleRoute::Settings(SettingsRoute::account()))
                    >
                        <span class="rail-nav-left">
                            <Icon name=IconName::User size=IconSize::Sm />
                            <span class="rail-nav-label">"Account"</span>
                        </span>
                    </button>
                    {sources_enabled.then(|| view! {
                        <button
                            type="button"
                            class="rail-nav-item"
                            class:rail-nav-item-active=move || matches!(
                                state.route.get(),
                                ConsoleRoute::Settings(SettingsRoute { tab: SettingsTab::Sources, .. })
                            )
                            on:click=move |_| state.navigate(ConsoleRoute::Settings(SettingsRoute::sources(None)))
                        >
                            <span class="rail-nav-left">
                                <Icon name=IconName::Mail size=IconSize::Sm />
                                <span class="rail-nav-label">"Connectors"</span>
                            </span>
                            <Show when=move || has_source_errors.get()>
                                <span class="status-dot status-dot-err" aria-label="Connector has sync error"></span>
                            </Show>
                        </button>
                    })}
                    <button
                        type="button"
                        class="rail-nav-item"
                        class:rail-nav-item-active=move || matches!(state.route.get(), ConsoleRoute::Circles { .. })
                        on:click=move |_| state.navigate(ConsoleRoute::Circles { circle: None })
                    >
                        <span class="rail-nav-left">
                            <Icon name=IconName::Users size=IconSize::Sm />
                            <span class="rail-nav-label">"Circles"</span>
                        </span>
                    </button>
                </div>
            </nav>

            <div class="rail-footer settings-rail-footer">
                <button
                    type="button"
                    class="rail-nav-item"
                    title="Keyboard shortcuts (?)"
                    on:click=move |_| state.open_shortcuts_checked()
                >
                    <span class="rail-nav-left">
                        <Icon name=IconName::Help size=IconSize::Sm />
                        <span class="rail-nav-label">"Shortcuts"</span>
                    </span>
                </button>
                <button
                    type="button"
                    class="rail-nav-item"
                    disabled=move || state.signing_out.get()
                    on:click=move |_| on_logout.run(())
                >
                    <span class="rail-nav-left">
                        <Icon name=IconName::Logout size=IconSize::Sm />
                        <span class="rail-nav-label">
                            {move || if state.signing_out.get() { "Signing out..." } else { "Sign out" }}
                        </span>
                    </span>
                </button>
            </div>
        </aside>
    }
}

pub(super) fn make_rail_logout_callback(
    state: AppState,
    api: ConsoleApi,
    on_signed_out: Callback<Option<String>>,
) -> Callback<()> {
    Callback::new(move |()| {
        if state.signing_out.get_untracked() {
            return;
        }
        state.set_signing_out.set(true);
        let client = api.clone();
        spawn_local(async move {
            let res = client.logout().await;
            let _ = state.set_signing_out.try_set(false);
            match res {
                Ok(resp) => {
                    if resp.logout_url.is_none() {
                        state.show_flash(FlashKind::Ok, "Signed out.".to_string());
                    }
                    let _ = on_signed_out.try_run(resp.logout_url);
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        state.handle_auth_error(err);
                    } else {
                        state.show_flash(FlashKind::Err, err.message);
                    }
                }
            }
        });
    })
}
