use leptos::prelude::*;

use super::state::AppState;
use crate::api::{ApiClientError, UPDATED, was_updated};
use crate::routes::{
    FlashKind, build_login_href_for_provider, build_login_href_with_draft, build_return_to,
    build_safe_reauth_href, is_auth_redirect_error,
};
use crate::ui::{FlashError, Icon, IconName, IconSize, LoadingBox, report_browser_error};

#[component]
pub(super) fn FlashBanner(state: AppState) -> impl IntoView {
    view! {
        {move || state.flash.get().map(|f| {
            let is_err = f.kind == FlashKind::Err;
            view! {
                <div
                    class=if is_err { "flash flash-err" } else { "flash" }
                    role=if is_err { "alert" } else { "status" }
                >
                    <span class="flash-content">
                        <span
                            class=if is_err { "status-dot status-dot-err" } else { "status-dot status-dot-ok" }
                            aria-hidden="true"
                        ></span>
                        <span>{f.text}</span>
                    </span>
                    <button
                        type="button"
                        class="flash-dismiss"
                        aria-label="Dismiss message"
                        on:click=move |_| state.dismiss_flash()
                    >
                        <Icon name=IconName::Close size=IconSize::Sm />
                    </button>
                </div>
            }
        })}
    }
}

/// The page never reloads by itself, because a person may have unsaved text or a running upload.
#[component]
pub(super) fn UpdateNotice() -> impl IntoView {
    let reload = |_| {
        let reloaded = web_sys::window().map(|window| window.location().reload());
        report_browser_error(reloaded.unwrap_or(Ok(())), "reload the page");
    };
    view! {
        <Show when=was_updated>
            <div class="flash-inset">
                <div class="flash" role="status">
                    <span>{UPDATED}</span>
                    <button type="button" class="btn btn-sm" on:click=reload>"Reload"</button>
                </div>
            </div>
        </Show>
    }
}

#[component]
pub(super) fn AuthLoadingShell() -> impl IntoView {
    view! {
        <div class="auth-shell">
            <LoadingBox message="Loading..." />
        </div>
    }
}

#[component]
pub(super) fn AuthErrorShell(state: AppState, err: ApiClientError) -> impl IntoView {
    let is_auth_err = is_auth_redirect_error(&err);
    let cur_route = state.route.get();
    let draft_tok = state.pending_draft_token.get();
    let return_to = build_return_to(&cur_route, draft_tok.as_deref());
    let fallback_login = build_login_href_with_draft(&cur_route, draft_tok.as_deref());
    let safe_reauth = build_safe_reauth_href(err.reauth_url.as_deref(), &return_to);
    let action_label = if safe_reauth.is_some() {
        "Re-verify sign-in"
    } else {
        "Sign in"
    };
    let login_href = safe_reauth.unwrap_or(fallback_login);
    let heading = if is_auth_err {
        "Sign in required"
    } else {
        "Unable to connect"
    };

    view! {
        <div class="auth-shell">
            <div class="auth-panel">
                <div class="auth-brand">
                    <Icon name=IconName::Brand size=IconSize::Brand />
                    <span class="brand-name">"myctx"</span>
                </div>
                <section class="auth-card">
                    <h1>{heading}</h1>
                    <UpdateNotice />
                    <FlashBanner state=state />
                    // The notice already says it, with a button.
                    {(err.message != UPDATED).then(|| view! { <FlashError message=err.message /> })}
                    {if is_auth_err {
                        view! {
                            <a class="btn btn-primary btn-block" href=login_href>
                                <Icon name=IconName::External size=IconSize::Sm />
                                <span>{action_label}</span>
                            </a>
                        }
                        .into_any()
                    } else {
                        view! {
                            <button
                                type="button"
                                class="btn btn-primary btn-block"
                                on:click=move |_| state.load_session()
                            >
                                <Icon name=IconName::Refresh size=IconSize::Sm />
                                <span>"Retry"</span>
                            </button>
                        }
                        .into_any()
                    }}
                </section>
            </div>
        </div>
    }
}

#[component]
pub(super) fn SignedOutShell(state: AppState, fallback_name: String) -> impl IntoView {
    view! {
        <div class="auth-shell">
            <div class="auth-panel">
                <div class="auth-brand">
                    <Icon name=IconName::Brand size=IconSize::Brand />
                    <span class="brand-name">"myctx"</span>
                </div>
                <section class="auth-card">
                    <h1>"Sign in"</h1>
                    <FlashBanner state=state />
                    {move || {
                        let providers = state.auth_providers.get();
                        let cur_route = state.route.get();
                        let draft_tok = state.pending_draft_token.get();
                        if providers.len() > 1 {
                            view! {
                                <div class="auth-provider-list">
                                    {providers
                                        .into_iter()
                                        .enumerate()
                                        .map(|(idx, prov)| {
                                            let href = build_login_href_for_provider(
                                                &prov.id,
                                                &cur_route,
                                                draft_tok.as_deref(),
                                            );
                                            let label = if prov.display_name.trim().is_empty() {
                                                prov.id.to_string()
                                            } else {
                                                prov.display_name
                                            };
                                            let cls = if idx == 0 {
                                                "btn btn-primary btn-block"
                                            } else {
                                                "btn btn-block"
                                            };
                                            view! {
                                                <a class=cls href=href>
                                                    <Icon name=IconName::External size=IconSize::Sm />
                                                    <span>{format!("Continue to {label}")}</span>
                                                </a>
                                            }
                                        })
                                        .collect_view()}
                                </div>
                            }
                            .into_any()
                        } else {
                            let href = if let Some(only) = providers.first() {
                                build_login_href_for_provider(
                                    &only.id,
                                    &cur_route,
                                    draft_tok.as_deref(),
                                )
                            } else {
                                build_login_href_with_draft(&cur_route, draft_tok.as_deref())
                            };
                            let label = providers
                                .first()
                                .map(|p| {
                                    if p.display_name.trim().is_empty() {
                                        p.id.to_string()
                                    } else {
                                        p.display_name.clone()
                                    }
                                })
                                .unwrap_or_else(|| fallback_name.clone());
                            let btn_text = if label.trim().is_empty() {
                                "Continue".to_string()
                            } else {
                                format!("Continue to {label}")
                            };
                            view! {
                                <a class="btn btn-primary btn-block" href=href>
                                    <Icon name=IconName::External size=IconSize::Sm />
                                    <span>{btn_text}</span>
                                </a>
                            }
                            .into_any()
                        }
                    }}
                </section>
            </div>
        </div>
    }
}
