use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{CircleName, SpaceName, Username};
use myctx_ui::AliveGuard;
use myctx_wire::circles::{
    AclRole, AddDocumentMemberRequest, CircleAccess, LinkDocumentCircleRequest,
    MoveDocumentSpaceRequest, OptionalReasonRequest, SetCircleAccessRequest, SetRoleRequest,
};
use myctx_wire::content::ContentDocumentDetailResponse;
use wasm_bindgen::JsCast;

#[component]
pub fn AccessPanel(
    api: ConsoleApi,
    doc: Signal<ContentDocumentDetailResponse>,
    allowed_spaces: Signal<Vec<String>>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);
    let (target_space, set_target_space) = signal(String::new());
    let (member_name, set_member_name) = signal(String::new());
    let (member_role, set_member_role) = signal("read".to_string());
    let (circle_name, set_circle_name) = signal(String::new());
    let (circle_access, set_circle_access) = signal("read".to_string());
    let (confirm_secret, set_confirm_secret) = signal(false);
    let (busy, set_busy) = signal(false);

    let is_owner = move || doc.get().my_access == "owner";
    let has_secret = move || doc.get().has_secret;

    let move_space = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let sp = match SpaceName::try_new(target_space.get()) {
            Ok(sp) => sp,
            Err(err) => {
                let _ = on_flash.try_run(err.to_string());
                return;
            }
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_now = doc.get_untracked();
        let req = MoveDocumentSpaceRequest {
            space: sp,
            confirm_share_secret: confirm_secret.get_untracked().then_some(true),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.move_document_space(doc_now.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(_) => {
                    let _ = set_confirm_secret.try_set(false);
                    let _ = on_flash.try_run("Moved document to new space.".to_string());
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.requires_secret_share_confirm() {
                        let _ = on_flash.try_run(
                            "Document contains a secret: check 'Confirm sharing secret' and retry."
                                .to_string(),
                        );
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    let add_member = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let member = match Username::parse_normalized(&member_name.get()) {
            Ok(m) => m,
            Err(err) => {
                let _ = on_flash.try_run(err.to_string());
                return;
            }
        };
        let Some(role) = AclRole::parse_case_insensitive(&member_role.get()) else {
            let _ = on_flash.try_run("Invalid member role.".to_string());
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_now = doc.get_untracked();
        let req = AddDocumentMemberRequest {
            member,
            role,
            confirm_share_secret: confirm_secret.get_untracked().then_some(true),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.add_document_member(doc_now.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(_) => {
                    let _ = set_member_name.try_set(String::new());
                    let _ = set_confirm_secret.try_set(false);
                    let _ = on_flash.try_run("Member added.".to_string());
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.requires_secret_share_confirm() {
                        let _ = on_flash.try_run(
                            "Document contains a secret: check 'Confirm sharing secret' and retry."
                                .to_string(),
                        );
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    let link_circle = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let circle = match CircleName::try_new(circle_name.get()) {
            Ok(c) => c,
            Err(err) => {
                let _ = on_flash.try_run(err.to_string());
                return;
            }
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some(access) = CircleAccess::parse_case_insensitive(&circle_access.get()) else {
            let _ = on_flash.try_run("Invalid circle access level selected.".to_string());
            return;
        };
        let doc_now = doc.get_untracked();
        let req = LinkDocumentCircleRequest {
            circle,
            access: Some(access),
            confirm_share_secret: confirm_secret.get_untracked().then_some(true),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.link_document_circle(doc_now.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(_) => {
                    let _ = set_circle_name.try_set(String::new());
                    let _ = set_confirm_secret.try_set(false);
                    let _ = on_flash.try_run("Circle linked.".to_string());
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.requires_secret_share_confirm() {
                        let _ = on_flash.try_run(
                            "Document contains a secret: check 'Confirm sharing secret' and retry."
                                .to_string(),
                        );
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy.try_set(false);
        });
    };

    view! {
        <div class="panel-box">
            <h3 class="u-mt-0">"Access & Sharing"</h3>
            <p class="muted u-mt-0">
                {move || {
                    let d = doc.get();
                    format!("Space: {} - Your access: {}", d.space, d.my_access)
                }}
            </p>

            <Show when=move || is_owner() && has_secret()>
                <div class="banner banner-warn">
                    <label class="checkbox-label">
                        <input
                            type="checkbox"
                            prop:checked=move || confirm_secret.get()
                            on:change=move |ev| {
                                if let Some(target) = ev.target()
                                    && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                {
                                    set_confirm_secret.set(input.checked());
                                }
                            }
                        />
                        <span>"Confirm sharing secret when moving space or adding members/circles"</span>
                    </label>
                </div>
            </Show>

            <Show when=is_owner>
                <form on:submit=move_space class="inline-form">
                    <select
                        class="text-input"
                        on:change=move |ev| set_target_space.set(event_target_value(&ev))
                    >
                        <option value="">"Move to space..."</option>
                        {move || allowed_spaces.get().into_iter().map(|sp| {
                            let val = sp.clone();
                            view! {
                                <option value=val>{sp}</option>
                            }
                        }).collect_view()}
                    </select>
                    <button type="submit" class="btn btn-sm" disabled=move || busy.get()>
                        "Move space"
                    </button>
                </form>
            </Show>

            <section aria-label="People with access">
                <h4 class="u-my-14-8">"Members"</h4>
                <Show when=is_owner>
                    <form on:submit=add_member class="inline-form">
                        <input
                            type="text"
                            placeholder="Username..."
                            class="text-input"
                            prop:value=move || member_name.get()
                            on:input=move |ev| set_member_name.set(event_target_value(&ev))
                        />
                        <select
                            class="text-input"
                            prop:value=move || member_role.get()
                            on:change=move |ev| set_member_role.set(event_target_value(&ev))
                        >
                            <option value="read">"read"</option>
                            <option value="write">"write"</option>
                            <option value="owner">"owner"</option>
                        </select>
                        <button type="submit" class="btn btn-primary btn-sm" disabled=move || busy.get()>
                            "Add"
                        </button>
                    </form>
                </Show>

            <div class="table-card u-mb-14">
                <table>
                    <thead>
                        <tr>
                            <th>"Member"</th>
                            <th>"Role"</th>
                            <th>"From version"</th>
                            <th></th>
                        </tr>
                    </thead>
                    <tbody>
                        {move || {
                            let d = doc.get();
                            let doc_id = d.id;
                            let owner = d.my_access == "owner";
                            d.members.into_iter().map(|m| {
                                let name_role = m.member.clone();
                                let name_rm = m.member.clone();
                                let cur_role = m.role.clone();
                                view! {
                                    <tr>
                                        <td><strong>{m.member}</strong></td>
                                        <td>
                                            {if owner {
                                                let prev_role = cur_role.clone();
                                                let role_label = format!("Access role for {name_role}");
                                                view! {
                                                    <select
                                                        class="text-input"
                                                        aria-label=role_label
                                                        prop:value=cur_role
                                                        on:change=move |ev| {
                                                            let select_el = ev
                                                                .target()
                                                                .and_then(|t| t.dyn_into::<web_sys::HtmlSelectElement>().ok());
                                                            let Some(client) = api_store.try_get_value() else {
                                                                return;
                                                            };
                                                            let Some(alive_tok) = alive.token() else {
                                                                return;
                                                            };
                                                            let Some(new_role) = AclRole::parse_case_insensitive(&event_target_value(&ev)) else {
                                                                return;
                                                            };
                                                            let Ok(member) = Username::parse_normalized(&name_role) else {
                                                                return;
                                                            };
                                                            let revert_to = prev_role.clone();
                                                            spawn_local(async move {
                                                                let res = client.set_document_member_role(
                                                                    doc_id,
                                                                    &member,
                                                                    &SetRoleRequest { role: new_role, reason: None },
                                                                ).await;
                                                                if !alive_tok.load(Ordering::Acquire) {
                                                                    return;
                                                                }
                                                                match res {
                                                                    Ok(_) => {
                                                                        let _ = on_flash.try_run("Updated member role.".to_string());
                                                                        let _ = on_reload_doc.try_run(());
                                                                    }
                                                                    Err(err) => {
                                                                        if let Some(el) = select_el {
                                                                            el.set_value(&revert_to);
                                                                        }
                                                                        if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                            let _ = on_auth_err.try_run(err);
                                                                        } else {
                                                                            let _ = on_flash.try_run(err.message);
                                                                        }
                                                                    }
                                                                }
                                                            });
                                                        }
                                                    >
                                                        <option value="read">"read"</option>
                                                        <option value="write">"write"</option>
                                                        <option value="owner">"owner"</option>
                                                    </select>
                                                }.into_any()
                                            } else {
                                                view! { <span class="badge">{cur_role}</span> }.into_any()
                                            }}
                                        </td>
                                        <td class="mono muted">{format!("v{}", m.from_version)}</td>
                                        <td>
                                            {owner.then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| {
                                                        let Some(client) = api_store.try_get_value() else {
                                                            return;
                                                        };
                                                        let Some(alive_tok) = alive.token() else {
                                                            return;
                                                        };
                                                        let Ok(member) = Username::parse_normalized(&name_rm) else {
                                                            return;
                                                        };
                                                        spawn_local(async move {
                                                            let res = client.remove_document_member(
                                                                doc_id,
                                                                &member,
                                                                &OptionalReasonRequest::default(),
                                                            ).await;
                                                            if !alive_tok.load(Ordering::Acquire) {
                                                                return;
                                                            }
                                                            match res {
                                                                Ok(_) => {
                                                                    let _ = on_flash.try_run("Removed member.".to_string());
                                                                    let _ = on_reload_doc.try_run(());
                                                                }
                                                                Err(err) => {
                                                                    if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                        let _ = on_auth_err.try_run(err);
                                                                    } else {
                                                                        let _ = on_flash.try_run(err.message);
                                                                    }
                                                                }
                                                            }
                                                        });
                                                    }
                                                >
                                                    "Remove"
                                                </button>
                                            })}
                                        </td>
                                    </tr>
                                }
                            }).collect_view()
                        }}
                    </tbody>
                </table>
            </div>
            </section>

            <h4 class="u-my-14-8">"Linked circles"</h4>
            <Show when=is_owner>
                <form on:submit=link_circle class="inline-form">
                    <input
                        type="text"
                        placeholder="Circle name (e.g. family)"
                        class="text-input"
                        prop:value=move || circle_name.get()
                        on:input=move |ev| set_circle_name.set(event_target_value(&ev))
                    />
                    <select
                        class="text-input"
                        prop:value=move || circle_access.get()
                        on:change=move |ev| set_circle_access.set(event_target_value(&ev))
                    >
                        <option value="read">"read"</option>
                        <option value="write">"write"</option>
                    </select>
                    <button type="submit" class="btn btn-primary btn-sm" disabled=move || busy.get()>
                        "Link circle"
                    </button>
                </form>
            </Show>

            <div class="table-card">
                <table>
                    <thead>
                        <tr>
                            <th>"Circle"</th>
                            <th>"Access"</th>
                            <th>"From version"</th>
                            <th></th>
                        </tr>
                    </thead>
                    <tbody>
                        {move || {
                            let d = doc.get();
                            let doc_id = d.id;
                            let owner = d.my_access == "owner";
                            d.circles.into_iter().map(|c| {
                                let cname_acc = c.circle.clone();
                                let cname_rm = c.circle.clone();
                                let cur_acc = c.access.clone();
                                view! {
                                    <tr>
                                        <td><strong>{c.circle}</strong></td>
                                        <td>
                                            {if owner {
                                                let prev_acc = cur_acc.clone();
                                                view! {
                                                    <select
                                                        class="text-input"
                                                        prop:value=cur_acc
                                                        on:change=move |ev| {
                                                            let select_el = ev
                                                                .target()
                                                                .and_then(|t| t.dyn_into::<web_sys::HtmlSelectElement>().ok());
                                                            let Some(client) = api_store.try_get_value() else {
                                                                return;
                                                            };
                                                            let Some(alive_tok) = alive.token() else {
                                                                return;
                                                            };
                                                            let Some(new_acc) = CircleAccess::parse_case_insensitive(&event_target_value(&ev)) else {
                                                                return;
                                                            };
                                                            let Ok(circle) = CircleName::try_new(&cname_acc) else {
                                                                return;
                                                            };
                                                            let revert_to = prev_acc.clone();
                                                            spawn_local(async move {
                                                                let res = client.set_document_circle_access(
                                                                    doc_id,
                                                                    &circle,
                                                                    &SetCircleAccessRequest { access: new_acc, reason: None },
                                                                ).await;
                                                                if !alive_tok.load(Ordering::Acquire) {
                                                                    return;
                                                                }
                                                                match res {
                                                                    Ok(_) => {
                                                                        let _ = on_flash.try_run("Updated circle access.".to_string());
                                                                        let _ = on_reload_doc.try_run(());
                                                                    }
                                                                    Err(err) => {
                                                                        if let Some(el) = select_el {
                                                                            el.set_value(&revert_to);
                                                                        }
                                                                        if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                            let _ = on_auth_err.try_run(err);
                                                                        } else {
                                                                            let _ = on_flash.try_run(err.message);
                                                                        }
                                                                    }
                                                                }
                                                            });
                                                        }
                                                    >
                                                        <option value="read">"read"</option>
                                                        <option value="write">"write"</option>
                                                    </select>
                                                }.into_any()
                                            } else {
                                                view! { <span class="badge">{cur_acc}</span> }.into_any()
                                            }}
                                        </td>
                                        <td class="mono muted">{format!("v{}", c.from_version)}</td>
                                        <td>
                                            {owner.then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| {
                                                        let Some(client) = api_store.try_get_value() else {
                                                            return;
                                                        };
                                                        let Some(alive_tok) = alive.token() else {
                                                            return;
                                                        };
                                                        let Ok(circle) = CircleName::try_new(&cname_rm) else {
                                                            return;
                                                        };
                                                        spawn_local(async move {
                                                            let res = client.unlink_document_circle(
                                                                doc_id,
                                                                &circle,
                                                                &OptionalReasonRequest::default(),
                                                            ).await;
                                                            if !alive_tok.load(Ordering::Acquire) {
                                                                return;
                                                            }
                                                            match res {
                                                                Ok(_) => {
                                                                    let _ = on_flash.try_run("Unlinked circle.".to_string());
                                                                    let _ = on_reload_doc.try_run(());
                                                                }
                                                                Err(err) => {
                                                                    if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                        let _ = on_auth_err.try_run(err);
                                                                    } else {
                                                                        let _ = on_flash.try_run(err.message);
                                                                    }
                                                                }
                                                            }
                                                        });
                                                    }
                                                >
                                                    "Unlink"
                                                </button>
                                            })}
                                        </td>
                                    </tr>
                                }
                            }).collect_view()
                        }}
                    </tbody>
                </table>
            </div>
        </div>
    }
}
