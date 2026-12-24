use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{CircleName, SpaceName, Username};
use myctx_ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal, Icon, IconName, IconSize};
use myctx_wire::circles::{
    AclRole, AddDocumentMemberRequest, CircleAccess, CircleView, LinkDocumentCircleRequest,
    MoveDocumentSpaceRequest, OptionalReasonRequest, SetCircleAccessRequest, SetRoleRequest,
};
use myctx_wire::content::ContentDocumentDetailResponse;
use wasm_bindgen::JsCast;

fn role_rank(role: &str) -> u8 {
    match role {
        "owner" => 3,
        "write" => 2,
        "read" => 1,
        _ => 0,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EffectivePerson {
    username: String,
    effective_role: String,
    direct_role: Option<String>,
    direct_from_version: Option<i32>,
    via_circles: Vec<(String, String)>,
}

fn merge_effective_people(
    doc: &ContentDocumentDetailResponse,
    all_circles: &[CircleView],
) -> Vec<EffectivePerson> {
    let mut map: BTreeMap<String, EffectivePerson> = BTreeMap::new();
    for m in &doc.members {
        map.insert(
            m.member.clone(),
            EffectivePerson {
                username: m.member.clone(),
                effective_role: m.role.clone(),
                direct_role: Some(m.role.clone()),
                direct_from_version: Some(m.from_version),
                via_circles: Vec::new(),
            },
        );
    }

    for linked in &doc.circles {
        let Some(circle_info) = all_circles.iter().find(|c| c.name == linked.circle) else {
            continue;
        };
        let circle_cap = if linked.access == "write" {
            "write"
        } else {
            "read"
        };
        for cm in &circle_info.members {
            let inherited = if cm.role == "read" {
                "read"
            } else {
                circle_cap
            };
            let entry = map
                .entry(cm.member.clone())
                .or_insert_with(|| EffectivePerson {
                    username: cm.member.clone(),
                    effective_role: inherited.to_string(),
                    direct_role: None,
                    direct_from_version: None,
                    via_circles: Vec::new(),
                });
            if role_rank(inherited) > role_rank(&entry.effective_role) {
                entry.effective_role = inherited.to_string();
            }
            entry
                .via_circles
                .push((linked.circle.clone(), inherited.to_string()));
        }
    }

    let mut out: Vec<EffectivePerson> = map.into_values().collect();
    out.sort_by(|a, b| {
        role_rank(&b.effective_role)
            .cmp(&role_rank(&a.effective_role))
            .then_with(|| a.username.cmp(&b.username))
    });
    out
}

#[derive(Debug, Clone)]
enum PendingAccessAction {
    PromoteOrDemoteMember {
        member: String,
        new_role: AclRole,
        is_self_step_down: bool,
    },
    RemoveMember {
        member: String,
        is_self: bool,
    },
    UnlinkCircle {
        circle: String,
    },
}

#[component]
pub fn AccessPanel(
    api: ConsoleApi,
    doc: Signal<ContentDocumentDetailResponse>,
    current_username: String,
    allowed_spaces: Signal<Vec<String>>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);
    let current_user_store = StoredValue::new(current_username);

    let (known_users, set_known_users) = signal(Vec::<String>::new());
    let (all_circles, set_all_circles) = signal(Vec::<CircleView>::new());
    let (target_space, set_target_space) = signal(String::new());
    let (member_name, set_member_name) = signal(String::new());
    let (member_custom_mode, set_member_custom_mode) = signal(false);
    let (member_role, set_member_role) = signal("read".to_string());
    let (circle_name, set_circle_name) = signal(String::new());
    let (circle_access, set_circle_access) = signal("read".to_string());
    let (confirm_secret, set_confirm_secret) = signal(false);
    let (busy, set_busy) = signal(false);
    let (busy_row, set_busy_row) = signal(Option::<String>::None);
    let (pending_action, set_pending_action) = signal(Option::<PendingAccessAction>::None);

    // Load known_users and active circles (with member lists for circle-inherited people view).
    Effect::new(move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        spawn_local(async move {
            match client.circles(false).await {
                Ok(resp) if alive_tok.load(Ordering::Acquire) => {
                    let _ = set_known_users.try_set(resp.known_users);
                    let _ = set_all_circles.try_set(resp.circles);
                }
                Ok(_) => {}
                Err(_) => {
                    let _ = on_flash.try_run(
                        "Could not load circles. People with access through circles may be missing."
                            .to_string(),
                    );
                }
            }
        });
    });

    // Keep target_space pre-selected to the first alternative allowed space when available.
    Effect::new(move || {
        let cur_sp = doc.get().space;
        let spaces = allowed_spaces.get();
        let cur_sel = target_space.get_untracked();
        if cur_sel.is_empty() || cur_sel == cur_sp {
            if let Some(first_other) = spaces.into_iter().find(|s| s != &cur_sp) {
                set_target_space.set(first_other);
            } else {
                set_target_space.set(String::new());
            }
        }
    });

    let is_archived = Memo::new(move |_| doc.get().archived_at.is_some());
    let is_owner = Memo::new(move |_| doc.get().my_access == "owner");
    let can_manage = Memo::new(move |_| is_owner.get() && !is_archived.get());
    let has_secret = Memo::new(move |_| doc.get().has_secret);
    let owner_count = Memo::new(move |_| {
        doc.get()
            .members
            .iter()
            .filter(|m| m.role == "owner")
            .count()
    });

    let merged_people = Memo::new(move |_| merge_effective_people(&doc.get(), &all_circles.get()));

    let available_users = Memo::new(move |_| {
        let direct: Vec<String> = doc.get().members.into_iter().map(|m| m.member).collect();
        known_users
            .get()
            .into_iter()
            .filter(|u| !direct.iter().any(|d| d.eq_ignore_ascii_case(u)))
            .collect::<Vec<_>>()
    });

    let available_circles = Memo::new(move |_| {
        let linked: Vec<String> = doc.get().circles.into_iter().map(|c| c.circle).collect();
        all_circles
            .get()
            .into_iter()
            .filter(|c| c.archived_at.is_none() && !linked.iter().any(|l| l == &c.name))
            .map(|c| c.name)
            .collect::<Vec<_>>()
    });

    let move_space = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !can_manage.get_untracked() {
            return;
        }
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
        if sp.as_str() == doc_now.space {
            let _ = on_flash.try_run("Document is already in that space.".to_string());
            return;
        }
        let req = MoveDocumentSpaceRequest {
            space: sp,
            confirm_share_secret: confirm_secret.get_untracked().then_some(true),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.move_document_space(doc_now.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                myctx_ui::report_browser_error(res, "change document access");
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
        if !can_manage.get_untracked() {
            return;
        }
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
                myctx_ui::report_browser_error(res, "change document access");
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
        if !can_manage.get_untracked() {
            return;
        }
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
                myctx_ui::report_browser_error(res, "change document access");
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

    let execute_role_change = move |member_raw: String, new_role: AclRole| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Ok(member) = Username::parse_normalized(&member_raw) else {
            return;
        };
        let doc_id = doc.get_untracked().id;
        set_busy_row.set(Some(format!("member:{member_raw}")));
        spawn_local(async move {
            let res = client
                .set_document_member_role(
                    doc_id,
                    &member,
                    &SetRoleRequest {
                        role: new_role,
                        reason: None,
                    },
                )
                .await;
            if !alive_tok.load(Ordering::Acquire) {
                myctx_ui::report_browser_error(res, "change document access");
                return;
            }
            let _ = set_busy_row.try_set(None);
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run("Updated member role.".to_string());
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
    };

    let confirm_pending_action = Callback::new(move |()| {
        let Some(action) = pending_action.get_untracked() else {
            return;
        };
        set_pending_action.set(None);
        match action {
            PendingAccessAction::PromoteOrDemoteMember {
                member, new_role, ..
            } => {
                execute_role_change(member, new_role);
            }
            PendingAccessAction::RemoveMember { member, is_self } => {
                let Some(client) = api_store.try_get_value() else {
                    return;
                };
                let Some(alive_tok) = alive.token() else {
                    return;
                };
                let Ok(uname) = Username::parse_normalized(&member) else {
                    return;
                };
                let doc_id = doc.get_untracked().id;
                set_busy_row.set(Some(format!("member:{member}")));
                spawn_local(async move {
                    let res = client
                        .remove_document_member(doc_id, &uname, &OptionalReasonRequest::default())
                        .await;
                    if !alive_tok.load(Ordering::Acquire) {
                        myctx_ui::report_browser_error(res, "change document access");
                        return;
                    }
                    let _ = set_busy_row.try_set(None);
                    match res {
                        Ok(_) => {
                            let _ = on_flash.try_run(if is_self {
                                "Left document.".to_string()
                            } else {
                                "Removed member.".to_string()
                            });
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
            PendingAccessAction::UnlinkCircle { circle } => {
                let Some(client) = api_store.try_get_value() else {
                    return;
                };
                let Some(alive_tok) = alive.token() else {
                    return;
                };
                let Ok(cname) = CircleName::try_new(&circle) else {
                    return;
                };
                let doc_id = doc.get_untracked().id;
                set_busy_row.set(Some(format!("circle:{circle}")));
                spawn_local(async move {
                    let res = client
                        .unlink_document_circle(doc_id, &cname, &OptionalReasonRequest::default())
                        .await;
                    if !alive_tok.load(Ordering::Acquire) {
                        myctx_ui::report_browser_error(res, "change document access");
                        return;
                    }
                    let _ = set_busy_row.try_set(None);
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
        }
    });

    let confirm_modal_spec = Signal::derive(move || {
        pending_action.get().map(|act| match act {
            PendingAccessAction::PromoteOrDemoteMember {
                member,
                new_role,
                is_self_step_down,
            } => {
                if is_self_step_down {
                    ConfirmDialogSpec {
                        title: "Step down as owner?".to_string(),
                        body: format!(
                            "Change your own role to \"{}\"? You will no longer be able to manage sharing or archive this document.",
                            new_role.as_str()
                        ),
                        confirm_label: "Step down".to_string(),
                        danger: true,
                    }
                } else {
                    ConfirmDialogSpec {
                        title: format!("Make {member} an owner?"),
                        body: format!(
                            "Owners have full control to share, move, archive, and manage secrets on this document. Promote {member} to owner?"
                        ),
                        confirm_label: "Make owner".to_string(),
                        danger: true,
                    }
                }
            }
            PendingAccessAction::RemoveMember { member, is_self } => ConfirmDialogSpec {
                title: if is_self {
                    "Leave this document?".to_string()
                } else {
                    format!("Remove {member}?")
                },
                body: if is_self {
                    "You will lose direct access to this document unless you remain in a linked circle.".to_string()
                } else {
                    format!("Revoke {member}'s direct access to this document?")
                },
                confirm_label: if is_self {
                    "Leave".to_string()
                } else {
                    "Remove".to_string()
                },
                danger: true,
            },
            PendingAccessAction::UnlinkCircle { circle } => ConfirmDialogSpec {
                title: format!("Unlink circle \"{circle}\"?"),
                body: format!(
                    "Members of \"{circle}\" who do not have direct access will lose access to this document."
                ),
                confirm_label: "Unlink circle".to_string(),
                danger: true,
            },
        })
    });

    view! {
        <div class="panel-box">
            <h3 class="u-mt-0">"Access & Sharing"</h3>
            <p class="muted u-mt-0">
                {move || {
                    let d = doc.get();
                    format!("Home space: {} - Your access: {}", d.space, d.my_access)
                }}
            </p>

            <Show when=move || is_archived.get()>
                <div class="banner banner-warn u-mb-12" role="status">
                    <span>"This document is archived. Restore it before changing space, members, or linked circles."</span>
                </div>
            </Show>

            <Show when=move || can_manage.get() && has_secret.get()>
                <div class="banner banner-warn u-mb-12">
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
                        <span>"Confirm sharing vault secret when moving space or adding members/circles"</span>
                    </label>
                </div>
            </Show>

            <Show when=move || can_manage.get()>
                <div class="subpanel u-mb-14">
                    <div class="nav-label u-mb-6">"Move space"</div>
                    <form on:submit=move_space class="inline-form">
                        <select
                            class="text-input"
                            aria-label="Destination space"
                            prop:value=move || target_space.get()
                            on:change=move |ev| set_target_space.set(event_target_value(&ev))
                        >
                            {move || {
                                let cur = doc.get().space;
                                let others: Vec<String> = allowed_spaces
                                    .get()
                                    .into_iter()
                                    .filter(|s| s != &cur)
                                    .collect();
                                if others.is_empty() {
                                    view! { <option value="">"No other spaces available"</option> }.into_any()
                                } else {
                                    others
                                        .into_iter()
                                        .map(|sp| {
                                            let val = sp.clone();
                                            view! { <option value=val>{sp}</option> }
                                        })
                                        .collect_view()
                                        .into_any()
                                }
                            }}
                        </select>
                        <button
                            type="submit"
                            class="btn btn-sm"
                            disabled=move || busy.get() || target_space.get().is_empty()
                        >
                            "Move space"
                        </button>
                    </form>
                    <p class="muted u-text-12 u-mt-4 u-mb-0">
                        "Moving to a circle space shares the document with that circle's members. Earlier revision history stays hidden from newly added viewers."
                    </p>
                </div>
            </Show>

            <section aria-label="People with access">
                <h4 class="u-my-14-8">"People with access"</h4>
                <Show when=move || can_manage.get()>
                    <form on:submit=add_member class="inline-form">
                        {move || {
                            let candidates = available_users.get();
                            if !candidates.is_empty() && !member_custom_mode.get() {
                                view! {
                                    <select
                                        class="text-input"
                                        aria-label="Select person to add"
                                        prop:value=move || member_name.get()
                                        on:change=move |ev| {
                                            let v = event_target_value(&ev);
                                            if v == "__custom__" {
                                                set_member_custom_mode.set(true);
                                                set_member_name.set(String::new());
                                            } else {
                                                set_member_name.set(v);
                                            }
                                        }
                                    >
                                        <option value="">"Select person..."</option>
                                        {candidates.into_iter().map(|u| {
                                            let val = u.clone();
                                            view! { <option value=val>{u}</option> }
                                        }).collect_view()}
                                        <option value="__custom__">"Enter another username..."</option>
                                    </select>
                                }.into_any()
                            } else {
                                view! {
                                    <input
                                        type="text"
                                        placeholder="Username..."
                                        aria-label="Username to add"
                                        class="text-input"
                                        prop:value=move || member_name.get()
                                        on:input=move |ev| set_member_name.set(event_target_value(&ev))
                                    />
                                }.into_any()
                            }
                        }}
                        <select
                            class="text-input"
                            aria-label="Role for new member"
                            prop:value=move || member_role.get()
                            on:change=move |ev| set_member_role.set(event_target_value(&ev))
                        >
                            <option value="read">"read"</option>
                            <option value="write">"write"</option>
                            <option value="owner">"owner"</option>
                        </select>
                        <button
                            type="submit"
                            class="btn btn-primary btn-sm"
                            disabled=move || busy.get() || member_name.get().trim().is_empty()
                        >
                            <Icon name=IconName::Plus size=IconSize::Sm />
                            <span>"Add"</span>
                        </button>
                    </form>
                </Show>

                <div class="table-card u-mb-14">
                    <table>
                        <thead>
                            <tr>
                                <th>"Person"</th>
                                <th>"Access"</th>
                                <th>"Source"</th>
                                <th></th>
                            </tr>
                        </thead>
                        <tbody>
                            {move || {
                                let manage = can_manage.get();
                                let cur_user = current_user_store.get_value();
                                let owners = owner_count.get();
                                merged_people.get().into_iter().map(|p| {
                                    let uname = p.username.clone();
                                    let is_self = uname.eq_ignore_ascii_case(&cur_user);
                                    let is_sole_owner = is_self && p.direct_role.as_deref() == Some("owner") && owners <= 1;
                                    let is_other_owner = !is_self && p.direct_role.as_deref() == Some("owner");
                                    let row_key = format!("member:{uname}");
                                    let row_key_btn = row_key.clone();
                                    let name_role = uname.clone();
                                    let name_rm = uname.clone();
                                    let direct_role = p.direct_role.clone();
                                    let direct_from = p.direct_from_version;
                                    let via = p.via_circles.clone();
                                    view! {
                                        <tr>
                                            <td>
                                                <strong>{uname}</strong>
                                                {is_self.then(|| view! { <span class="badge u-ml-6">"You"</span> })}
                                            </td>
                                            <td>
                                                {if let Some(cur_r) = direct_role.clone()
                                                    && manage
                                                    && !is_other_owner
                                                {
                                                    let prev_role = cur_r.clone();
                                                    let role_label = format!("Access role for {name_role}");
                                                    view! {
                                                        <select
                                                            class="text-input"
                                                            aria-label=role_label
                                                            disabled=move || busy_row.get().as_deref() == Some(row_key.as_str()) || is_sole_owner
                                                            title=if is_sole_owner { "Assign another owner before stepping down" } else { "" }
                                                            prop:value=cur_r
                                                            on:change=move |ev| {
                                                                let select_el = ev
                                                                    .target()
                                                                    .and_then(|t| t.dyn_into::<web_sys::HtmlSelectElement>().ok());
                                                                let Some(new_role) = AclRole::parse_case_insensitive(&event_target_value(&ev)) else {
                                                                    return;
                                                                };
                                                                if new_role.as_str() == prev_role {
                                                                    return;
                                                                }
                                                                let needs_confirm = new_role == AclRole::Owner
                                                                    || (is_self && prev_role == "owner");
                                                                if needs_confirm {
                                                                    if let Some(el) = select_el {
                                                                        el.set_value(&prev_role);
                                                                    }
                                                                    set_pending_action.set(Some(
                                                                        PendingAccessAction::PromoteOrDemoteMember {
                                                                            member: name_role.clone(),
                                                                            new_role,
                                                                            is_self_step_down: is_self && prev_role == "owner",
                                                                        },
                                                                    ));
                                                                } else {
                                                                    execute_role_change(name_role.clone(), new_role);
                                                                }
                                                            }
                                                        >
                                                            <option value="read">"read"</option>
                                                            <option value="write">"write"</option>
                                                            <option value="owner">"owner"</option>
                                                        </select>
                                                    }.into_any()
                                                } else {
                                                    view! { <span class="badge">{p.effective_role}</span> }.into_any()
                                                }}
                                            </td>
                                            <td>
                                                <div class="pill-group">
                                                    {direct_from.map(|v| view! {
                                                        <span class="badge mono">{format!("Direct (v{v}+)")}</span>
                                                    })}
                                                    {via.into_iter().map(|(c, r)| view! {
                                                        <span class="badge">{format!("via {c} ({r})")}</span>
                                                    }).collect_view()}
                                                </div>
                                            </td>
                                            <td>
                                                {(manage && direct_role.is_some() && !is_other_owner).then(|| view! {
                                                    <button
                                                        type="button"
                                                        class="btn btn-danger btn-sm"
                                                        disabled=move || busy_row.get().as_deref() == Some(row_key_btn.as_str()) || is_sole_owner
                                                        title=if is_sole_owner { "Assign another owner before leaving" } else { "" }
                                                        on:click=move |_| {
                                                            set_pending_action.set(Some(
                                                                PendingAccessAction::RemoveMember {
                                                                    member: name_rm.clone(),
                                                                    is_self,
                                                                },
                                                            ));
                                                        }
                                                    >
                                                        {if is_self { "Leave" } else { "Remove" }}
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
            <Show when=move || can_manage.get()>
                <form on:submit=link_circle class="inline-form">
                    {move || {
                        let circles = available_circles.get();
                        if !circles.is_empty() {
                            view! {
                                <select
                                    class="text-input"
                                    aria-label="Select circle to link"
                                    prop:value=move || circle_name.get()
                                    on:change=move |ev| set_circle_name.set(event_target_value(&ev))
                                >
                                    <option value="">"Select circle..."</option>
                                    {circles.into_iter().map(|c| {
                                        let val = c.clone();
                                        view! { <option value=val>{c}</option> }
                                    }).collect_view()}
                                </select>
                            }.into_any()
                        } else {
                            view! {
                                <input
                                    type="text"
                                    placeholder="Circle name (e.g. family)"
                                    aria-label="Circle name to link"
                                    class="text-input"
                                    prop:value=move || circle_name.get()
                                    on:input=move |ev| set_circle_name.set(event_target_value(&ev))
                                />
                            }.into_any()
                        }
                    }}
                    <select
                        class="text-input"
                        aria-label="Circle access level"
                        prop:value=move || circle_access.get()
                        on:change=move |ev| set_circle_access.set(event_target_value(&ev))
                    >
                        <option value="read">"read"</option>
                        <option value="write">"write"</option>
                    </select>
                    <button
                        type="submit"
                        class="btn btn-primary btn-sm"
                        disabled=move || busy.get() || circle_name.get().trim().is_empty()
                    >
                        <Icon name=IconName::Link size=IconSize::Sm />
                        <span>"Link circle"</span>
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
                            let doc_space = d.space;
                            let manage = can_manage.get();
                            d.circles.into_iter().map(|c| {
                                let cname_acc = c.circle.clone();
                                let cname_rm = c.circle.clone();
                                let cur_acc = c.access.clone();
                                let is_home = c.circle == doc_space;
                                let row_key = format!("circle:{}", c.circle);
                                let row_key_rm = row_key.clone();
                                view! {
                                    <tr>
                                        <td>
                                            <strong>{c.circle}</strong>
                                            {is_home.then(|| view! {
                                                <span class="badge u-ml-6">"Home circle"</span>
                                            })}
                                        </td>
                                        <td>
                                            {if manage {
                                                let prev_acc = cur_acc.clone();
                                                view! {
                                                    <select
                                                        class="text-input"
                                                        disabled=move || busy_row.get().as_deref() == Some(row_key.as_str())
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
                                                            let key_busy = format!("circle:{cname_acc}");
                                                            set_busy_row.set(Some(key_busy));
                                                            spawn_local(async move {
                                                                let res = client.set_document_circle_access(
                                                                    doc_id,
                                                                    &circle,
                                                                    &SetCircleAccessRequest { access: new_acc, reason: None },
                                                                ).await;
                                                                if !alive_tok.load(Ordering::Acquire) {
                                                                    myctx_ui::report_browser_error(res, "change document access");
                                                                    return;
                                                                }
                                                                let _ = set_busy_row.try_set(None);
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
                                            {manage.then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-danger btn-sm"
                                                    disabled=move || busy_row.get().as_deref() == Some(row_key_rm.as_str())
                                                    on:click=move |_| {
                                                        set_pending_action.set(Some(
                                                            PendingAccessAction::UnlinkCircle {
                                                                circle: cname_rm.clone(),
                                                            },
                                                        ));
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

            {move || confirm_modal_spec.get().map(|spec| view! {
                <ConfirmModal
                    spec=spec
                    busy=Signal::derive(move || busy_row.get().is_some())
                    on_confirm=confirm_pending_action
                    on_cancel=Callback::new(move |()| set_pending_action.set(None))
                />
            })}
        </div>
    }
}
