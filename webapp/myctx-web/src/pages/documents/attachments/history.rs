use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi, build_file_download_url};
use myctx_ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal, GenCounter, format_relative_past};
use myctx_wire::content::FileVersionsResponse;
use uuid::Uuid;

#[derive(Clone, Copy)]
pub(super) struct FileHistoryState {
    pub api_store: StoredValue<ConsoleApi>,
    pub alive: AliveGuard,
    pub hist_gen: GenCounter,
    pub busy_file: ReadSignal<Option<Uuid>>,
    pub set_busy_file: WriteSignal<Option<Uuid>>,
    pub open_history_file: ReadSignal<Option<Uuid>>,
    pub set_open_history_file: WriteSignal<Option<Uuid>>,
    pub file_history: ReadSignal<Option<Result<FileVersionsResponse, ApiClientError>>>,
    pub set_file_history: WriteSignal<Option<Result<FileVersionsResponse, ApiClientError>>>,
    pub loading_more_hist: ReadSignal<bool>,
    pub set_loading_more_hist: WriteSignal<bool>,
    pub confirm_protect: ReadSignal<Option<(Uuid, String, bool)>>,
    pub set_confirm_protect: WriteSignal<Option<(Uuid, String, bool)>>,
    pub confirm_restore_file: ReadSignal<Option<(Uuid, Uuid, i32, String)>>,
    pub set_confirm_restore_file: WriteSignal<Option<(Uuid, Uuid, i32, String)>>,
    pub on_reload_doc: Callback<()>,
    pub on_flash: Callback<String>,
    pub on_auth_err: Callback<ApiClientError>,
}

impl FileHistoryState {
    pub(super) fn new(
        api_store: StoredValue<ConsoleApi>,
        alive: AliveGuard,
        on_reload_doc: Callback<()>,
        on_flash: Callback<String>,
        on_auth_err: Callback<ApiClientError>,
    ) -> Self {
        let hist_gen = GenCounter::new();
        let (busy_file, set_busy_file) = signal(Option::<Uuid>::None);
        let (open_history_file, set_open_history_file) = signal(Option::<Uuid>::None);
        let (file_history, set_file_history) =
            signal(Option::<Result<FileVersionsResponse, ApiClientError>>::None);
        let (loading_more_hist, set_loading_more_hist) = signal(false);
        let (confirm_protect, set_confirm_protect) = signal(Option::<(Uuid, String, bool)>::None);
        let (confirm_restore_file, set_confirm_restore_file) =
            signal(Option::<(Uuid, Uuid, i32, String)>::None);

        Self {
            api_store,
            alive,
            hist_gen,
            busy_file,
            set_busy_file,
            open_history_file,
            set_open_history_file,
            file_history,
            set_file_history,
            loading_more_hist,
            set_loading_more_hist,
            confirm_protect,
            set_confirm_protect,
            confirm_restore_file,
            set_confirm_restore_file,
            on_reload_doc,
            on_flash,
            on_auth_err,
        }
    }

    pub(super) fn load_file_history(self, file_id: Uuid, before: Option<i32>, append: bool) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = self.hist_gen.next_token() else {
            return;
        };
        if append {
            self.set_loading_more_hist.set(true);
        } else {
            self.set_open_history_file.set(Some(file_id));
            self.set_file_history.set(None);
        }
        let set_file_history = self.set_file_history;
        let set_loading_more_hist = self.set_loading_more_hist;
        let on_auth_err = self.on_auth_err;
        let on_flash = self.on_flash;
        spawn_local(async move {
            let res = client.file_versions(file_id, before).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(mut resp) => {
                    if append {
                        let _ = set_file_history.try_update(|slot| {
                            if let Some(Ok(existing)) = slot.as_mut() {
                                existing.versions.append(&mut resp.versions);
                                existing.more = resp.more;
                            } else {
                                *slot = Some(Ok(resp));
                            }
                        });
                    } else {
                        let _ = set_file_history.try_set(Some(Ok(resp)));
                    }
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else if append {
                        let _ = on_flash.try_run(err.message);
                    } else {
                        let _ = set_file_history.try_set(Some(Err(err)));
                    }
                }
            }
            let _ = set_loading_more_hist.try_set(false);
        });
    }

    pub(super) fn toggle_history(self, file_id: Uuid) {
        if self.open_history_file.get_untracked() == Some(file_id) {
            self.hist_gen.bump();
            self.set_open_history_file.set(None);
            self.set_file_history.set(None);
            return;
        }
        self.load_file_history(file_id, None, false);
    }

    pub(super) fn close_history(self) {
        self.hist_gen.bump();
        self.set_open_history_file.set(None);
        self.set_file_history.set(None);
    }
}

#[component]
pub(super) fn FileHistoryAndModals(
    history: FileHistoryState,
    can_write: bool,
    can_access_vault: Signal<bool>,
) -> impl IntoView {
    let execute_protect_toggle = Callback::new(move |()| {
        let Some((fid, _, was_secret)) = history.confirm_protect.get_untracked() else {
            return;
        };
        let Some(client) = history.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = history.alive.token() else {
            return;
        };
        history.set_busy_file.set(Some(fid));
        spawn_local(async move {
            let res = client.set_file_protection(fid, !was_secret).await;
            if !alive_tok.load(Ordering::Acquire) {
                myctx_ui::report_browser_error(res, "change file protection");
                return;
            }
            let _ = history.set_confirm_protect.try_set(None);
            match res {
                Ok(_) => {
                    let _ = history.on_flash.try_run(if was_secret {
                        "Removed secret protection from file.".to_string()
                    } else {
                        "Marked file as secret.".to_string()
                    });
                    let _ = history.on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = history.on_auth_err.try_run(err);
                    } else {
                        let _ = history.on_flash.try_run(err.message);
                    }
                }
            }
            let _ = history.set_busy_file.try_set(None);
        });
    });

    let execute_restore_file_version = Callback::new(move |()| {
        let Some((root_fid, src_id, rev_num, _)) = history.confirm_restore_file.get_untracked()
        else {
            return;
        };
        let Some(client) = history.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = history.alive.token() else {
            return;
        };
        history.set_busy_file.set(Some(root_fid));
        spawn_local(async move {
            let res = client.restore_file_version(root_fid, src_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = history.set_confirm_restore_file.try_set(None);
            let _ = history.set_busy_file.try_set(None);
            match res {
                Ok(_) => {
                    let _ = history
                        .on_flash
                        .try_run(format!("Restored file revision rev {rev_num}."));
                    let _ = history.set_open_history_file.try_set(None);
                    let _ = history.on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = history.on_auth_err.try_run(err);
                    } else {
                        let _ = history.on_flash.try_run(err.message);
                    }
                }
            }
        });
    });

    let protect_modal_spec = Signal::derive(move || {
        history.confirm_protect.get().map(|(_, fname, was_secret)| {
            if was_secret {
                ConfirmDialogSpec {
                    title: format!("Remove secret protection from {fname}?"),
                    body: "Agents with file access will be able to read and download this file without asking for approval.".to_string(),
                    confirm_label: "Unprotect file".to_string(),
                    danger: true,
                }
            } else {
                ConfirmDialogSpec {
                    title: format!("Mark {fname} as secret?"),
                    body: "Agents will require explicit per-file approval before reading or downloading this file.".to_string(),
                    confirm_label: "Make secret".to_string(),
                    danger: false,
                }
            }
        })
    });

    let restore_modal_spec = Signal::derive(move || {
        history
            .confirm_restore_file
            .get()
            .map(|(_, _, rev, fname)| ConfirmDialogSpec {
                title: format!("Restore {fname} to rev {rev}?"),
                body: format!(
                    "This creates a new revision matching rev {rev} while preserving prior versions in history."
                ),
                confirm_label: format!("Restore rev {rev}"),
                danger: false,
            })
    });

    let loaded_versions = Signal::derive(move || {
        history.file_history.with(|slot| match slot {
            Some(Ok(resp)) => resp.versions.clone(),
            _ => Vec::new(),
        })
    });

    let history_has_more = Signal::derive(move || {
        history.file_history.with(|slot| match slot {
            Some(Ok(resp)) => resp
                .more
                .then(|| resp.versions.last().map(|v| v.revision))
                .flatten(),
            _ => None,
        })
    });

    view! {
        {move || history.open_history_file.get().map(|root_fid| view! {
            <div class="subpanel">
                <div class="sheet-header u-mb-8">
                    <strong>"File revision history"</strong>
                    <button
                        type="button"
                        class="btn btn-sm"
                        on:click=move |_| history.close_history()
                    >
                        "Close"
                    </button>
                </div>
                {move || match history.file_history.with(|slot| match slot {
                    None => 0u8,
                    Some(Err(_)) => 1u8,
                    Some(Ok(resp)) if resp.versions.is_empty() => 2u8,
                    Some(Ok(_)) => 3u8,
                }) {
                    0 => view! { <p class="muted">"Loading versions..."</p> }.into_any(),
                    1 => {
                        let msg = history
                            .file_history
                            .with_untracked(|slot| match slot {
                                Some(Err(err)) => err.message.clone(),
                                _ => String::new(),
                            });
                        view! {
                            <div class="banner banner-err">
                                <span>{msg}</span>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| history.load_file_history(root_fid, None, false)
                                >
                                    "Retry"
                                </button>
                            </div>
                        }
                        .into_any()
                    }
                    2 => view! { <p class="muted">"No previous revisions recorded."</p> }.into_any(),
                    _ => view! {
                        <div>
                            <div class="table-card">
                                <table>
                                    <thead>
                                        <tr>
                                            <th>"Revision"</th>
                                            <th>"Filename"</th>
                                            <th>"Added"</th>
                                            <th>"Actions"</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        <For
                                            each=move || loaded_versions.get()
                                            key=|v| v.id
                                            children=move |v| {
                                                let src_id = v.id;
                                                let rev_num = v.revision;
                                                let fname_restore = StoredValue::new(v.filename.clone());
                                                let dl = StoredValue::new(build_file_download_url(
                                                    src_id,
                                                    false,
                                                    Some(root_fid),
                                                ));
                                                let added_rel = format_relative_past(
                                                    Some(&v.created_at),
                                                    &v.created_at,
                                                );
                                                view! {
                                                    <tr>
                                                        <td class="mono">{format!("rev {rev_num}")}</td>
                                                        <td>{v.filename.clone()}</td>
                                                        <td class="muted u-text-12" title=v.created_at>{added_rel}</td>
                                                        <td>
                                                            <div class="pill-group">
                                                                <Show when=move || can_access_vault.get()>
                                                                    <a
                                                                        href=move || dl.get_value()
                                                                        download=move || fname_restore.get_value()
                                                                        class="btn btn-sm"
                                                                    >
                                                                        "Download"
                                                                    </a>
                                                                </Show>
                                                                <Show when=move || can_write && can_access_vault.get() && src_id != root_fid>
                                                                    <button
                                                                        type="button"
                                                                        class="btn btn-sm"
                                                                        disabled=move || history.busy_file.get() == Some(root_fid)
                                                                        on:click=move |_| {
                                                                            history.set_confirm_restore_file.set(Some((
                                                                                root_fid,
                                                                                src_id,
                                                                                rev_num,
                                                                                fname_restore.get_value(),
                                                                            )));
                                                                        }
                                                                    >
                                                                        "Restore"
                                                                    </button>
                                                                </Show>
                                                            </div>
                                                        </td>
                                                    </tr>
                                                }
                                            }
                                        />
                                    </tbody>
                                </table>
                            </div>
                            {move || history_has_more.get().map(|oldest_rev| view! {
                                <div class="u-mt-8 u-text-center">
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=move || history.loading_more_hist.get()
                                        on:click=move |_| history.load_file_history(root_fid, Some(oldest_rev), true)
                                    >
                                        {move || if history.loading_more_hist.get() { "Loading..." } else { "Load older revisions" }}
                                    </button>
                                </div>
                            })}
                        </div>
                    }
                    .into_any(),
                }}
            </div>
        })}

        {move || protect_modal_spec.get().map(|spec| view! {
            <ConfirmModal
                spec=spec
                busy=Signal::derive(move || history.busy_file.get().is_some())
                on_confirm=execute_protect_toggle
                on_cancel=Callback::new(move |()| history.set_confirm_protect.set(None))
            />
        })}

        {move || restore_modal_spec.get().map(|spec| view! {
            <ConfirmModal
                spec=spec
                busy=Signal::derive(move || history.busy_file.get().is_some())
                on_confirm=execute_restore_file_version
                on_cancel=Callback::new(move |()| history.set_confirm_restore_file.set(None))
            />
        })}
    }
}
