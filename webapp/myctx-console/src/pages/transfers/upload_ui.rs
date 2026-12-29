use leptos::ev;
use leptos::prelude::*;
use myctx_console_api::records::ContentFileView;
use myctx_types::SpaceName;
use wasm_bindgen::JsCast;

use super::engine::UploadController;
use crate::api::transfers::upload::{
    PendingInitAction, UploadPhase, calculate_upload_progress, remove_stored_session,
};
use crate::components::PlacePicker;
use crate::ui::{Icon, IconName, IconSize, SensitiveFileOption, format_bytes};

#[component]
pub(crate) fn UploadHeaderSection(
    upload: UploadController,
    files: Signal<Vec<ContentFileView>>,
    upload_input_ref: NodeRef<leptos::html::Input>,
) -> impl IntoView {
    view! {
        <div class="files-view-head">
            <div class="files-view-title-group">
                <h2>"Attached files"</h2>
                {move || {
                    let list = files.get();
                    if list.is_empty() {
                        return None;
                    }
                    let total_bytes: u64 = list.iter().filter_map(|f| f.size_bytes).sum();
                    let count = list.len();
                    Some(view! {
                        <span class="files-view-count tabular">
                            {format!("{count} \u{00B7} {}", format_bytes(total_bytes))}
                        </span>
                    })
                }}
            </div>

            <Show when=move || {
                upload.can_upload()
                    && (!files.with(Vec::is_empty) || upload.upload_state.get().phase.is_busy())
            }>
                <button
                    type="button"
                    class="btn btn-primary btn-sm"
                    disabled=move || upload.upload_state.get().phase.is_busy()
                    on:click=move |_| {
                        upload.pending_replace_target.set_value(None);
                        if let Some(el) = upload_input_ref.get_untracked() {
                            el.click();
                        }
                    }
                >
                    <Icon name=IconName::Upload size=IconSize::Sm />
                    <span>
                        {move || {
                            let st = upload.upload_state.get();
                            if !st.phase.is_busy() {
                                "Upload file".to_string()
                            } else if let (Some(sess), Some(f)) =
                                (&st.active_session, &st.active_file)
                            {
                                let p = calculate_upload_progress(
                                    st.uploaded_bytes,
                                    f.size_bytes,
                                    st.next_part_number,
                                    sess.total_parts,
                                );
                                format!("Uploading {}%...", p.percent)
                            } else {
                                "Uploading...".to_string()
                            }
                        }}
                    </span>
                </button>
            </Show>
        </div>

        <Show when=move || upload.can_upload()>
            <div class="upload-toolbar upload-toolbar-hidden">
                <input
                    node_ref=upload_input_ref
                    type="file"
                    class="u-hidden"
                    aria-label="Choose file to attach"
                    disabled=move || upload.upload_state.get().phase.is_busy()
                    on:change=move |ev: ev::Event| {
                        if let Some(target) = ev.target()
                            && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                            && let Some(list) = input.files()
                            && let Some(file) = list.get(0)
                        {
                            let replace_tgt = upload.pending_replace_target.get_value();
                            upload.pending_replace_target.set_value(None);
                            upload.stage_choice(file, replace_tgt, None);
                            input.set_value("");
                        }
                    }
                />
            </div>
        </Show>
    }
}

#[component]
pub(crate) fn UploadStagingAndProgress(
    upload: UploadController,
    /// Where the person can add records.
    spaces: Signal<Vec<SpaceName>>,
) -> impl IntoView {
    let is_single_shot = upload.is_single_shot();

    view! {
        {move || {
            if let Some(choice) = upload.pending_choice.get() {
                let is_replace = choice.replaces.is_some();
                let is_resuming = choice.resumes.is_some();
                return view! {
                    <section class="upload-panel" aria-label="Review upload">
                        {if let Some(old_name) = choice.replaces.clone().map(|file| file.filename) {
                            view! {
                                <div>
                                    <strong class="mono-wrap">
                                        {format!(
                                            "{}Replace {old_name} with {}?",
                                            if is_resuming { "Resume: " } else { "" },
                                            choice.filename
                                        )}
                                    </strong>
                                    <div class="muted u-mt-4">
                                        "It keeps its name and description. Earlier versions are kept."
                                    </div>
                                </div>
                            }
                            .into_any()
                        } else {
                            view! {
                                <div>
                                    <strong class="mono-wrap">{choice.filename.clone()}</strong>
                                    <span class="muted u-ml-8">
                                        {format_bytes(choice.size_bytes)}
                                    </span>
                                    {is_resuming.then(|| view! {
                                        <span class="badge u-ml-6">"Resuming saved upload"</span>
                                    })}
                                    <Show when=move || upload.choice_sensitive.get()>
                                        <span class="badge badge-warn u-ml-6">"Sensitive"</span>
                                    </Show>
                                    <div class="u-flex u-gap-10 u-items-center u-flex-wrap u-mt-8">
                                        <input
                                            type="text"
                                            placeholder="Description (optional)"
                                            aria-label="File description (optional)"
                                            class="u-min-w-240"
                                            disabled=is_resuming
                                            prop:value=move || upload.choice_description.get()
                                            on:input=move |ev| {
                                                upload.set_choice_description.set(event_target_value(&ev));
                                            }
                                        />
                                        <SensitiveFileOption
                                            checked=upload.choice_sensitive
                                            disabled=Signal::derive(move || {
                                                is_resuming || upload.upload_state.get().phase.is_busy()
                                            })
                                            on_change=Callback::new(move |val| {
                                                upload.set_choice_sensitive.set(val);
                                            })
                                        />
                                    </div>
                                    {(!is_resuming).then(|| view! {
                                        <PlacePicker
                                            choice=upload.place
                                            spaces=spaces
                                            document=Signal::derive(move || {
                                                upload.document.get().map(|(_, place)| place)
                                            })
                                        />
                                    })}
                                </div>
                            }
                            .into_any()
                        }}
                        <div class="upload-actions">
                            <button
                                type="button"
                                class="btn btn-primary btn-sm"
                                disabled=move || {
                                    !is_resuming && !is_replace && upload.place.chosen().is_err()
                                }
                                on:click=move |_| upload.confirm_choice()
                            >
                                {move || if is_resuming {
                                    "Resume upload"
                                } else if is_replace {
                                    "Replace file"
                                } else if upload.choice_sensitive.get() {
                                    "Upload sensitive file"
                                } else {
                                    "Confirm upload"
                                }}
                            </button>
                            <button
                                type="button"
                                class="btn btn-sm"
                                on:click=move |_| {
                                    upload.pending_file_handle.set_value(None);
                                    upload.set_pending_choice.set(None);
                                }
                            >
                                "Cancel"
                            </button>
                        </div>
                    </section>
                }
                .into_any();
            }

            let st = upload.upload_state.get();
            if !is_single_shot
                && upload.can_upload()
                && st.phase == UploadPhase::Idle
                && !st.saved_sessions.is_empty()
            {
                return view! {
                    <div class="upload-resume-list">
                        {st
                            .saved_sessions
                            .into_iter()
                            .map(|saved| {
                                let uid = saved.upload_id;
                                let saved_for_resume = saved.clone();
                                let replace_label = saved.replace_filename.clone();
                                let place = saved.target.place();
                                view! {
                                    <div class="upload-resume-hint">
                                        <div>
                                            <span>
                                                "Unfinished upload: "
                                                <strong class="mono-wrap">{saved.filename}</strong>
                                                {format!(" ({})", format_bytes(saved.size))}
                                            </span>
                                            {saved.target.sensitive().then(|| view! {
                                                <span class="badge badge-warn u-ml-6">"Sensitive"</span>
                                            })}
                                            {replace_label.map(|r| view! {
                                                <span class="badge u-ml-6">{format!("Replaces {r}")}</span>
                                            })}
                                            {place.map(|place| view! {
                                                <span class="badge u-ml-6">{format!("To {place}")}</span>
                                            })}
                                            {(!saved.description.trim().is_empty()).then(|| view! {
                                                <div class="muted u-mt-2">
                                                    {format!("Description: {}", saved.description)}
                                                </div>
                                            })}
                                        </div>
                                        <div class="upload-actions">
                                            <label class="btn btn-primary btn-sm">
                                                <span>"Resume..."</span>
                                                <input
                                                    type="file"
                                                    class="u-hidden"
                                                    on:change=move |ev: ev::Event| {
                                                        if let Some(target) = ev.target()
                                                            && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                                            && let Some(list) = input.files()
                                                            && let Some(file) = list.get(0)
                                                        {
                                                            upload.stage_choice(
                                                                file,
                                                                None,
                                                                Some(saved_for_resume.clone()),
                                                            );
                                                            input.set_value("");
                                                        }
                                                    }
                                                />
                                            </label>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                on:click=move |_| {
                                                    remove_stored_session(uid);
                                                    upload.refresh_saved_sessions();
                                                }
                                            >
                                                "Dismiss"
                                            </button>
                                        </div>
                                    </div>
                                }
                            })
                            .collect_view()}
                    </div>
                }
                .into_any();
            }

            ().into_any()
        }}

        {move || {
            let st = upload.upload_state.get();
            if st.phase == UploadPhase::Idle {
                return ().into_any();
            }
            let progress = match (&st.active_session, &st.active_file) {
                (Some(sess), Some(f)) => Some(calculate_upload_progress(
                    st.uploaded_bytes,
                    f.size_bytes,
                    st.next_part_number,
                    sess.total_parts,
                )),
                _ => None,
            };
            let title = st
                .active_file
                .as_ref()
                .map(|f| f.filename.clone())
                .or_else(|| st.active_session.as_ref().map(|s| s.filename.clone()))
                .unwrap_or_else(|| "Upload".to_string());
            let size_only = st.active_file.as_ref().map(|f| format_bytes(f.size_bytes));
            let can_pause = st.phase.can_pause(is_single_shot)
                && st.pending_init_action == PendingInitAction::None;
            let can_resume = !is_single_shot
                && st.phase == UploadPhase::Paused
                && st.active_file.is_some();
            let can_cancel = st.phase.can_cancel()
                && st.pending_init_action != PendingInitAction::Cancel;
            let cancel_label = if st.phase == UploadPhase::Error {
                "Dismiss"
            } else {
                "Cancel"
            };

            view! {
                <div class="upload-panel" role="status" aria-live="polite">
                    <div class="upload-panel-head">
                        <div class="upload-panel-file">
                            <strong class="mono">{title}</strong>
                            {if let Some(p) = progress {
                                view! {
                                    <span class="upload-meta">
                                        {format!(
                                            "{}% - {} / {} - Part {} / {}",
                                            p.percent,
                                            format_bytes(p.uploaded_bytes),
                                            format_bytes(p.total_bytes),
                                            p.current_part,
                                            p.total_parts
                                        )}
                                    </span>
                                }
                                .into_any()
                            } else if let Some(sz) = size_only {
                                view! { <span class="upload-meta">{sz}</span> }.into_any()
                            } else {
                                view! { <span></span> }.into_any()
                            }}
                        </div>

                        <div class="pill-group">
                            {can_pause.then(|| view! {
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| upload.pause_upload()
                                >
                                    "Pause"
                                </button>
                            })}
                            {can_resume.then(|| view! {
                                <button
                                    type="button"
                                    class="btn btn-primary btn-sm"
                                    on:click=move |_| upload.resume_upload()
                                >
                                    "Resume"
                                </button>
                            })}
                            {can_cancel.then(|| view! {
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| upload.cancel_upload()
                                >
                                    {cancel_label}
                                </button>
                            })}
                        </div>
                    </div>

                    {if let Some(p) = progress {
                        view! {
                            <progress
                                class="upload-progress-bar"
                                value=p.percent.to_string()
                                max="100"
                                aria-label="File upload progress"
                            ></progress>
                        }
                        .into_any()
                    } else if is_single_shot && st.phase == UploadPhase::Uploading {
                        view! {
                            <progress
                                class="upload-progress-bar"
                                aria-label="File upload in progress"
                            ></progress>
                        }
                        .into_any()
                    } else {
                        view! { <span></span> }.into_any()
                    }}

                    {st.status_note.map(|note| view! {
                        <div class="upload-status-note">{note}</div>
                    })}
                    {st.error_text.map(|err| view! {
                        <div class="upload-error-note">{err}</div>
                    })}
                </div>
            }
            .into_any()
        }}
    }
}
