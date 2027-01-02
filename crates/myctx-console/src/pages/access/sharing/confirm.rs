use leptos::prelude::*;

use crate::pages::access::change_details::ConfirmDetails;
use crate::pages::access::sharing::change::{AccessChange, ShareTarget, confirm_spec};
use crate::pages::access::sharing::model::Pending;
use crate::pages::access::sharing::state::AccessState;
use crate::pages::records::attachments::AlsoFiles;
use crate::ui::{ConfirmDialogSpec, ConfirmModal};

/// Asks before a change, in the words of the console or of the server.
#[component]
pub(super) fn ConfirmAccessChange(state: AccessState) -> impl IntoView {
    let on_confirm = Callback::new(move |()| state.confirm_pending());
    move || {
        state.pending.get().map(|asked| {
            let with_files = matches!(asked, Pending::MoveWithFiles { .. });
            state.also.set(Vec::new());
            let spec = question(state, &asked);
            let look = match asked {
                Pending::Confirm(_, look) => Some(look),
                _ => None,
            };
            view! {
                <ConfirmModal
                    spec=spec
                    busy=state.busy
                    on_confirm=on_confirm
                    on_cancel=Callback::new(move |()| state.pending.set(None))
                >
                    {with_files.then(|| view! {
                        <AlsoFiles
                            api_store=state.api_store
                            document_id=state.doc.get_untracked().id
                            legend="Move its files too"
                            keep=|found| !found.archived
                            also=state.also
                            busy=state.busy
                            on_auth_err=state.on_auth_err
                        />
                    })}
                    {look.map(|look| view! { <ConfirmDetails look=*look /> })}
                </ConfirmModal>
            }
        })
    }
}

fn question(state: AccessState, asked: &Pending) -> ConfirmDialogSpec {
    match asked {
        Pending::MoveWithFiles { space, .. } => {
            let noun = state.doc.with_untracked(|d| d.kind.as_str());
            let own = state
                .current_user_store
                .with_value(|me| space.as_str() == me.as_str());
            let files = "Its files stay where they are, unless you tick them.";
            ConfirmDialogSpec {
                title: format!("Move {noun} to \"{space}\"?"),
                body: if own {
                    files.to_string()
                } else {
                    format!("Members of \"{space}\" will be able to read this {noun}. {files}")
                },
                confirm_label: "Move".to_string(),
                danger: false,
            }
        }
        Pending::Stop(ShareTarget::Member(member)) => ConfirmDialogSpec {
            title: format!("Remove {member}'s direct access?"),
            body: format!("{member} will lose direct access."),
            confirm_label: "Remove".to_string(),
            danger: true,
        },
        Pending::Stop(ShareTarget::Circle(circle)) => ConfirmDialogSpec {
            title: format!("Unlink circle \"{circle}\"?"),
            body: format!("Members with access only via \"{circle}\" will lose access."),
            confirm_label: "Unlink".to_string(),
            danger: true,
        },
        Pending::Confirm(call, look) => {
            let label = match call.change {
                AccessChange::Share(..) => "Share",
                AccessChange::SetRole(..) => "Change role",
                AccessChange::Stop(_) => "Stop sharing",
                AccessChange::Leave => "Leave",
                AccessChange::Move(_) => "Move",
            };
            confirm_spec(look, label)
        }
    }
}
