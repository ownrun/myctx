use leptos::prelude::*;
use myctx_console_api::connected_accounts::ConnectedAccountView;
use myctx_types::{AccountAccess, AgentId, ConnectorKind};

use crate::pages::settings::connected_accounts::model::BusyAction;
use crate::systems::access_label;
use crate::ui::{RadioLine, SectionHead};

const LEGEND: &str = "Assistants";

fn labels() -> Vec<(AccountAccess, &'static str)> {
    AccountAccess::VARIANTS
        .iter()
        .map(|access| (*access, access_label(*access)))
        .collect()
}

/// One assistant can also follow the setting of the account.
fn labels_of_assistant() -> Vec<(Option<AccountAccess>, &'static str)> {
    let own = labels()
        .into_iter()
        .map(|(access, label)| (Some(access), label));
    std::iter::once((None, "As above")).chain(own).collect()
}

/// What the person allows, before they choose.
#[component]
fn AccessHint(kind: ConnectorKind) -> impl IntoView {
    view! {
        <p class="hint">
            <strong>"Allow: "</strong>{AccountAccess::allows(kind)}
            <br/>
            <strong>"Ask: "</strong>"An assistant asks you once before it uses this account."
            <br/>
            <strong>"Deny: "</strong>"An assistant only sees the name, the kind and this setting, and cannot ask."
        </p>
        <p class="hint">"What was imported into myctx is a record like any other, and this setting does not change who reads it."</p>
    }
}

/// Show what assistants can do before letting them change an older account.
#[component]
pub(super) fn NewForAssistants(kind: ConnectorKind, on_shown: Callback<()>) -> impl IntoView {
    let notice = match kind {
        ConnectorKind::Imap => {
            "Assistants with the level Edit that may use this mailbox can now also move mails to the archive and back, and save drafts. They do not ask each time. Allow does not turn on sending. Moving mail to the trash needs your click each time. You see moves and drafts under What assistants did, and can move archived mails back there. If you do not want that, choose another setting below."
        }
        ConnectorKind::Paperless => {
            "Assistants with the level Edit that may use this account can now upload documents and files from myctx without asking each time. Moving a document and all its versions to the trash needs your click each time. You see changes under What assistants did. If you do not want that, choose another setting below."
        }
        ConnectorKind::Bitwarden => return ().into_any(),
    };
    Effect::new(move || on_shown.run(()));
    view! {
        <p class="security-note" role="note">
            <strong>"New: "</strong>{notice}
        </p>
    }
    .into_any()
}

/// The setting of an account that the person is about to connect.
#[component]
pub(super) fn NewAccountAccess(
    kind: ConnectorKind,
    access: RwSignal<AccountAccess>,
    saving: ReadSignal<bool>,
    on_unsaved: Callback<bool>,
) -> impl IntoView {
    view! {
        <section class="section-block" aria-label="What assistants may do">
            <SectionHead title="What assistants may do" />
            <RadioLine
                legend=LEGEND
                name="new-account-access"
                options=labels()
                value=access
                disabled=saving
                on_pick=Callback::new(move |choice| {
                    access.set(choice);
                    let _ = on_unsaved.try_run(true);
                })
            />
            <AccessHint kind />
        </section>
    }
}

/// Buttons that save at once. They stay in place, so the focus stays too. The page saves the last choice.
#[component]
fn SavedChoice<T>(
    legend: &'static str,
    #[prop(into)] name: String,
    options: Vec<(T, &'static str)>,
    /// What the server has.
    #[prop(into)]
    now: Signal<T>,
    busy: Signal<Option<BusyAction>>,
    saving: ReadSignal<bool>,
    on_pick: Callback<T>,
) -> impl IntoView
where
    T: Copy + PartialEq + Send + Sync + 'static,
{
    let shown = RwSignal::new(now.get_untracked());
    // Whether the page saves a choice of these buttons, and not something else.
    let sent = RwSignal::new(false);
    Effect::new(move || {
        let now = now.get();
        if busy.get().is_none() {
            sent.set(false);
            shown.set(now);
        }
    });
    view! {
        <RadioLine
            legend=legend
            name=name
            options=options
            value=shown
            disabled=Signal::derive(move || {
                saving.get() || busy.get().is_some() && !sent.get()
            })
            on_pick=Callback::new(move |choice| {
                // Something else is saved, and the page does not show it yet.
                if busy.get_untracked().is_some() && !sent.get_untracked() {
                    return;
                }
                shown.set(choice);
                sent.set(true);
                let _ = on_pick.try_run(choice);
            })
        />
    }
}

/// The setting of an account, and of each assistant that is there.
#[component]
pub(super) fn AccountAccessSection(
    kind: ConnectorKind,
    account: Signal<Option<ConnectedAccountView>>,
    busy: Signal<Option<BusyAction>>,
    saving: ReadSignal<bool>,
    /// Without an assistant it is the setting of the account.
    on_pick: Callback<(Option<AgentId>, Option<AccountAccess>)>,
) -> impl IntoView {
    let of_account = Signal::derive(move || {
        account.with(|account| {
            account
                .as_ref()
                .map_or(AccountAccess::Deny, |account| account.assistant_access)
        })
    });
    // Without the settings, so that a new setting does not draw the rows again.
    let assistants = Memo::new(move |_| {
        account.with(|account| {
            account
                .iter()
                .flat_map(|account| &account.assistants)
                .map(|row| (row.id.clone(), row.name.clone(), row.selected))
                .collect::<Vec<_>>()
        })
    });
    let own_of = move |id: AgentId| {
        Signal::derive(move || {
            account.with(|account| {
                account
                    .iter()
                    .flat_map(|account| &account.assistants)
                    .find(|row| row.id == id)
                    .and_then(|row| row.access)
            })
        })
    };

    view! {
        <section class="section-block section-after-form" aria-label="What assistants may do">
            <SectionHead title="What assistants may do" />
            <SavedChoice
                legend=LEGEND
                name="account-access"
                options=labels()
                now=of_account
                busy=busy
                saving=saving
                on_pick=Callback::new(move |choice| {
                    let _ = on_pick.try_run((None, Some(choice)));
                })
            />
            <AccessHint kind />
        </section>
        {move || (!assistants.with(Vec::is_empty)).then(|| view! {
            <section class="section-block" aria-label="Single assistants">
                <SectionHead title="Single assistants" />
                <p class="hint">"A setting here wins over the one above, also if you change that later."</p>
                <div class="flush-list">
                    {assistants.get().into_iter().map(|(id, name, selected)| view! {
                        <div class="flush-row account-assistant">
                            <div class="row-main">
                                <span class="row-title"><bdi>{name}</bdi></span>
                                {selected.then(|| view! {
                                    <span class="row-sub">"It is limited to a selection of records and sees no accounts. This counts when you end that limit."</span>
                                })}
                            </div>
                            <SavedChoice
                                legend="May use it"
                                name=format!("account-access-{id}")
                                options=labels_of_assistant()
                                now=own_of(id.clone())
                                busy=busy
                                saving=saving
                                on_pick=Callback::new(move |choice| {
                                    let _ = on_pick.try_run((Some(id.clone()), choice));
                                })
                            />
                        </div>
                    }).collect_view()}
                </div>
            </section>
        })}
    }
}
