use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_types::{AclRole, CircleAccess, CircleName, MAX_BULK_ARCHIVE_IDS, RecordUuid, Username};
use myctx_wire::content::{
    AttachedRecordView, CannotSee, RecordRef, ShareRecordsRequest, UnshareRecordsRequest,
    UnsharedFileView,
};

use crate::api::{ApiCall, ApiClientError, ConsoleApi};
use crate::components::Loaded;
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal, TickList, TickRow};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ShareTarget {
    Member(Username),
    Circle(CircleName),
}

impl ShareTarget {
    fn as_str(&self) -> &str {
        match self {
            Self::Member(member) => member.as_str(),
            Self::Circle(circle) => circle.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OfferRow {
    row: TickRow,
    file: RecordUuid,
    /// The question says that the file is sensitive.
    sensitive: bool,
    with: ShareTarget,
}

/// A question that follows a change of who sees a document: is the same wanted for its files? Nothing is
/// ticked at first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SharingOffer {
    title: String,
    body: String,
    stop: bool,
    rows: Vec<OfferRow>,
}

impl SharingOffer {
    /// After a document was shared, for its files that the other side cannot see.
    pub(super) fn share_files(with: &ShareTarget, files: Vec<RecordRef>) -> Option<Self> {
        let count = files.len();
        (count > 0).then(|| Self {
            title: format!("Share its files with {} too?", with.as_str()),
            body: format!(
                "{0} can see this document, but not {1} on it. {0} can read the files that you tick.",
                with.as_str(),
                if count == 1 { "a file".to_string() } else { format!("{count} files") },
            ),
            stop: false,
            rows: files
                .into_iter()
                .map(|file| {
                    let row = TickRow {
                        label: file.title,
                        note: String::new(),
                        sensitive: file.sensitive,
                        disabled: false,
                    };
                    OfferRow {
                        row,
                        file: file.id,
                        sensitive: file.sensitive,
                        with: with.clone(),
                    }
                })
                .collect(),
        })
    }

    /// After a document is no longer shared, for its files that the other side still sees.
    pub(super) fn stop_files(with: &ShareTarget, files: Vec<UnsharedFileView>) -> Option<Self> {
        let rows: Vec<_> = files
            .into_iter()
            .filter(|found| found.shared)
            .map(|found| {
                let row = TickRow {
                    label: found.file.title,
                    note: if found.can_stop {
                        String::new()
                    } else {
                        format!(
                            "{0} is an owner, or sees it through a circle.",
                            with.as_str()
                        )
                    },
                    sensitive: found.file.sensitive,
                    disabled: !found.can_stop,
                };
                OfferRow {
                    row,
                    file: found.file.id,
                    sensitive: found.file.sensitive,
                    with: with.clone(),
                }
            })
            .collect();
        (!rows.is_empty()).then(|| Self {
            title: format!("Stop sharing its files with {} too?", with.as_str()),
            body: format!(
                "{} can still see {} of this document.",
                with.as_str(),
                if rows.len() == 1 {
                    "a file".to_string()
                } else {
                    format!("{} files", rows.len())
                },
            ),
            stop: true,
            rows,
        })
    }

    /// After a file was put on a document, for those who see the document but not the file.
    pub(crate) fn share_file(file: &RecordRef, cannot_see: CannotSee) -> Option<Self> {
        let rows: Vec<_> = cannot_see
            .members
            .into_iter()
            .map(ShareTarget::Member)
            .chain(cannot_see.circles.into_iter().map(ShareTarget::Circle))
            .map(|with| {
                let row = TickRow {
                    label: with.as_str().to_string(),
                    note: match with {
                        ShareTarget::Member(_) => String::new(),
                        ShareTarget::Circle(_) => "Everybody in this circle".to_string(),
                    },
                    sensitive: false,
                    disabled: false,
                };
                OfferRow {
                    row,
                    file: file.id,
                    sensitive: file.sensitive,
                    with,
                }
            })
            .collect();
        (!rows.is_empty()).then(|| Self {
            title: format!("Share {} too?", file.title),
            body: format!(
                "Some people can see this document, but not this {}file. Those that you tick can read it.",
                if file.sensitive { "sensitive " } else { "" }
            ),
            stop: false,
            rows,
        })
    }
}

#[component]
pub(crate) fn SharingOfferDialog(
    api_store: StoredValue<ConsoleApi>,
    offer: RwSignal<Option<SharingOffer>>,
    on_done: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let busy = RwSignal::new(false);
    let ticked = RwSignal::new(BTreeSet::<usize>::new());
    Effect::new(move || {
        offer.track();
        ticked.set(BTreeSet::new());
    });

    let confirm = Callback::new(move |()| {
        let (Some(asked), Some(client), Some(alive_tok)) = (
            offer.get_untracked(),
            api_store.try_get_value(),
            alive.token(),
        ) else {
            return;
        };
        let chosen = ticked.get_untracked();
        let mut requests: Vec<(ShareTarget, bool, Vec<RecordUuid>)> = Vec::new();
        asked
            .rows
            .into_iter()
            .enumerate()
            .filter(|(number, _)| chosen.contains(number))
            .for_each(|(_, asked)| {
                // The server takes this many in one request. Those that the question did not call sensitive
                // go on their own, so that the server refuses them if they are sensitive now.
                match requests.iter_mut().find(|(known, sensitive, ids)| {
                    *known == asked.with
                        && *sensitive == asked.sensitive
                        && ids.len() < MAX_BULK_ARCHIVE_IDS
                }) {
                    Some((_, _, ids)) => ids.push(asked.file),
                    None => requests.push((asked.with, asked.sensitive, vec![asked.file])),
                }
            });
        busy.set(true);
        spawn_local(async move {
            let mut failed = None;
            for (with, sensitive, ids) in requests {
                let res = change_sharing(&client, asked.stop, with, sensitive, ids).await;
                if let Err(err) = res {
                    failed = Some(err);
                    break;
                }
            }
            if !alive_tok.load(Ordering::Acquire) {
                if let Some(err) = failed {
                    let _ = on_flash.try_run(FlashMessage::err(err.message));
                }
                return;
            }
            busy.set(false);
            match failed {
                Some(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Some(err) if err.requires_sensitive_share_confirm() => {
                    offer.set(None);
                    let _ = on_flash.try_run(FlashMessage::err(
                        "A file became sensitive in the meantime, so it was not shared. You can share it on its own page.",
                    ));
                    let _ = on_done.try_run(());
                }
                Some(err) => {
                    let _ = on_flash.try_run(FlashMessage::err(err.message));
                }
                None => {
                    offer.set(None);
                    let _ = on_flash.try_run(FlashMessage::ok(if asked.stop {
                        "Stopped sharing the files."
                    } else {
                        "Shared."
                    }));
                    let _ = on_done.try_run(());
                }
            }
        });
    });

    move || {
        offer.get().map(|asked| {
            let spec = ConfirmDialogSpec {
                title: asked.title,
                body: asked.body,
                confirm_label: if asked.stop { "Stop sharing" } else { "Share" }.to_string(),
                danger: asked.stop,
            };
            let rows = asked
                .rows
                .into_iter()
                .map(|asked| asked.row)
                .collect::<Vec<_>>();
            view! {
                <ConfirmModal
                    spec=spec
                    busy=busy.into()
                    confirm_disabled=Signal::derive(move || ticked.with(BTreeSet::is_empty))
                    cancel_label="Not now"
                    on_confirm=confirm
                    on_cancel=Callback::new(move |()| offer.set(None))
                >
                    <TickList
                        legend=if asked.stop { "Stop sharing" } else { "Share" }
                        rows=rows
                        ticked=ticked
                    />
                </ConfirmModal>
            }
        })
    }
}

async fn change_sharing(
    client: &ConsoleApi,
    stop: bool,
    with: ShareTarget,
    sensitive: bool,
    ids: Vec<RecordUuid>,
) -> Result<(), ApiClientError> {
    let (member, circle) = match with {
        ShareTarget::Member(member) => (Some(member), None),
        ShareTarget::Circle(circle) => (None, Some(circle)),
    };
    if stop {
        let req = UnshareRecordsRequest {
            ids,
            member,
            circle,
            reason: None,
        };
        return client.unshare_records(&req).await.map(|_| ());
    }
    let req = ShareRecordsRequest {
        ids,
        role: member.is_some().then_some(AclRole::Read),
        access: circle.is_some().then_some(CircleAccess::Read),
        member,
        circle,
        confirm_share_sensitive: sensitive.then_some(true),
        reason: None,
    };
    client.share_records(&req).await.map(|_| ())
}

/// Change the open record and the ticked files, as far as one call can name them together. The open one is in the last
/// call, so the dialog still fits if an earlier one fails. Returns the last answer.
pub(crate) async fn change_shown<T: 'static>(
    open: (RecordUuid, i32),
    ticked: &[AttachedRecordView],
    send: impl Fn(Vec<RecordUuid>, BTreeMap<RecordUuid, i32>) -> ApiCall<T>,
) -> Result<T, ApiClientError> {
    let (last, before) = calls(open, ticked);
    for shown in before {
        send(shown.keys().copied().collect(), shown).await?;
    }
    send(last.keys().copied().collect(), last).await
}

type Shown = BTreeMap<RecordUuid, i32>;

/// The call with the open record, and those that come before it.
fn calls(open: (RecordUuid, i32), ticked: &[AttachedRecordView]) -> (Shown, Vec<Shown>) {
    let mut files = ticked.iter().map(|file| (file.record.id, file.revision));
    let last = files
        .by_ref()
        .take(MAX_BULK_ARCHIVE_IDS - 1)
        .chain([open])
        .collect();
    let rest: Vec<_> = files.collect();
    let before = rest
        .chunks(MAX_BULK_ARCHIVE_IDS)
        .map(|files| files.iter().copied().collect())
        .collect();
    (last, before)
}

/// The files on a document that the person can change too, none ticked at first. It names only what the person owns,
/// and where else a file is used, because the others lose it too.
#[component]
pub(crate) fn AlsoFiles(
    api_store: StoredValue<ConsoleApi>,
    document_id: RecordUuid,
    #[prop(into)] legend: String,
    keep: fn(&AttachedRecordView) -> bool,
    also: RwSignal<Vec<AttachedRecordView>>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    also.set(Vec::new());
    view! {
        <Loaded
            load=move || api_store.get_value().attached(document_id)
            on_auth_err=on_auth_err
            show=move |found| {
                let found: Vec<_> = found.into_iter().filter(keep).collect();
                if found.is_empty() {
                    return ().into_any();
                }
                let ticked = RwSignal::new(BTreeSet::<usize>::new());
                let rows = found.iter().map(also_row).collect::<Vec<_>>();
                Effect::new(move || {
                    let chosen = ticked.get();
                    also.set(
                        found
                            .iter()
                            .enumerate()
                            .filter(|(number, _)| chosen.contains(number))
                            .map(|(_, found)| found.clone())
                            .collect(),
                    );
                });
                view! { <TickList legend=legend.clone() rows=rows ticked=ticked /> }.into_any()
            }
        />
    }
}

fn also_row(found: &AttachedRecordView) -> TickRow {
    let mut notes = Vec::new();
    if !found.also_on.is_empty() {
        notes.push(format!("Also on: {}", found.also_on.join(", ")));
    }
    if !found.shared_with.is_empty() {
        notes.push(format!("Shared with: {}", found.shared_with.join(", ")));
    }
    TickRow {
        label: found.record.title.clone(),
        note: notes.join(". "),
        sensitive: found.record.sensitive,
        disabled: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(number: u128) -> anyhow::Result<RecordRef> {
        Ok(RecordRef {
            id: RecordUuid::from_non_nil(uuid::Uuid::from_u128(number))?,
            title: format!("scan-{number}.pdf"),
            sensitive: false,
        })
    }

    #[test]
    fn a_call_names_no_more_than_the_server_accepts() -> anyhow::Result<()> {
        let attached = |number| -> anyhow::Result<_> {
            Ok(AttachedRecordView {
                record: file(number)?,
                revision: 2,
                archived: false,
                also_on: Vec::new(),
                shared_with: Vec::new(),
            })
        };
        let open = file(1000)?.id;
        let few: Vec<_> = (1..=99).map(attached).collect::<Result<_, _>>()?;
        let (last, before) = calls((open, 7), &few);
        assert_eq!((last.len(), last.get(&open)), (100, Some(&7)));
        assert!(before.is_empty());
        let many: Vec<_> = (1..=250).map(attached).collect::<Result<_, _>>()?;
        let (last, before) = calls((open, 7), &many);
        assert_eq!((last.len(), last.get(&open)), (100, Some(&7)));
        assert_eq!(
            before.iter().map(BTreeMap::len).collect::<Vec<_>>(),
            [100, 51]
        );
        Ok(())
    }

    #[test]
    fn nothing_is_asked_without_a_file_or_a_person() -> anyhow::Result<()> {
        let bob = ShareTarget::Member(Username::try_new("bob")?);
        assert_eq!(SharingOffer::share_files(&bob, Vec::new()), None);
        assert_eq!(
            SharingOffer::share_file(&file(1)?, CannotSee::default()),
            None
        );
        let unseen = UnsharedFileView {
            file: file(1)?,
            shared: false,
            can_stop: false,
        };
        assert_eq!(SharingOffer::stop_files(&bob, vec![unseen]), None);
        Ok(())
    }

    #[test]
    fn a_file_that_stays_visible_cannot_be_ticked() -> anyhow::Result<()> {
        let bob = ShareTarget::Member(Username::try_new("bob")?);
        let found = |number, can_stop| -> anyhow::Result<_> {
            Ok(UnsharedFileView {
                file: file(number)?,
                shared: true,
                can_stop,
            })
        };
        let offer = SharingOffer::stop_files(&bob, vec![found(1, true)?, found(2, false)?]);
        let disabled: Vec<_> = offer
            .iter()
            .flat_map(|offer| &offer.rows)
            .map(|asked| asked.row.disabled)
            .collect();
        assert_eq!(disabled, [false, true]);
        Ok(())
    }
}
