use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{CannotSee, ConfirmView, FileLeftOutView, RecordRef};
use myctx_types::{AclRole, MAX_BULK_ARCHIVE_IDS, RecordUuid, Sha256Hex};

use super::change::{AccessChange, Call, LOOK_AGAIN, ShareTarget, confirm_spec, not_confirmed};
use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::access::change_details::ConfirmDetails;
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal, TickList, TickRow};

#[derive(Debug, Clone, PartialEq, Eq)]
struct OfferRow {
    row: TickRow,
    file: RecordUuid,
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
    /// After a document was shared, for its files that the other side cannot see and the person may share.
    pub(super) fn share_files(with: &ShareTarget, files: Vec<FileLeftOutView>) -> Option<Self> {
        let rows: Vec<_> = files
            .into_iter()
            .filter(|found| !found.cannot_change)
            .map(|found| OfferRow {
                row: TickRow {
                    label: found.file.title,
                    note: String::new(),
                    sensitive: found.file.sensitive,
                    disabled: false,
                },
                file: found.file.id,
                with: with.clone(),
            })
            .collect();
        (!rows.is_empty()).then(|| Self {
            title: format!("Share its files with {} too?", with.as_str()),
            body: format!(
                "{0} can see this document, but not {1} on it. {0} can read the files that you tick.",
                with.as_str(),
                if rows.len() == 1 { "a file".to_string() } else { format!("{} files", rows.len()) },
            ),
            stop: false,
            rows,
        })
    }

    /// After a document is no longer shared, for its files that the other side still sees.
    pub(super) fn stop_files(with: &ShareTarget, files: Vec<FileLeftOutView>) -> Option<Self> {
        let rows: Vec<_> = files
            .into_iter()
            .map(|found| {
                let mut notes = Vec::new();
                if found.archived_at.is_some() {
                    notes.push("Archived".to_string());
                }
                if found.cannot_change {
                    notes.push(format!(
                        "It is not yours, or {} is an owner or sees it through a circle.",
                        with.as_str()
                    ));
                }
                let row = TickRow {
                    label: found.file.title,
                    note: notes.join(". "),
                    sensitive: found.file.sensitive,
                    disabled: found.cannot_change,
                };
                OfferRow {
                    row,
                    file: found.file.id,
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

/// The requests that are left, one for each person or circle.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Queue {
    stop: bool,
    next: VecDeque<(ShareTarget, Vec<RecordUuid>)>,
    /// For whom it is done already.
    done: Vec<ShareTarget>,
}

impl Queue {
    fn new(offer: SharingOffer, ticked: &BTreeSet<usize>) -> Self {
        let mut next: VecDeque<(ShareTarget, Vec<RecordUuid>)> = VecDeque::new();
        offer
            .rows
            .into_iter()
            .enumerate()
            .filter(|(number, _)| ticked.contains(number))
            .for_each(
                |(_, row)| match next.iter_mut().find(|(known, _)| *known == row.with) {
                    Some((_, ids)) => ids.push(row.file),
                    None => next.push_back((row.with, vec![row.file])),
                },
            );
        Self {
            stop: offer.stop,
            next,
            done: Vec::new(),
        }
    }

    /// Until everything is done, or one request fails.
    async fn run(
        &mut self,
        client: &ConsoleApi,
        mut seen: Option<Sha256Hex>,
    ) -> Result<(), ApiClientError> {
        while let Some((with, ids)) = self.next.front().cloned() {
            let change = if self.stop {
                AccessChange::Stop(with.clone())
            } else {
                AccessChange::Share(with.clone(), AclRole::Read)
            };
            Call::new(change, ids).send(client, seen.take()).await?;
            self.next.pop_front();
            self.done.push(with);
        }
        Ok(())
    }

    /// Who has it, if not everybody. If an answer got lost, `unknown`, nobody can say it for the next one.
    fn so_far(&self, unknown: bool) -> Option<String> {
        let names = |all: &mut dyn Iterator<Item = &ShareTarget>| {
            all.map(ShareTarget::as_str).collect::<Vec<_>>().join(", ")
        };
        let mut left = self.next.iter().map(|(with, _)| with);
        let done = names(&mut self.done.iter());
        if !unknown {
            let left = names(&mut left);
            return (!done.is_empty() && !left.is_empty())
                .then(|| format!("Shared with {done}, but not with {left}."));
        }
        let now = left.next()?.as_str();
        let left = names(&mut left);
        let mut said = Vec::new();
        said.extend((!done.is_empty()).then(|| format!("Shared with {done}.")));
        said.push(if self.stop {
            format!("It is not known if {now} can still see them.")
        } else {
            format!("It is not known if {now} can see it now.")
        });
        said.extend((!left.is_empty()).then(|| format!("Not shared with {left}.")));
        Some(said.join(" "))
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
    // What the server asks before the first request that is left.
    let asked = RwSignal::new(Option::<(ConfirmView, Queue)>::None);
    Effect::new(move || {
        offer.track();
        ticked.set(BTreeSet::new());
    });

    let run = move |mut queue: Queue, seen: Option<Sha256Hex>| {
        if busy.get_untracked() {
            return;
        }
        let (Some(client), Some(alive_tok)) = (api_store.try_get_value(), alive.token()) else {
            return;
        };
        busy.set(true);
        let confirmed = seen.is_some().then_some(queue.next.len());
        spawn_local(async move {
            let res = queue.run(&client, seen).await;
            // Who left the page still learns what came of it.
            let on_page = alive_tok.load(Ordering::Acquire);
            if on_page {
                busy.set(false);
            }
            let Err(err) = res else {
                let _ = on_flash.try_run(FlashMessage::ok(if queue.stop {
                    "Stopped sharing the files."
                } else {
                    "Shared."
                }));
                if on_page {
                    offer.set(None);
                    asked.set(None);
                }
                let _ = on_done.try_run(());
                return;
            };
            let so_far = queue.so_far(err.ambiguous);
            let started = so_far.is_some();
            let mut why = err.message.clone();
            if let Some(look) = err.to_confirm() {
                if on_page {
                    offer.set(None);
                    if confirmed == Some(queue.next.len()) {
                        let _ = on_flash.try_run(FlashMessage::err(LOOK_AGAIN));
                    }
                    asked.set(Some((look, queue)));
                    return;
                }
                why = not_confirmed(&look);
            }
            let sign_in = err.requires_auth_redirect();
            if started || !sign_in {
                let message =
                    so_far.map_or_else(|| why.clone(), |so_far| format!("{so_far} {why}"));
                let _ = on_flash.try_run(FlashMessage::err(message));
            }
            if started || on_page && asked.with_untracked(Option::is_some) {
                if on_page {
                    offer.set(None);
                    asked.set(None);
                }
                let _ = on_done.try_run(());
            }
            if sign_in {
                let _ = on_auth_err.try_run(err);
            }
        });
    };

    let share = Callback::new(move |()| {
        if let Some(offer) = offer.get_untracked() {
            run(
                ticked.with_untracked(|ticked| Queue::new(offer, ticked)),
                None,
            );
        }
    });
    let confirm = Callback::new(move |()| {
        if let Some((look, queue)) = asked.get_untracked() {
            run(queue, look.change.seen);
        }
    });
    let cancel = Callback::new(move |()| {
        let so_far =
            asked.with_untracked(|asked| asked.as_ref().and_then(|(_, queue)| queue.so_far(false)));
        asked.set(None);
        if let Some(so_far) = so_far {
            let _ = on_flash.try_run(FlashMessage::ok(so_far));
            let _ = on_done.try_run(());
        }
    });

    move || {
        if let Some((look, queue)) = asked.get() {
            let label = if queue.stop { "Stop sharing" } else { "Share" };
            return Some(
                view! {
                    <ConfirmModal
                        spec=confirm_spec(&look, label)
                        busy=busy.into()
                        on_confirm=confirm
                        on_cancel=cancel
                    >
                        <ConfirmDetails look />
                    </ConfirmModal>
                }
                .into_any(),
            );
        }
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
                    on_confirm=share
                    on_cancel=Callback::new(move |()| offer.set(None))
                >
                    <TickList
                        legend=if asked.stop { "Stop sharing" } else { "Share" }
                        rows=rows
                        ticked=ticked
                        limit=MAX_BULK_ARCHIVE_IDS
                        busy=busy
                    />
                </ConfirmModal>
            }
            .into_any()
        })
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::{CircleName, Username};

    use super::*;

    fn file(number: u128) -> anyhow::Result<RecordRef> {
        Ok(RecordRef {
            id: RecordUuid::from_non_nil(uuid::Uuid::from_u128(number))?,
            title: format!("scan-{number}.pdf"),
            sensitive: false,
        })
    }

    fn left_out(number: u128, cannot_change: bool) -> anyhow::Result<FileLeftOutView> {
        Ok(FileLeftOutView {
            file: file(number)?,
            archived_at: None,
            cannot_change,
        })
    }

    #[test]
    fn nothing_is_asked_without_a_file_or_a_person() -> anyhow::Result<()> {
        let bob = ShareTarget::Member(Username::try_new("bob")?);
        assert_eq!(SharingOffer::share_files(&bob, Vec::new()), None);
        assert_eq!(
            SharingOffer::share_files(&bob, vec![left_out(1, true)?]),
            None
        );
        assert_eq!(
            SharingOffer::share_file(&file(1)?, CannotSee::default()),
            None
        );
        assert_eq!(SharingOffer::stop_files(&bob, Vec::new()), None);
        Ok(())
    }

    #[test]
    fn a_file_that_stays_visible_cannot_be_ticked() -> anyhow::Result<()> {
        let bob = ShareTarget::Member(Username::try_new("bob")?);
        let files = vec![left_out(1, false)?, left_out(2, true)?];
        let offer = SharingOffer::stop_files(&bob, files);
        let disabled: Vec<_> = offer
            .iter()
            .flat_map(|offer| &offer.rows)
            .map(|asked| asked.row.disabled)
            .collect();
        assert_eq!(disabled, [false, true]);
        Ok(())
    }

    #[test]
    fn one_request_is_for_one_person_or_circle() -> anyhow::Result<()> {
        let bob = Username::try_new("bob")?;
        let family = CircleName::try_new("family")?;
        let cannot_see = CannotSee {
            members: vec![bob.clone()],
            circles: vec![family.clone()],
        };
        let scan = file(1)?;
        let offer = SharingOffer::share_file(&scan, cannot_see);
        let mut queue = offer
            .map(|offer| Queue::new(offer, &BTreeSet::from([0, 1])))
            .ok_or_else(|| anyhow::anyhow!("no offer"))?;
        let (bob, family) = (ShareTarget::Member(bob), ShareTarget::Circle(family));
        assert_eq!(
            queue.next,
            [(bob.clone(), vec![scan.id]), (family, vec![scan.id])]
        );
        assert_eq!(queue.so_far(false), None);
        assert_eq!(
            queue.so_far(true).as_deref(),
            Some("It is not known if bob can see it now. Not shared with family.")
        );
        queue.next.pop_front();
        queue.done.push(bob);
        assert_eq!(
            queue.so_far(false).as_deref(),
            Some("Shared with bob, but not with family.")
        );
        assert_eq!(
            queue.so_far(true).as_deref(),
            Some("Shared with bob. It is not known if family can see it now.")
        );
        Ok(())
    }
}
