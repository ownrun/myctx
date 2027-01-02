use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{AccessChangedResponse, AclRole, CircleAccess};
use myctx_console_api::records::AttachedRecordView;
use myctx_types::{CircleName, RecordKind, RecordUuid, Sha256Hex, SpaceName, Username};

use crate::pages::access::sharing::change::{
    AccessChange, Call, LOOK_AGAIN, ShareTarget, not_confirmed,
};
use crate::pages::access::sharing::model::{Pending, role_of};
use crate::pages::access::sharing::offer::SharingOffer;
use crate::pages::access::sharing::state::AccessState;
use crate::pages::records::attachments::shown;
use crate::routes::FlashMessage;

impl AccessState {
    /// Known people and active circles, with their members for those who have access through a circle.
    pub(super) fn load_circles(self) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        spawn_local(async move {
            let res = client.circles(false).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = self.set_known_users.try_set(resp.known_users);
                    let _ = self.set_all_circles.try_set(resp.circles);
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = self.on_auth_err.try_run(err);
                        return;
                    }
                    let _ = self.on_flash.try_run(FlashMessage::err(
                        "Could not load circles. People with access through circles may be missing.",
                    ));
                }
            }
        });
    }

    fn finished(
        self,
        change: AccessChange,
        answer: AccessChangedResponse,
        open: (RecordUuid, RecordKind),
        here: bool,
    ) {
        let AccessChangedResponse {
            records,
            files_left_out,
            ..
        } = answer;
        let (id, kind) = open;
        let done = match &change {
            AccessChange::Share(ShareTarget::Member(_), _) => "Member added.".to_string(),
            AccessChange::Share(ShareTarget::Circle(_), _) => "Circle linked.".to_string(),
            AccessChange::SetRole(ShareTarget::Member(_), _) => "Updated member role.".to_string(),
            AccessChange::SetRole(ShareTarget::Circle(_), _) => {
                "Updated circle access.".to_string()
            }
            AccessChange::Stop(ShareTarget::Member(_)) => "Removed member.".to_string(),
            AccessChange::Stop(ShareTarget::Circle(_)) => "Unlinked circle.".to_string(),
            AccessChange::Leave => "You left.".to_string(),
            AccessChange::Move(_) => format!("Moved {} to new space.", kind.as_str()),
        };
        let _ = self.on_flash.try_run(FlashMessage::ok(done));
        let _ = self.on_changed.try_run(());
        if records
            .iter()
            .any(|record| record.id == id && record.revision.is_none())
        {
            let _ = self.on_lost.try_run(());
            return;
        }
        let _ = self.changed.try_set_value(true);
        let _ = self.on_reload_doc.try_run(());
        if !here {
            return;
        }
        match change {
            AccessChange::Share(with, _) => {
                self.offer
                    .set(SharingOffer::share_files(&with, files_left_out));
                match with {
                    ShareTarget::Member(_) => {
                        self.set_member_name.set(String::new());
                        self.set_member_role.set(AclRole::Read);
                    }
                    ShareTarget::Circle(_) => {
                        self.set_circle_name.set(String::new());
                        self.set_circle_access.set(CircleAccess::Write);
                    }
                }
            }
            AccessChange::Stop(with) => self
                .offer
                .set(SharingOffer::stop_files(&with, files_left_out)),
            _ => {}
        }
    }

    /// The first time without `seen`. If the server asks something, the person sees it and confirms it.
    fn send(self, call: Call, seen: Option<Sha256Hex>) {
        if self.busy.get_untracked() {
            return;
        }
        let (Some(client), Some(alive_tok)) = (self.api_store.try_get_value(), self.alive.token())
        else {
            return;
        };
        self.running.set(Some(call.change.clone()));
        self.set_panel_error.set(None);
        let confirmed = seen.is_some();
        let open = self.doc.with_untracked(|d| (d.id, d.kind));
        spawn_local(async move {
            let res = call.clone().send(&client, seen).await;
            // Who left the panel still learns what came of it, and the page and the lists show it.
            let here = alive_tok.load(Ordering::Acquire);
            if here {
                self.running.set(None);
                self.pending.set(None);
            }
            let err = match res {
                Ok(answer) => return self.finished(call.change, answer, open, here),
                Err(err) => err,
            };
            if let Some(look) = err.to_confirm() {
                if !here {
                    let _ = self
                        .on_flash
                        .try_run(FlashMessage::err(not_confirmed(&look)));
                    return;
                }
                if confirmed {
                    let _ = self.on_flash.try_run(FlashMessage::err(LOOK_AGAIN));
                }
                self.pending
                    .set(Some(Pending::Confirm(call, Box::new(look))));
                return;
            }
            if err.requires_auth_redirect() {
                let _ = self.on_auth_err.try_run(err);
                return;
            }
            let out_of_date = err.is_out_of_date() || err.ambiguous;
            if here && matches!(call.change, AccessChange::Move(_)) {
                self.set_panel_error.set(Some(err.message));
            } else {
                let _ = self.on_flash.try_run(FlashMessage::err(err.message));
            }
            if out_of_date {
                let _ = self.on_changed.try_run(());
                let _ = self.on_reload_doc.try_run(());
            }
        });
    }

    pub(super) fn change_one(self, change: AccessChange) {
        self.send(
            Call::new(change, vec![self.doc.with_untracked(|d| d.id)]),
            None,
        );
    }

    fn move_all(self, space: SpaceName, revision: i32, files: &[AttachedRecordView]) {
        let (ids, expected_revisions) = shown((self.doc.with_untracked(|d| d.id), revision), files);
        let call = Call {
            change: AccessChange::Move(space),
            ids,
            expected_revisions,
        };
        self.send(call, None);
    }

    pub(super) fn move_space(self) {
        if !self.can_share.get_untracked() {
            return;
        }
        let Some(space) = self.target_space.get_untracked() else {
            return;
        };
        let doc_now = self.doc.get_untracked();
        let revision = doc_now.revision;
        if space == doc_now.space {
            self.set_panel_error.set(Some(format!(
                "This {} is already in that space.",
                doc_now.kind.as_str()
            )));
        } else if doc_now.files.is_empty() {
            self.move_all(space, revision, &[]);
        } else {
            self.pending
                .set(Some(Pending::MoveWithFiles { space, revision }));
        }
    }

    pub(super) fn add_member(self) {
        if !self.can_share.get_untracked() {
            return;
        }
        match Username::parse_normalized(&self.member_name.get_untracked()) {
            Ok(member) => self.change_one(AccessChange::Share(
                ShareTarget::Member(member),
                self.member_role.get_untracked(),
            )),
            Err(err) => {
                let _ = self.on_flash.try_run(FlashMessage::err(err.to_string()));
            }
        }
    }

    pub(super) fn link_circle(self) {
        if !self.can_share.get_untracked() {
            return;
        }
        match CircleName::try_new(self.circle_name.get_untracked()) {
            Ok(circle) => self.change_one(AccessChange::Share(
                ShareTarget::Circle(circle),
                role_of(self.circle_access.get_untracked()),
            )),
            Err(err) => {
                let _ = self.on_flash.try_run(FlashMessage::err(err.to_string()));
            }
        }
    }

    pub(super) fn confirm_pending(self) {
        match self.pending.get_untracked() {
            Some(Pending::MoveWithFiles { space, revision }) => {
                self.also
                    .with_untracked(|files| self.move_all(space, revision, files));
            }
            Some(Pending::Stop(with)) => self.change_one(AccessChange::Stop(with)),
            Some(Pending::Confirm(call, look)) => self.send(call, look.change.seen),
            None => {}
        }
    }
}
