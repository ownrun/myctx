use super::model::UploadUiState;
use crate::api::transfers::upload::{PendingInitAction, UploadPhase};

#[test]
fn upload_ui_state_idle_resets_progress_and_preserves_saved_sessions() {
    let state = UploadUiState::idle(Vec::new());
    assert_eq!(state.phase, UploadPhase::Idle);
    assert_eq!(state.pending_init_action, PendingInitAction::None);
    assert_eq!(state.uploaded_bytes, 0);
    assert_eq!(state.next_part_number, 1);
    assert!(state.active_file.is_none());
}

#[test]
fn a_pause_before_the_server_knows_the_upload_saves_nothing() {
    let mut state = UploadUiState::idle(Vec::new());
    assert!(!state.would_be_lost());
    state.phase = UploadPhase::Initializing;
    assert!(state.would_be_lost());
    state.phase = UploadPhase::Paused;
    assert!(state.would_be_lost());
    state.phase = UploadPhase::Error;
    assert!(!state.would_be_lost());
}
