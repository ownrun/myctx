mod access_changes;
mod another_system;
mod approvals;
mod circles_and_links;
mod connected_account_costs;
mod connected_accounts_and_preview;
mod connected_files;
mod console_circles_api;
mod console_reads;
mod core_flows;
mod email_and_archive;
mod file_text;
mod imports;
mod mail_changes;
mod mail_drafts;
mod passwords;
mod protocol;
mod reading;
mod saving;
mod sharing;
mod trash;

use anyhow::Result;
use myctx_api_tests::{with_configured_server, with_server};
use myctx_connector_api::Login;
use myctx_database::Caller;
use myctx_database::connected_accounts::logins::LoginBinding;
use myctx_test_server::fixtures::{TestServer, json_str};
use myctx_types::{ConnectedAccountEndpoint, ConnectedAccountUuid, ConnectorKind, EffectiveScopes};
use serde_json::json;
use uuid::Uuid;

/// These accounts only give imported records their external keys. No sync runs.
async fn imported_account(
    env: &TestServer,
    name: &str,
    kind: ConnectorKind,
    endpoint: &str,
    config: serde_json::Value,
) -> Result<Uuid> {
    let id = ConnectedAccountUuid::now_v7();
    let binding = LoginBinding::new(
        id,
        env.alice_id,
        &ConnectedAccountEndpoint::of(kind, endpoint),
    );
    let login = binding.seal(&env.keys, Login::of(&json!({}))?.as_ref())?;
    sqlx::query(
        "INSERT INTO ingest.connected_accounts (id, owner_user_id, name, kind, config, login)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id.as_uuid())
    .bind(env.alice_id.as_uuid())
    .bind(name)
    .bind(kind.as_str())
    .bind(config)
    .bind(login.as_bytes())
    .execute(&env.ephemeral_admin_pool)
    .await?;
    Ok(id.into_uuid())
}

async fn imported_mailbox(env: &TestServer) -> Result<Uuid> {
    imported_account(
        env,
        "Mail",
        ConnectorKind::Imap,
        "imap.example.com:993:implicit",
        json!({}),
    )
    .await
}

#[expect(clippy::disallowed_methods, reason = "a caller of the test")]
fn alice_with(env: &TestServer, scopes: EffectiveScopes) -> Caller {
    Caller::new(env.alice_id, scopes, "test")
}

async fn archived_document(env: &TestServer, token: &str) -> Result<String> {
    let doc = env
        .tool_ok(
            token,
            "save_record",
            json!({
                "title":"Archived", "reason":"create archive fixture"
            }),
        )
        .await?;
    let id = json_str(&doc, "id")?;
    env.tool_ok(
        token,
        "manage_record",
        json!({
            "ids": [id], "action":"archive", "reason":"archive fixture"
        }),
    )
    .await?;
    Ok(id.to_owned())
}

#[tokio::test]
async fn tools_and_orient() -> Result<()> {
    with_server(async |env| core_flows::tools_and_orient(env, &env.alice_jwt()?).await).await
}

#[tokio::test]
async fn saving_a_document() -> Result<()> {
    with_server(async |env| {
        core_flows::saving_a_document(env, &env.alice_jwt()?, &env.bob_jwt()?).await
    })
    .await
}

#[tokio::test]
async fn who_may_save() -> Result<()> {
    with_server(async |env| saving::who_may_save(env).await).await
}

#[tokio::test]
async fn a_text_of_a_million_characters() -> Result<()> {
    with_server(async |env| saving::a_long_text(env).await).await
}

#[tokio::test]
async fn a_part_of_a_long_text() -> Result<()> {
    with_server(async |env| saving::a_part_of_a_long_text(env).await).await
}

#[tokio::test]
async fn a_part_of_a_sensitive_text() -> Result<()> {
    with_server(async |env| saving::a_part_of_a_sensitive_text(env).await).await
}

#[tokio::test]
async fn a_part_of_a_sensitive_file_description() -> Result<()> {
    with_server(async |env| saving::a_part_of_a_sensitive_file_description(env).await).await
}

#[tokio::test]
async fn saving_sensitive_records() -> Result<()> {
    with_server(async |env| saving::sensitive_records_need_an_approval(env).await).await
}

#[tokio::test]
async fn assistants_mark_as_sensitive() -> Result<()> {
    with_server(async |env| saving::assistants_mark_as_sensitive(env).await).await
}

#[tokio::test]
async fn marking_what_the_assistant_loses() -> Result<()> {
    with_server(async |env| saving::marking_what_the_assistant_loses(env).await).await
}

#[tokio::test]
async fn earlier_versions_come_back() -> Result<()> {
    with_server(async |env| saving::earlier_versions_come_back(env).await).await
}

#[tokio::test]
async fn notebooks_are_a_connected_account_too() -> Result<()> {
    with_server(async |env| another_system::notebooks(env).await).await
}

#[tokio::test]
async fn a_password_manager() -> Result<()> {
    // One after the other, because they count the same calls to the other server.
    with_server(async |env| passwords::the_list_of_a_password_manager(env).await).await?;
    with_server(async |env| passwords::an_assistant_finds_a_login(env).await).await?;
    with_server(async |env| passwords::an_assistant_gets_one_secret(env).await).await
}

#[tokio::test]
async fn work_for_connected_accounts() -> Result<()> {
    with_server(async |env| connected_account_costs::work_for_connected_accounts(env).await).await
}

#[test]
fn another_thread_logs_first() -> Result<()> {
    connected_account_costs::another_thread_logs_first()
}

#[tokio::test]
async fn import_keys() -> Result<()> {
    with_server(async |env| saving::import_keys(env).await).await
}

#[tokio::test]
async fn detaching_a_sensitive_file() -> Result<()> {
    with_server(async |env| saving::detaching_a_sensitive_file(env).await).await
}

#[tokio::test]
async fn removing_an_import_key() -> Result<()> {
    with_server(async |env| saving::removing_an_import_key(env).await).await
}

#[tokio::test]
async fn a_key_removed_during_a_save() -> Result<()> {
    with_server(async |env| saving::a_key_removed_during_a_save(env).await).await
}

#[tokio::test]
async fn console_creates_documents() -> Result<()> {
    with_server(async |env| saving::console_creates_documents(env).await).await
}

#[tokio::test]
async fn console_edits() -> Result<()> {
    with_server(async |env| saving::console_edits(env).await).await
}

#[tokio::test]
async fn versions() -> Result<()> {
    with_server(async |env| saving::versions(env).await).await
}

#[tokio::test]
async fn versions_of_a_file() -> Result<()> {
    with_server(async |env| saving::versions_of_a_file(env).await).await
}

#[tokio::test]
async fn moving_a_sensitive_document() -> Result<()> {
    with_server(async |env| {
        core_flows::moving_a_sensitive_document(
            env,
            &env.alice_jwt()?,
            &env.bob_jwt()?,
            &env.kid_jwt()?,
        )
        .await
    })
    .await
}

#[tokio::test]
async fn questions_and_approvals() -> Result<()> {
    with_server(async |env| approvals::questions_and_approvals(env).await).await
}

#[tokio::test]
async fn an_answer_for_each_record() -> Result<()> {
    with_server(async |env| approvals::an_answer_for_each_record(env).await).await
}

#[tokio::test]
async fn unidentified_apps() -> Result<()> {
    with_server(async |env| approvals::unidentified_apps(env).await).await
}

#[tokio::test]
async fn pages_for_the_person() -> Result<()> {
    with_server(async |env| approvals::pages_for_the_person(env).await).await
}

#[tokio::test]
async fn what_assistants_did() -> Result<()> {
    with_server(async |env| approvals::what_assistants_did(env).await).await
}

#[tokio::test]
async fn assistants_of_a_record() -> Result<()> {
    with_server(async |env| approvals::assistants_of_a_record(env).await).await
}

#[tokio::test]
async fn levels_without_asking() -> Result<()> {
    with_server(async |env| approvals::levels_without_asking(env).await).await
}

#[tokio::test]
async fn editing_below_its_level() -> Result<()> {
    with_server(async |env| approvals::editing_below_its_level(env).await).await
}

#[tokio::test]
async fn working_on_a_selection() -> Result<()> {
    with_server(async |env| approvals::working_on_a_selection(env).await).await
}

#[tokio::test]
async fn asking_needs_a_scope() -> Result<()> {
    with_server(async |env| approvals::asking_needs_a_scope(env).await).await
}

#[tokio::test]
async fn approvals_need_access() -> Result<()> {
    with_server(async |env| approvals::approvals_need_access(env).await).await
}

#[tokio::test]
async fn approved_records_open() -> Result<()> {
    with_server(async |env| approvals::approved_records_open(env).await).await
}

#[tokio::test]
async fn agent_names_and_limits() -> Result<()> {
    with_server(async |env| approvals::agent_names_and_limits(env).await).await
}

#[tokio::test]
async fn opened_sensitive_records_are_recorded() -> Result<()> {
    with_server(async |env| approvals::opened_records_are_recorded(env).await).await
}

#[tokio::test]
async fn new_agents_start_limited() -> Result<()> {
    with_server(async |env| approvals::new_agents_start_limited(env).await).await
}

#[tokio::test]
async fn uploads_downloads_and_inline_files() -> Result<()> {
    with_server(async |env| {
        let alice = env.alice_jwt()?;
        let (id, uuid) = core_flows::file_transfers(env, &alice, &env.bob_jwt()?).await?;
        core_flows::inline_files_and_archive(env, &alice, &id, uuid).await
    })
    .await
}

#[tokio::test]
async fn connected_account_sync_and_preview() -> Result<()> {
    with_server(async |env| {
        let (alice, bob) = (env.alice_jwt()?, env.bob_jwt()?);
        connected_accounts_and_preview::connected_accounts_ui_and_sync(env, alice, &bob).await
    })
    .await
}

#[tokio::test]
async fn circles_and_access() -> Result<()> {
    with_server(async |env| {
        let alice = env.alice_jwt()?;
        let archived = archived_document(env, &alice).await?;
        circles_and_links::circles_and_acls(
            env,
            &alice,
            &env.bob_jwt()?,
            &env.kid_jwt()?,
            &archived,
        )
        .await
    })
    .await
}

#[tokio::test]
async fn direct_and_raw_uploads() -> Result<()> {
    with_server(async |env| {
        let alice = env.alice_jwt()?;
        let archived = archived_document(env, &alice).await?;
        let family = env
            .tool_ok(
                &alice,
                "save_record",
                json!({
                    "space":"family","title":"Family upload","reason":"test upload scope"
                }),
            )
            .await?;
        circles_and_links::mcp_uploads(
            env,
            &alice,
            &env.bob_jwt()?,
            &env.kid_jwt()?,
            json_str(&family, "id")?,
            &archived,
        )
        .await
    })
    .await
}

#[tokio::test]
async fn keys_in_a_circle() -> Result<()> {
    with_server(async |env| {
        circles_and_links::keys_in_a_circle(env, &env.alice_jwt()?, &env.bob_jwt()?).await
    })
    .await
}

#[tokio::test]
async fn document_links() -> Result<()> {
    with_server(async |env| {
        circles_and_links::document_links(env, &env.alice_jwt()?, &env.bob_jwt()?).await
    })
    .await
}

#[tokio::test]
async fn on_demand_imports() -> Result<()> {
    with_server(async |env| {
        let alice = env.alice_jwt()?;
        let (dossier, exhibit) = circles_and_links::family_documents(env, &alice).await?;
        let bob = env.bob_jwt()?;
        email_and_archive::on_demand_email(env, &alice, &bob, &dossier, &exhibit).await
    })
    .await
}

#[tokio::test]
async fn sync_after_deleting() -> Result<()> {
    with_server(async |env| imports::sync_after_deleting(env).await).await
}

#[tokio::test]
async fn sync_goes_on_where_it_stopped() -> Result<()> {
    with_server(async |env| imports::sync_goes_on_where_it_stopped(env).await).await
}

#[tokio::test]
async fn a_failed_sync_points_to_the_last_error() -> Result<()> {
    with_server(async |env| imports::a_failed_sync_points_to_the_last_error(env).await).await
}

#[tokio::test]
async fn a_refused_login_stops_only_automatic_sync() -> Result<()> {
    with_server(async |env| imports::a_refused_login_stops_only_automatic_sync(env).await).await
}

#[tokio::test]
async fn items_of_deleted_records() -> Result<()> {
    with_server(async |env| imports::items_of_deleted_records(env).await).await
}

#[tokio::test]
async fn an_upgrade_from_old_names() -> Result<()> {
    with_server(async |env| imports::an_upgrade_from_old_names(env).await).await
}

#[tokio::test]
async fn known_conversations() -> Result<()> {
    with_server(async |env| imports::known_conversations(env).await).await
}

#[tokio::test]
async fn replies_to_changed_conversations() -> Result<()> {
    with_server(async |env| imports::replies_to_changed_conversations(env).await).await
}

#[tokio::test]
async fn assistants_that_import() -> Result<()> {
    with_server(async |env| imports::assistants_that_import(env).await).await
}

#[tokio::test]
async fn a_whole_thread() -> Result<()> {
    with_server(async |env| imports::a_whole_thread(env).await).await
}

#[tokio::test]
async fn only_the_selected_mails_move_once() -> Result<()> {
    with_server(async |env| mail_changes::only_the_selected_mails_move_once(env).await).await
}

#[tokio::test]
async fn a_denial_covers_the_mailbox() -> Result<()> {
    with_server(async |env| mail_changes::a_denial_covers_the_mailbox(env).await).await
}

#[tokio::test]
async fn a_mailbox_without_a_trash_folder_needs_a_manual_move() -> Result<()> {
    with_server(async |env| {
        mail_changes::a_mailbox_without_a_trash_folder_needs_a_manual_move(env).await
    })
    .await
}

#[tokio::test]
async fn mails_go_to_the_archive_and_back() -> Result<()> {
    with_server(async |env| mail_changes::mails_go_to_the_archive_and_back(env).await).await
}

#[tokio::test]
async fn copies_of_a_mail_go_back_to_their_own_folders() -> Result<()> {
    with_server(async |env| mail_changes::copies_of_a_mail_go_back_to_their_own_folders(env).await)
        .await
}

#[tokio::test]
async fn a_move_ends_without_its_caller() -> Result<()> {
    with_server(async |env| mail_changes::a_move_ends_without_its_caller(env).await).await
}

#[tokio::test]
async fn a_draft_is_saved_and_shown() -> Result<()> {
    with_server(async |env| mail_drafts::a_draft_is_saved_and_shown(env).await).await
}

#[tokio::test]
async fn an_answer_is_a_draft_too() -> Result<()> {
    with_server(async |env| mail_drafts::an_answer_is_a_draft_too(env).await).await
}

#[tokio::test]
async fn a_draft_ends_without_its_caller() -> Result<()> {
    with_server(async |env| mail_drafts::a_draft_ends_without_its_caller(env).await).await
}

#[tokio::test]
async fn a_refused_answer_says_nothing_about_the_mail() -> Result<()> {
    with_server(async |env| mail_drafts::a_refused_answer_says_nothing_about_the_mail(env).await)
        .await
}

#[tokio::test]
async fn who_may_save_a_draft() -> Result<()> {
    with_server(async |env| mail_drafts::who_may_save_a_draft(env).await).await
}

#[tokio::test]
async fn who_may_change_a_mailbox() -> Result<()> {
    with_server(async |env| mail_changes::who_may_change_a_mailbox(env).await).await
}

#[tokio::test]
async fn records_count_for_a_moved_mail() -> Result<()> {
    with_server(async |env| mail_changes::records_count_for_a_moved_mail(env).await).await
}

#[tokio::test]
async fn settings_count_when_the_mailbox_answers() -> Result<()> {
    with_server(async |env| imports::settings_count_when_the_mailbox_answers(env).await).await
}

#[tokio::test]
async fn originals_of_sensitive_records() -> Result<()> {
    with_server(async |env| imports::originals_of_sensitive_records(env).await).await
}

#[tokio::test]
async fn archive_and_restore() -> Result<()> {
    with_server(async |env| {
        email_and_archive::archive_restore(env, &env.alice_jwt()?, &env.bob_jwt()?).await
    })
    .await
}

#[tokio::test]
async fn console_and_mcp_sharing() -> Result<()> {
    with_server(async |env| {
        console_circles_api::circles_and_access_ui(
            env,
            &env.alice_jwt()?,
            &env.bob_jwt()?,
            &env.kid_jwt()?,
        )
        .await
    })
    .await
}

#[tokio::test]
async fn files_stay_out_of_document_lists() -> Result<()> {
    with_server(async |env| reading::files_stay_out_of_document_lists(env).await).await
}

#[tokio::test]
async fn prefixes_filter_lists() -> Result<()> {
    with_server(async |env| reading::prefixes_filter_lists(env).await).await
}

#[tokio::test]
async fn finding_and_reading() -> Result<()> {
    with_server(async |env| reading::finding_and_reading(env).await).await
}

#[tokio::test]
async fn sign_in_rights_for_files() -> Result<()> {
    with_server(async |env| reading::sign_in_rights_for_files(env).await).await
}

#[tokio::test]
async fn many_files() -> Result<()> {
    with_server(async |env| reading::many_files(env).await).await
}

#[tokio::test]
async fn pages_and_versions() -> Result<()> {
    with_server(async |env| reading::pages_and_versions(env).await).await
}

#[tokio::test]
async fn lists_hide_sensitive_descriptions() -> Result<()> {
    with_server(async |env| reading::lists_hide_sensitive_descriptions(env).await).await
}

#[tokio::test]
async fn pages_of_files() -> Result<()> {
    with_server(async |env| reading::pages_of_files(env).await).await
}

#[tokio::test]
async fn console_previews() -> Result<()> {
    with_server(async |env| Box::pin(console_reads::console_previews(env)).await).await
}

#[tokio::test]
async fn owner_actions_by_kind() -> Result<()> {
    with_server(async |env| sharing::owner_actions(env).await).await
}

#[tokio::test]
async fn sharing_at_once() -> Result<()> {
    with_server(async |env| sharing::sharing_at_once(env).await).await
}

#[tokio::test]
async fn only_an_owner_can_share() -> Result<()> {
    with_server(sharing::only_an_owner_can_share).await
}

#[tokio::test]
async fn asking_for_a_change() -> Result<()> {
    with_server(async |env| sharing::asking_for_a_change(env).await).await
}

#[tokio::test]
async fn asking_about_assistants() -> Result<()> {
    with_server(async |env| sharing::asking_about_assistants(env).await).await
}

#[tokio::test]
async fn asking_for_another_level() -> Result<()> {
    with_server(async |env| sharing::asking_for_another_level(env).await).await
}

#[tokio::test]
async fn sharing_a_document_with_its_files() -> Result<()> {
    with_server(async |env| sharing::a_document_with_its_files(env).await).await
}

#[tokio::test]
async fn changing_several_records() -> Result<()> {
    with_server(async |env| sharing::changing_several(env).await).await
}

#[tokio::test]
async fn records_in_the_trash() -> Result<()> {
    with_server(async |env| trash::records_in_the_trash(env).await).await
}

#[tokio::test]
async fn a_deleted_record_is_like_none() -> Result<()> {
    with_server(async |env| trash::an_assistant_cannot_tell(env).await).await
}

#[tokio::test]
async fn several_records_in_the_trash() -> Result<()> {
    with_server(async |env| trash::several_at_once(env).await).await
}

#[tokio::test]
async fn an_assistant_asks_to_delete() -> Result<()> {
    with_server(async |env| trash::an_assistant_asks_to_delete(env).await).await
}

#[tokio::test]
async fn an_assistant_asks_to_delete_a_version() -> Result<()> {
    with_server(async |env| trash::an_assistant_asks_to_delete_a_version(env).await).await
}

#[tokio::test]
async fn an_assistant_never_deletes_for_good() -> Result<()> {
    with_server(async |env| trash::an_assistant_never_deletes_for_good(env).await).await
}

#[tokio::test]
async fn a_deletion_names_the_documents_that_lose_the_file() -> Result<()> {
    with_server(async |env| trash::a_deletion_names_the_documents_that_lose_the_file(env).await)
        .await
}

#[tokio::test]
async fn a_deletion_waits_for_new_readers() -> Result<()> {
    with_server(async |env| trash::a_deletion_waits_for_new_readers(env).await).await
}

#[tokio::test]
async fn delete_now_with_another_owner() -> Result<()> {
    with_server(async |env| trash::delete_now_with_another_owner(env).await).await
}

#[tokio::test]
async fn who_can_open_after_a_restore() -> Result<()> {
    with_server(async |env| trash::who_can_open_after_a_restore(env).await).await
}

#[tokio::test]
async fn an_earlier_version_in_the_trash() -> Result<()> {
    with_server(async |env| trash::an_earlier_version_in_the_trash(env).await).await
}

#[tokio::test]
async fn attaching_a_file() -> Result<()> {
    with_server(async |env| sharing::attaching(env).await).await
}

#[tokio::test]
async fn archived_and_deleted() -> Result<()> {
    with_server(async |env| reading::archived_and_deleted(env).await).await
}

#[tokio::test]
async fn text_of_files() -> Result<()> {
    with_server(async |env| file_text::text_of_files(env).await).await
}

#[tokio::test]
async fn first_version_of_an_old_file() -> Result<()> {
    with_server(async |env| file_text::first_version_of_an_old_file(env).await).await
}

#[tokio::test]
async fn details_of_files() -> Result<()> {
    with_server(async |env| file_text::details_of_files(env).await).await
}

#[tokio::test]
async fn overdue_travel() -> Result<()> {
    with_server(async |env| file_text::overdue_travel(env).await).await
}

#[tokio::test]
async fn many_at_once() -> Result<()> {
    with_server(async |env| sharing::many_at_once(env).await).await
}

#[tokio::test]
async fn approvals_are_locked_in_one_order() -> Result<()> {
    with_server(async |env| sharing::approvals_are_locked_in_one_order(env).await).await
}

#[tokio::test]
async fn leaving_a_circle_locks_approvals_in_order() -> Result<()> {
    with_server(async |env| sharing::leaving_a_circle_locks_approvals_in_order(env).await).await
}

#[tokio::test]
async fn moving_locks_the_circle_first() -> Result<()> {
    with_server(async |env| sharing::moving_locks_the_circle_first(env).await).await
}

#[tokio::test]
async fn the_owner_of_a_circle_locks_in_order() -> Result<()> {
    with_server(async |env| sharing::the_owner_of_a_circle_locks_in_order(env).await).await
}

#[tokio::test]
async fn taking_one_access_away_locks_the_record_first() -> Result<()> {
    with_server(async |env| sharing::taking_one_access_away_locks_the_record_first(env).await).await
}

#[tokio::test]
async fn a_new_owner_tries_again() -> Result<()> {
    with_server(async |env| sharing::a_new_owner_tries_again(env).await).await
}

#[tokio::test]
async fn assistants_change_several_records() -> Result<()> {
    with_server(async |env| sharing::assistants_change_several(env).await).await
}

#[tokio::test]
async fn an_account_has_a_setting_for_assistants() -> Result<()> {
    with_server(async |env| imports::an_account_has_a_setting_for_assistants(env).await).await
}

#[tokio::test]
async fn a_search_in_many_accounts() -> Result<()> {
    let more_accounts = "max_connected_accounts_per_user = 20";
    with_configured_server(more_accounts, Default::default(), async |env| {
        imports::a_search_in_many_accounts(env).await
    })
    .await
}

#[tokio::test]
async fn assistants_look_into_connected_accounts() -> Result<()> {
    with_server(async |env| imports::assistants_look_into_connected_accounts(env).await).await
}

#[tokio::test]
async fn the_page_names_what_matters_first() -> Result<()> {
    with_server(async |env| sharing::the_page_names_what_matters_first(env).await).await
}

#[tokio::test]
async fn the_earlier_title_is_the_one_of_the_person() -> Result<()> {
    with_server(async |env| sharing::the_earlier_title_is_the_one_of_the_person(env).await).await
}

#[tokio::test]
async fn who_gets_a_result() -> Result<()> {
    with_server(async |env| sharing::who_gets_a_result(env).await).await
}

#[tokio::test]
async fn sharing_during_an_answer() -> Result<()> {
    with_server(async |env| sharing::sharing_during_an_answer(env).await).await
}

#[tokio::test]
async fn what_leaves_a_circle_with_a_member() -> Result<()> {
    with_server(async |env| sharing::what_leaves_a_circle_with_a_member(env).await).await
}

#[tokio::test]
async fn the_trash_keeps_nobody_in_a_circle() -> Result<()> {
    with_server(async |env| sharing::the_trash_keeps_nobody_in_a_circle(env).await).await
}

#[tokio::test]
async fn leaving_locks_the_circle_first() -> Result<()> {
    with_server(async |env| sharing::leaving_locks_the_circle_first(env).await).await
}

#[tokio::test]
async fn nobody_is_renamed_during_an_answer() -> Result<()> {
    with_server(async |env| sharing::nobody_is_renamed_during_an_answer(env).await).await
}

#[tokio::test]
async fn owners_and_what_is_not_yours() -> Result<()> {
    with_server(async |env| sharing::owners_and_what_is_not_yours(env).await).await
}

#[tokio::test]
async fn two_answers_at_once() -> Result<()> {
    with_server(async |env| sharing::two_answers_at_once(env).await).await
}

#[tokio::test]
async fn an_answer_during_new_limits() -> Result<()> {
    with_server(async |env| sharing::an_answer_during_new_limits(env).await).await
}

#[tokio::test]
async fn asking_during_an_answer() -> Result<()> {
    with_server(async |env| sharing::asking_during_an_answer(env).await).await
}

#[tokio::test]
async fn sharing_only_adds() -> Result<()> {
    with_server(async |env| access_changes::sharing_only_adds(env).await).await
}

#[tokio::test]
async fn sharing_in_the_console_only_adds() -> Result<()> {
    with_server(async |env| access_changes::sharing_in_the_console_only_adds(env).await).await
}

#[tokio::test]
async fn the_console_asks_like_an_assistant() -> Result<()> {
    with_server(async |env| access_changes::the_console_asks_like_an_assistant(env).await).await
}

#[tokio::test]
async fn the_console_asks_like_an_assistant_elsewhere() -> Result<()> {
    with_server(async |env| access_changes::the_console_asks_like_an_assistant_elsewhere(env).await)
        .await
}

#[tokio::test]
async fn the_console_does_what_the_person_saw() -> Result<()> {
    with_server(async |env| access_changes::the_console_does_what_the_person_saw(env).await).await
}

#[tokio::test]
async fn a_call_that_changes_little() -> Result<()> {
    with_server(async |env| access_changes::a_call_that_changes_little(env).await).await
}

#[tokio::test]
async fn the_higher_role_stays() -> Result<()> {
    with_server(async |env| access_changes::the_higher_role_stays(env).await).await
}

#[tokio::test]
async fn effects_name_only_the_own_change() -> Result<()> {
    with_server(async |env| access_changes::effects_name_only_the_own_change(env).await).await
}

#[tokio::test]
async fn a_click_does_not_share_a_newer_text() -> Result<()> {
    with_server(async |env| access_changes::a_click_does_not_share_a_newer_text(env).await).await
}

#[tokio::test]
async fn leaving_and_moving_lock_in_order() -> Result<()> {
    with_server(async |env| access_changes::leaving_and_moving_lock_in_order(env).await).await
}

#[tokio::test]
async fn effects_do_not_promise_too_much() -> Result<()> {
    with_server(async |env| access_changes::effects_do_not_promise_too_much(env).await).await
}

#[tokio::test]
async fn a_click_gives_the_same_answer() -> Result<()> {
    with_server(async |env| access_changes::a_click_gives_the_same_answer(env).await).await
}

#[tokio::test]
async fn nothing_to_do_is_no_way_around() -> Result<()> {
    with_server(async |env| access_changes::nothing_to_do_is_no_way_around(env).await).await
}

#[tokio::test]
async fn a_move_names_all_that_stay() -> Result<()> {
    with_server(async |env| access_changes::a_move_names_all_that_stay(env).await).await
}

#[tokio::test]
async fn a_click_takes_no_other_record_out_of_a_circle() -> Result<()> {
    with_server(async |env| {
        access_changes::a_click_takes_no_other_record_out_of_a_circle(env).await
    })
    .await
}

#[tokio::test]
async fn raising_needs_the_same_as_sharing() -> Result<()> {
    with_server(async |env| access_changes::raising_needs_the_same_as_sharing(env).await).await
}

#[tokio::test]
async fn a_role_for_something_sensitive() -> Result<()> {
    with_server(async |env| access_changes::a_role_for_something_sensitive(env).await).await
}

#[tokio::test]
async fn an_error_names_all_records() -> Result<()> {
    with_server(async |env| access_changes::an_error_names_all_records(env).await).await
}

#[tokio::test]
async fn limited_assistants_cannot_ask() -> Result<()> {
    with_server(async |env| access_changes::limited_assistants_cannot_ask(env).await).await
}

#[tokio::test]
async fn moving_needs_write_there() -> Result<()> {
    with_server(async |env| access_changes::moving_needs_write_there(env).await).await
}

#[tokio::test]
async fn old_names_are_refused() -> Result<()> {
    with_server(async |env| access_changes::old_names_are_refused(env).await).await
}

#[tokio::test]
async fn open_requests_stay() -> Result<()> {
    with_server(async |env| access_changes::open_requests_stay(env).await).await
}

#[tokio::test]
async fn who_leaves_can_lose_earlier_versions() -> Result<()> {
    with_server(async |env| access_changes::who_leaves_can_lose_earlier_versions(env).await).await
}

#[tokio::test]
async fn an_upload_says_who_cannot_see_it() -> Result<()> {
    with_server(async |env| access_changes::an_upload_says_who_cannot_see_it(env).await).await
}

#[tokio::test]
async fn upload_one_record_to_a_connected_account() -> Result<()> {
    with_server(async |env| connected_files::upload(env).await).await
}

#[tokio::test]
async fn move_only_the_files_the_owner_chose_once() -> Result<()> {
    with_server(async |env| connected_files::trash(env).await).await
}

#[tokio::test]
async fn give_links_when_the_connected_account_has_no_trash() -> Result<()> {
    with_server(async |env| connected_files::no_trash(env).await).await
}

#[tokio::test]
async fn protect_the_original_even_when_a_move_would_be_manual() -> Result<()> {
    with_server(async |env| connected_files::protected_original(env).await).await
}
