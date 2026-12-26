mod auth;
mod bootstrap;
mod embedding_models;
mod embeddings;
mod provision;
mod users;

#[cfg(test)]
mod tests;

pub use auth::{
    CreatedInvite, RevokeSessionsOutcome, UserIdentityListItem, UsersIdentitiesArgs,
    UsersInviteArgs, UsersLinkArgs, UsersRevokeSessionsArgs, UsersUnlinkArgs, create_user_invite,
    link_user_identity, list_user_identities, revoke_user_sessions, unlink_user_identity,
};
pub use bootstrap::{
    DatabaseUrlArg, MIGRATOR, RevertArgs, SETUP_SQL, SearchLanguagesArgs, assert_owner_role,
    check_schema_version, check_secret_key, cmd_check, cmd_encrypt_secrets, cmd_migrate,
    cmd_revert, cmd_search_languages, cmd_status, connect, normalize_database_url, plan_revert,
    resolve_owner_database_url, up_migrations,
};
pub use embedding_models::{ModelAction, run_models};
pub use embeddings::{EmbeddingsArgs, cmd_embeddings};
pub use provision::{BootstrapArgs, cmd_bootstrap};
pub use users::{
    InspectDocumentSummary, MergePersonalDocumentsPolicy, MergeReport, OrphanCircleEntry,
    OrphanDocumentEntry, OrphansReport, OwnershipArgs, OwnershipCommand, OwnershipInspectArgs,
    OwnershipInspectReport, OwnershipOrphansArgs, OwnershipTransferCircleArgs,
    OwnershipTransferDocumentArgs, RoleUpgrade, TransferOutcome, UserListItem, UsersAddArgs,
    UsersArgs, UsersCommand, UsersListArgs, UsersMergeArgs, UsersUpdateArgs, UsersUserArg,
    add_user, disable_user, enable_user, list_users, merge_users, ownership_inspect,
    ownership_orphans, ownership_transfer_circle, ownership_transfer_document, run_ownership_cmd,
    run_users_cmd, update_user, validate_username,
};
