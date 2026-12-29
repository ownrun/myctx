use myctx_caller::{AuthUser, ServiceError};
use myctx_db::from_sqlx;
use myctx_plugin_api::{Named, Settings, Tested};
use myctx_types::{ExternalKey, PluginKind, PluginUuid, SyncMode};

use super::{EmailImportStatus, PluginSyncEngine};
use crate::error::service_error;
use crate::store::{
    self, AuditEvent, PluginAuditAction, PluginAuditMeta, PluginChange, PluginOwner, PluginRecord,
};

/// `error` can repeat an answer of the other system. A chat gets `short` instead.
pub struct TestFailure {
    pub error: ServiceError,
    pub short: &'static str,
}

impl PluginSyncEngine {
    fn can_sync(&self, kind: PluginKind) -> bool {
        self.system(kind)
            .is_ok_and(|system| system.finds_new().is_some())
    }

    /// Whether a sync with these settings adds files. The files of a plugin that never syncs come only with an import.
    pub fn sync_adds_files(&self, kind: PluginKind, settings: &Settings) -> bool {
        settings.saves_files && self.can_sync(kind)
    }

    fn after_save(&self, plugin: &PluginRecord) {
        self.invalidate_feed_cache(plugin.owner_user_id);
        if plugin.settings.sync_mode == SyncMode::Auto && self.can_sync(plugin.kind) {
            self.wake_scheduler();
        }
    }

    pub async fn create_plugin(
        &self,
        auth: &AuthUser,
        change: PluginChange,
        audit: PluginAuditMeta<'_>,
    ) -> Result<(PluginRecord, Option<String>), ServiceError> {
        let created = store::create_plugin_with_limit(
            &self.connections,
            &auth.caller,
            PluginOwner::from(auth),
            self.options.max_plugins_per_user,
            change,
            PluginAuditMeta {
                enc_key_id: self.key_id().as_deref(),
                ..audit
            },
        )
        .await?;
        self.after_save(&created.0);
        Ok(created)
    }

    pub async fn update_plugin(
        &self,
        auth: &AuthUser,
        plugin_id: PluginUuid,
        change: PluginChange,
        preserve_sync_mode: bool,
        audit: PluginAuditMeta<'_>,
    ) -> Result<(PluginRecord, Option<String>), ServiceError> {
        let updated = store::update_plugin_tx(
            &self.connections,
            &auth.caller,
            PluginOwner::from(auth),
            plugin_id,
            change,
            PluginAuditMeta {
                enc_key_id: self.key_id().as_deref(),
                ..audit
            },
            preserve_sync_mode,
        )
        .await?
        .ok_or_else(|| ServiceError::NotFound("Plugin not found.".into()))?;
        self.after_save(&updated.0);
        Ok(updated)
    }

    /// Refuse an assistant that may not add itself what a sync adds. The sync has the rights of the person.
    pub async fn check_may_sync(&self, auth: &AuthUser, files: bool) -> Result<(), ServiceError> {
        self.pools
            .with_read_tx(&auth.caller, move |tx| {
                Box::pin(async move {
                    sqlx::query(
                        "SELECT context.check_may_add(kind, context.acting_user(), kind = 'file')
                         FROM unnest('{document,file}'::text[]) kind WHERE kind = 'document' OR $1",
                    )
                    .bind(files)
                    .execute(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                    Ok(())
                })
            })
            .await
    }

    /// The name of the account in the login. `None` if logins of this kind have none.
    pub fn plugin_username(&self, plugin: &PluginRecord) -> Result<Option<String>, ServiceError> {
        let system = self.system(plugin.kind)?;
        if system.accounts().is_none() {
            return Ok(None);
        }
        store::account_name(system, &plugin.open_login(self.pools.keys())?)
    }

    /// A disabled plugin may still be tested before it is re-enabled.
    pub async fn test_plugin(
        &self,
        auth: &AuthUser,
        plugin_id: PluginUuid,
        audit: PluginAuditMeta<'_>,
    ) -> Result<Tested, TestFailure> {
        let plugin = store::get_user_plugin(&self.connections, &auth.caller, plugin_id)
            .await
            .map_err(|error| TestFailure {
                error,
                short: "Unable to read this plugin. Try again.",
            })?
            .ok_or_else(|| TestFailure {
                error: ServiceError::NotFound("Plugin not found.".into()),
                short: "Plugin not found.",
            })?;
        let system = self.system(plugin.kind).map_err(|error| TestFailure {
            error,
            short: "This server does not know such a plugin.",
        })?;
        let login = plugin
            .open_login(self.pools.keys())
            .map_err(|error| TestFailure {
                error,
                short: system.wording().login_locked,
            })?;
        let result = system
            .test(&self.connection(&plugin, &login))
            .await
            .map_err(|err| TestFailure {
                short: system.explain(&err),
                error: service_error(err),
            });
        let mut details = result
            .as_ref()
            .map(|tested| tested.noted.clone())
            .unwrap_or_default();
        details.insert("ok".to_owned(), result.is_ok().into());
        details.insert("kind".to_owned(), plugin.kind.as_str().into());
        store::insert_audit_event(
            &self.connections,
            &auth.caller,
            &AuditEvent {
                owner_user_id: Some(auth.caller.user_id()),
                owner_role: auth.db_role.as_str(),
                plugin_id: Some(plugin.id),
                action: PluginAuditAction::PluginTested,
                actor: audit.actor,
                auth_key_id: audit.auth_key_id,
                session_jti: audit.session_jti,
                enc_key_id: self.key_id().as_deref(),
                details: details.into(),
            },
        )
        .await;
        result
    }

    /// Hide an item, or show it again. A caller that works with one kind of plugin passes it as `expected`.
    pub async fn set_dismissed(
        &self,
        auth: &AuthUser,
        plugin_id: PluginUuid,
        expected: Option<PluginKind>,
        named: &Named,
        dismiss: bool,
        audit: PluginAuditMeta<'_>,
    ) -> Result<(ExternalKey, EmailImportStatus), ServiceError> {
        let external_key = store::set_triage_with_audit(
            &self.connections,
            auth,
            plugin_id,
            expected,
            named,
            dismiss,
            audit,
        )
        .await?;
        let status = self
            .resolve_single_email_status(auth, external_key.as_str())
            .await?;
        Ok((external_key, status))
    }
}
