use std::collections::HashSet;

use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_db::from_sqlx;
use myctx_plugin_api::{Settings, Tested};
use myctx_types::{ExternalKey, PluginItem, PluginKind, PluginUuid, SyncMode};

use super::feed::{classify_email_status, resolve_email_statuses};
use super::item::open_item;
use super::{EmailImportStatus, PluginSyncEngine, items_of};
use crate::error::service_error;
use crate::store::{
    self, AuditEvent, PluginAuditAction, PluginAuditMeta, PluginChange, PluginOwner, PluginRecord,
};

/// A whole page of a list.
const MAX_DISMISSED_ITEMS: usize = 100;
/// Each of them needs a connection to the other system.
const MAX_LOOKED_UP_ITEMS: usize = 10;

/// `error` can repeat an answer of the other system. A chat gets `short` instead.
pub struct TestFailure {
    pub error: ServiceError,
    pub short: &'static str,
}

impl PluginSyncEngine {
    pub(super) fn can_sync(&self, kind: PluginKind) -> bool {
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

    /// Hide items of one plugin, or show them again: all of them or none. Returns the status of each.
    pub async fn set_dismissed(
        &self,
        auth: &AuthUser,
        items: &[PluginItem],
        dismiss: bool,
        audit: PluginAuditMeta<'_>,
    ) -> Result<Vec<EmailImportStatus>, ServiceError> {
        let invalid = |text| ServiceError::tool(ErrorCode::InvalidInput, text);
        if !(1..=MAX_DISMISSED_ITEMS).contains(&items.len()) {
            return Err(invalid(format!(
                "`items` takes 1 to {MAX_DISMISSED_ITEMS} items."
            )));
        }
        let opened = items.iter().map(open_item).collect::<Result<Vec<_>, _>>()?;
        let plugin_id = opened[0].0;
        if opened.iter().any(|(id, _)| *id != plugin_id) {
            return Err(invalid("All `items` must be from one plugin.".to_owned()));
        }
        // A paused plugin too, if the list knew the import keys.
        let plugin = self.plugin_of_item(auth, plugin_id).await?;
        let system = items_of(self.system(plugin.kind)?)?;
        let mut keys = opened
            .iter()
            .map(|(_, reference)| system.key(plugin_id, reference).map_err(service_error))
            .collect::<Result<Vec<_>, _>>()?;
        let unknown: HashSet<&PluginItem> = keys
            .iter()
            .zip(items)
            .filter_map(|(key, item)| key.is_none().then_some(item))
            .collect();
        if unknown.len() > MAX_LOOKED_UP_ITEMS {
            return Err(invalid(format!(
                "{} of these mails have no Message-ID, so the server has to open each of them. One call takes at most {MAX_LOOKED_UP_ITEMS} of those.",
                unknown.len()
            )));
        }
        for item in unknown {
            let found = self.preview_item(auth, item, 0).await?.preview.key;
            keys.iter_mut()
                .zip(items)
                .filter(|(_, asked)| *asked == item)
                .for_each(|(key, _)| *key = Some(found.clone()));
        }
        let keys: Vec<ExternalKey> = keys.into_iter().flatten().collect();
        store::set_triage_with_audit(&self.pools, auth, plugin_id, &keys, dismiss, audit).await?;
        let lookup: Vec<String> = keys.iter().map(|key| key.as_str().to_owned()).collect();
        let statuses = resolve_email_statuses(self, auth, &lookup).await?;
        Ok(keys
            .iter()
            .map(|key| {
                classify_email_status(Some(key.as_str()), &statuses.existing, &statuses.dismissed).0
            })
            .collect())
    }
}
