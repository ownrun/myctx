use myctx_caller::{AuthUser, ServiceError};
use myctx_db::from_sqlx;
use myctx_plugin_api::{Named, Settings, Tested};
use myctx_types::{ExternalKey, SourceKind, SourceUuid, SyncMode};

use super::{EmailImportStatus, SourceSyncEngine};
use crate::error::service_error;
use crate::store::{
    self, AuditEvent, SourceAuditAction, SourceAuditMeta, SourceChange, SourceOwner, SourceRecord,
};

/// `error` can repeat an answer of the other system. A chat gets `short` instead.
pub struct TestFailure {
    pub error: ServiceError,
    pub short: &'static str,
}

impl SourceSyncEngine {
    fn can_sync(&self, kind: SourceKind) -> bool {
        self.plugin(kind)
            .is_ok_and(|plugin| plugin.finds_new().is_some())
    }

    /// Whether a sync with these settings adds files. The files of a source that never syncs come only with an import.
    pub fn sync_adds_files(&self, kind: SourceKind, settings: &Settings) -> bool {
        settings.saves_files && self.can_sync(kind)
    }

    fn after_save(&self, source: &SourceRecord) {
        self.invalidate_feed_cache(source.owner_user_id);
        if source.settings.sync_mode == SyncMode::Auto && self.can_sync(source.kind) {
            self.wake_scheduler();
        }
    }

    pub async fn create_source(
        &self,
        auth: &AuthUser,
        change: SourceChange,
        audit: SourceAuditMeta<'_>,
    ) -> Result<(SourceRecord, Option<String>), ServiceError> {
        let created = store::create_source_with_limit(
            &self.connections,
            &auth.caller,
            SourceOwner::from(auth),
            self.options.max_sources_per_user,
            change,
            SourceAuditMeta {
                enc_key_id: self.key_id().as_deref(),
                ..audit
            },
        )
        .await?;
        self.after_save(&created.0);
        Ok(created)
    }

    pub async fn update_source(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        change: SourceChange,
        preserve_sync_mode: bool,
        audit: SourceAuditMeta<'_>,
    ) -> Result<(SourceRecord, Option<String>), ServiceError> {
        let updated = store::update_source_tx(
            &self.connections,
            &auth.caller,
            SourceOwner::from(auth),
            source_id,
            change,
            SourceAuditMeta {
                enc_key_id: self.key_id().as_deref(),
                ..audit
            },
            preserve_sync_mode,
        )
        .await?
        .ok_or_else(|| ServiceError::NotFound("Source not found.".into()))?;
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
    pub fn source_username(&self, source: &SourceRecord) -> Result<Option<String>, ServiceError> {
        let plugin = self.plugin(source.kind)?;
        if plugin.accounts().is_none() {
            return Ok(None);
        }
        store::account_name(plugin, &source.open_login(self.pools.keys())?)
    }

    /// A disabled source may still be tested before it is re-enabled.
    pub async fn test_source(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        audit: SourceAuditMeta<'_>,
    ) -> Result<Tested, TestFailure> {
        let source = store::get_user_source(&self.connections, &auth.caller, source_id)
            .await
            .map_err(|error| TestFailure {
                error,
                short: "Unable to read this source. Try again.",
            })?
            .ok_or_else(|| TestFailure {
                error: ServiceError::NotFound("Source not found.".into()),
                short: "Source not found.",
            })?;
        let plugin = self.plugin(source.kind).map_err(|error| TestFailure {
            error,
            short: "This server does not know such a source.",
        })?;
        let login = source
            .open_login(self.pools.keys())
            .map_err(|error| TestFailure {
                error,
                short: plugin.wording().login_locked,
            })?;
        let result = plugin
            .test(&self.connection(&source, &login))
            .await
            .map_err(|err| TestFailure {
                short: plugin.explain(&err),
                error: service_error(err),
            });
        let mut details = result
            .as_ref()
            .map(|tested| tested.noted.clone())
            .unwrap_or_default();
        details.insert("ok".to_owned(), result.is_ok().into());
        details.insert("kind".to_owned(), source.kind.as_str().into());
        store::insert_audit_event(
            &self.connections,
            &auth.caller,
            &AuditEvent {
                owner_user_id: Some(auth.caller.user_id()),
                owner_role: auth.db_role.as_str(),
                source_id: Some(source.id),
                action: SourceAuditAction::SourceTested,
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

    /// Hide an item, or show it again. A caller that works with one kind of source passes it as `expected`.
    pub async fn set_dismissed(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        expected: Option<SourceKind>,
        named: &Named,
        dismiss: bool,
        audit: SourceAuditMeta<'_>,
    ) -> Result<(ExternalKey, EmailImportStatus), ServiceError> {
        let external_key = store::set_triage_with_audit(
            &self.connections,
            auth,
            source_id,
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
