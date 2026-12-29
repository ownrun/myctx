use myctx_caller::{AuthUser, ServiceError};
use myctx_db::from_sqlx;
use myctx_plugin_imap::ImapCredentials;
use myctx_plugin_paperless::{PaperlessCredentials, PaperlessTestResult};
use myctx_types::{ExternalKey, SourceUuid};

use super::{EmailImportStatus, SourceSyncEngine};
use crate::error::service_error;
use crate::store::{
    self, AuditEvent, SourceAuditAction, SourceAuditMeta, SourceChange, SourceConfig, SourceKind,
    SourceOwner, SourceRecord, SyncMode,
};

pub enum ConnectionTest {
    Imap(Vec<String>),
    Paperless(PaperlessTestResult),
}

impl SourceSyncEngine {
    fn after_save(&self, source: &SourceRecord) {
        self.invalidate_feed_cache(source.owner_user_id);
        if source.kind == SourceKind::Imap && source.config.sync_mode() == SyncMode::Auto {
            self.wake_scheduler();
        }
    }

    pub async fn create_source(
        &self,
        auth: &AuthUser,
        change: SourceChange,
        audit: SourceAuditMeta<'_>,
    ) -> Result<(SourceRecord, String), ServiceError> {
        let created = store::create_source_with_limit(
            &self.pools,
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
    ) -> Result<(SourceRecord, String), ServiceError> {
        let updated = store::update_source_tx(
            self.pools.begin_write_tx(&auth.caller).await?,
            self.pools.keys(),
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
    pub async fn check_may_sync(
        &self,
        auth: &AuthUser,
        config: &SourceConfig,
    ) -> Result<(), ServiceError> {
        let files = matches!(config, SourceConfig::Imap(imap) if imap.save_attachments);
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

    pub fn source_username(&self, source: &SourceRecord) -> Result<String, ServiceError> {
        if source.imap_config().is_none() {
            return Ok(String::new());
        }
        let login: ImapCredentials = source.open_login(self.pools.keys())?;
        Ok(login.username.clone())
    }

    /// A disabled source may still be tested before it is re-enabled.
    pub async fn test_source(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        audit: SourceAuditMeta<'_>,
    ) -> Result<ConnectionTest, ServiceError> {
        let source = store::get_user_source(&self.connections, &auth.caller, source_id)
            .await?
            .ok_or_else(|| ServiceError::NotFound("Source not found.".into()))?;
        let result = match &source.config {
            SourceConfig::Imap(cfg) => {
                let creds: ImapCredentials = source.open_login(self.pools.keys())?;
                self.transport
                    .test_and_list_folders(cfg, &creds, &self.options.allowed_private_hosts)
                    .await
                    .map(ConnectionTest::Imap)
                    .map_err(|err| {
                        ServiceError::BadGateway(format!(
                            "IMAP test failed for {:?}: {err}",
                            source.name
                        ))
                    })
            }
            SourceConfig::Paperless(cfg) => {
                let creds: PaperlessCredentials = source.open_login(self.pools.keys())?;
                self.paperless
                    .test_connection(cfg, &creds, &self.options.allowed_private_hosts)
                    .await
                    .map_err(service_error)
                    .map(ConnectionTest::Paperless)
            }
        };
        let details = match &result {
            Ok(ConnectionTest::Imap(folders)) => {
                serde_json::json!({"ok":true,"kind":"imap","folder_count":folders.len()})
            }
            Ok(ConnectionTest::Paperless(res)) => {
                serde_json::json!({"ok":true,"kind":"paperless","document_count":res.document_count,"tag_count":res.tags.len()})
            }
            Err(_) => serde_json::json!({"ok":false,"kind":source.kind.as_str()}),
        };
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
                details,
            },
        )
        .await;
        result
    }

    pub async fn set_dismissed(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        target: store::TriageTarget,
        dismiss: bool,
        audit: SourceAuditMeta<'_>,
    ) -> Result<(ExternalKey, EmailImportStatus), ServiceError> {
        let external_key = store::set_triage_with_audit(
            &self.pools,
            &auth.caller,
            SourceOwner::from(auth),
            source_id,
            target,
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
