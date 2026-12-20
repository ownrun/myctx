use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use uuid::Uuid;

use super::{EmailImportStatus, SourceSyncEngine};
use crate::crypto::{EndpointBinding, PaperlessEndpointBinding};
use crate::paperless::PaperlessTestResult;
use crate::store::{
    self, AuditEvent, CredentialUpdate, SourceAuditAction, SourceAuditMeta, SourceConfig,
    SourceKind, SourceRecord, SyncMode,
};

/// A validated connector change. An update can retain the stored credentials.
pub struct SourceChange {
    pub name: String,
    pub config: SourceConfig,
    pub credentials: CredentialUpdate,
    pub enabled: bool,
}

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
    ) -> Result<(SourceRecord, String), AppError> {
        let source_id = Uuid::now_v7();
        let owner = auth.user_id.to_string();
        let (encrypted, username) = match (&change.config, change.credentials) {
            (SourceConfig::Imap(cfg), CredentialUpdate::Replace(creds)) => {
                let binding = EndpointBinding {
                    owner_role: &owner,
                    source_id,
                    host: &cfg.host,
                    port: cfg.port,
                    tls_mode: cfg.tls_mode,
                };
                (
                    self.cipher.encrypt_for_endpoint(&binding, &creds)?,
                    creds.username.clone(),
                )
            }
            (SourceConfig::Paperless(cfg), CredentialUpdate::ReplacePaperless(creds)) => {
                let binding = PaperlessEndpointBinding {
                    owner_role: &owner,
                    source_id,
                    base_url: &cfg.base_url,
                };
                (
                    self.cipher
                        .encrypt_paperless_for_endpoint(&binding, &creds)?,
                    String::new(),
                )
            }
            _ => {
                return Err(AppError::BadRequest(
                    "New sources require credentials matching the connector kind.".into(),
                ));
            }
        };
        let created = store::create_source_with_limit(
            self.pools.main_pool(),
            source_id,
            auth.user_id,
            auth.db_role.as_str(),
            self.config.sources.max_sources_per_user,
            &change.name,
            &change.config,
            &encrypted,
            change.enabled,
            SourceAuditMeta {
                enc_key_id: Some(self.cipher.key_id()),
                ..audit
            },
        )
        .await?;
        self.after_save(&created);
        Ok((created, username))
    }

    pub async fn update_source(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        change: SourceChange,
        preserve_sync_mode: bool,
        audit: SourceAuditMeta<'_>,
    ) -> Result<(SourceRecord, String), AppError> {
        let updated = store::update_source_tx_with_options(
            self.pools.main_pool(),
            &self.cipher,
            auth.user_id,
            auth.db_role.as_str(),
            source_id,
            &change.name,
            &change.config,
            change.credentials,
            change.enabled,
            SourceAuditMeta {
                enc_key_id: Some(self.cipher.key_id()),
                ..audit
            },
            preserve_sync_mode,
        )
        .await?
        .ok_or_else(|| AppError::NotFound("Source not found.".into()))?;
        self.after_save(&updated.0);
        Ok(updated)
    }

    pub fn source_username(&self, source: &SourceRecord) -> Result<String, AppError> {
        if source.imap_config().is_none() {
            return Ok(String::new());
        }
        Ok(self.imap_credentials(source)?.username.clone())
    }

    /// A disabled source may still be tested before it is re-enabled.
    pub async fn test_source(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        audit: SourceAuditMeta<'_>,
    ) -> Result<ConnectionTest, AppError> {
        let source = store::get_user_source(self.pools.main_pool(), auth.user_id, source_id)
            .await?
            .ok_or_else(|| AppError::NotFound("Source not found.".into()))?;
        let result = match &source.config {
            SourceConfig::Imap(cfg) => {
                let creds = self.imap_credentials(&source)?;
                self.transport
                    .test_and_list_folders(cfg, &creds, &self.config.sources.allowed_private_hosts)
                    .await
                    .map(ConnectionTest::Imap)
                    .map_err(|err| {
                        AppError::ServiceUnavailable(format!(
                            "IMAP test failed for {:?}: {err}",
                            source.name
                        ))
                    })
            }
            SourceConfig::Paperless(cfg) => {
                let creds = self.paperless_credentials(&source)?;
                self.paperless
                    .test_connection(cfg, &creds, &self.config.sources.allowed_private_hosts)
                    .await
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
            self.pools.main_pool(),
            &AuditEvent {
                owner_user_id: Some(auth.user_id),
                owner_role: auth.db_role.as_str(),
                source_id: Some(source.id),
                action: SourceAuditAction::SourceTested,
                actor: audit.actor,
                auth_key_id: audit.auth_key_id,
                session_jti: audit.session_jti,
                enc_key_id: Some(self.cipher.key_id()),
                details,
            },
        )
        .await;
        result
    }

    pub async fn set_email_dismissed(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        external_key: &str,
        dismiss: bool,
        audit: SourceAuditMeta<'_>,
    ) -> Result<EmailImportStatus, AppError> {
        // Check ownership before the store validates the key, including for malformed keys.
        let pool = self.pools.main_pool();
        if store::get_user_source(pool, auth.user_id, source_id)
            .await?
            .is_none()
        {
            return Err(AppError::NotFound("Email source not found.".into()));
        }
        if dismiss {
            store::dismiss_email_with_audit(
                pool,
                auth.user_id,
                auth.db_role.as_str(),
                source_id,
                external_key,
                audit,
            )
            .await?;
        } else {
            store::undismiss_email_with_audit(
                pool,
                auth.user_id,
                auth.db_role.as_str(),
                source_id,
                external_key,
                audit,
            )
            .await?;
        }
        self.resolve_single_email_status(auth, external_key).await
    }
}
