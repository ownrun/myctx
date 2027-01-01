use std::collections::HashSet;

use anyhow::Context as _;
use jiff::Timestamp;
use myctx_caller::{AuthUser, Caller, ErrorCode, SecretClient, ServiceError};
use myctx_database::access::agents::observe_agent;
use myctx_database::auth::approval_binding::approval_binding;
use myctx_database::auth::audit::AuthAuditAction;
use myctx_database::auth::identities::{
    IdentityStatus, ProvisionOidcUserParams, find_identity, provision_oidc_user,
};
use myctx_oidc::VerifyError;
use myctx_types::{
    AuthScope, EffectiveScopes, InvalidScopeCombination, OidcEmail, ProviderRegistrationMode,
    SERVER_ACTORS,
};
use url::Url;

use crate::broker::OAuthState;
use crate::broker::person::{
    derive_jit_username_and_display, extract_groups_from_claims, verified_email,
};
use crate::options::ExternalAsOptions;

#[derive(Debug, thiserror::Error)]
pub enum AccessTokenVerifyError {
    #[error("Invalid access token")]
    InvalidToken(#[source] anyhow::Error),
    #[error("Access denied")]
    AccessDenied {
        description: String,
        #[source]
        detail: anyhow::Error,
    },
    #[error("Insufficient scope")]
    InsufficientScope {
        required_scopes: String,
        #[source]
        detail: anyhow::Error,
    },
    /// The token may well be valid, so nobody has to connect the app again.
    #[error("Cannot check the access token right now")]
    Unavailable(#[source] anyhow::Error),
}

/// Verify an external-AS Bearer JWT on `/mcp` and resolve an enabled `AuthUser`.
pub async fn verify_access_token_detailed(
    state: &OAuthState,
    token: &str,
) -> std::result::Result<AuthUser, AccessTokenVerifyError> {
    let ext = &state.external_as;
    let provider = state
        .resolve_provider(ext.provider_id.as_str())
        .ok_or_else(|| {
            AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
                "configured external_as provider {:?} not found",
                ext.provider_id
            ))
        })?;

    let claims = provider
        .client
        .verify_access_token(token, &state.mcp_resource)
        .await
        // On purpose the same answer for both, as before. An assistant also gets it while the provider is down.
        .map_err(
            |(VerifyError::Invalid(err) | VerifyError::Unavailable(err))| {
                AccessTokenVerifyError::InvalidToken(err)
            },
        )?;
    let issuer_no_slash = provider.options.client.issuer.as_str();
    let sub = claims.sub.as_str();

    let token_scope = extract_external_token_scope(claims.scope.as_deref(), claims.scp.as_deref());
    let token_effective_scopes = match EffectiveScopes::from_external_scope_str(&token_scope) {
        Ok(s) => s,
        Err(InvalidScopeCombination::InternalScopeForbidden) => {
            return Err(AccessTokenVerifyError::AccessDenied {
                description: "Token contains forbidden internal scope.".to_string(),
                detail: anyhow::anyhow!("external AS access token attempted console:full scope"),
            });
        }
        Err(InvalidScopeCombination::WriteRequiresRead {
            write_scope,
            read_scope,
        }) => {
            return Err(AccessTokenVerifyError::AccessDenied {
                description: format!("Scope {write_scope} requires {read_scope}."),
                detail: anyhow::anyhow!("external AS access token had invalid write-only scope"),
            });
        }
    };
    // It asked for mail and Paperless only. `default_scopes` would give it more than that.
    if token_effective_scopes.is_empty()
        && token_scope
            .split_ascii_whitespace()
            .any(AuthScope::is_old_connected_account_scope)
    {
        return Err(AccessTokenVerifyError::InsufficientScope {
            required_scopes: ext.required_scopes.join(" "),
            detail: anyhow::anyhow!(
                "external AS access token has only the old scopes sources:read and sources:write"
            ),
        });
    }
    // When configured for stock OIDC IdPs without custom MCP scopes, fall back to
    // `default_scopes` ONLY if the token carries no explicit canonical myctx scopes
    // (never escalate an explicitly restricted client token).
    let effective_scopes = if token_effective_scopes.is_empty() && !ext.default_scopes.is_empty() {
        ext.default_scopes.clone()
    } else {
        token_effective_scopes
    };

    let group_gate_required = provider.options.registration == ProviderRegistrationMode::Group;
    let groups_ok = if group_gate_required {
        let token_groups =
            extract_groups_from_claims(&claims.extra, &provider.options.groups_claim);
        provider.options.matches_allowed_groups(&token_groups)
    } else {
        true
    };

    let identity = match find_identity(&state.pools, issuer_no_slash, sub)
        .await
        .context("failed querying mcp.user_identities")
        .map_err(AccessTokenVerifyError::Unavailable)?
    {
        IdentityStatus::Enabled(identity) => {
            if let Some(cutoff) = identity.effective_tokens_valid_after()
                && claims.iat < cutoff.as_second()
            {
                return Err(AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
                    "external AS access token invalidated by tokens_valid_after"
                )));
            }
            if !groups_ok {
                return Err(AccessTokenVerifyError::AccessDenied {
                    description: "Token does not satisfy required group membership.".to_string(),
                    detail: anyhow::anyhow!(
                        "external AS access token failed live group gate on claim {:?}",
                        provider.options.groups_claim
                    ),
                });
            }
            check_required_external_scopes(ext, &token_scope, &effective_scopes)?;
            *identity
        }
        IdentityStatus::Disabled => {
            return Err(AccessTokenVerifyError::AccessDenied {
                description: "User account is disabled.".to_string(),
                detail: anyhow::anyhow!("external AS subject user is disabled in mcp.users_ro"),
            });
        }
        IdentityStatus::NotFound => {
            if !provider.options.registration.allows_jit_provisioning() {
                return Err(AccessTokenVerifyError::AccessDenied {
                    description: "Account is not registered on this server.".to_string(),
                    detail: anyhow::anyhow!(
                        "external AS subject is not linked in mcp.user_identities (registration = invite_only)"
                    ),
                });
            }
            if !groups_ok {
                return Err(AccessTokenVerifyError::AccessDenied {
                    description: "Token does not satisfy required group membership.".to_string(),
                    detail: anyhow::anyhow!(
                        "external AS access token failed live group gate on claim {:?}",
                        provider.options.groups_claim
                    ),
                });
            }
            check_required_external_scopes(ext, &token_scope, &effective_scopes)?;

            let email = verified_email(claims.email.as_deref(), claims.email_verified.as_ref())
                .map_err(|err| AccessTokenVerifyError::InvalidToken(err.into()))?;
            let (preferred, display) = derive_jit_username_and_display(
                issuer_no_slash,
                sub,
                claims.preferred_username.as_deref(),
                email.as_ref().map(OidcEmail::as_str),
                claims.name.as_deref(),
            )
            .map_err(|err| AccessTokenVerifyError::InvalidToken(err.into()))?;
            let params = ProvisionOidcUserParams {
                issuer: issuer_no_slash,
                subject: sub,
                preferred_username: &preferred,
                display_name: &display,
                verified_email: email.as_ref(),
            };
            let provisioned = match provision_oidc_user(&state.pools, &params).await {
                Ok(p) => p,
                Err(ServiceError::Tool {
                    code: ErrorCode::UserDisabled,
                    ..
                }) => {
                    return Err(AccessTokenVerifyError::AccessDenied {
                        description: "User account is disabled.".to_string(),
                        detail: anyhow::anyhow!("external AS subject user is disabled"),
                    });
                }
                Err(ServiceError::Tool {
                    code: ErrorCode::VerifiedEmailExists,
                    message,
                    ..
                }) => {
                    return Err(AccessTokenVerifyError::AccessDenied {
                        description: message,
                        detail: anyhow::anyhow!(
                            "external AS JIT blocked by atomic verified-email duplicate guard"
                        ),
                    });
                }
                Err(err) => {
                    return Err(AccessTokenVerifyError::Unavailable(
                        anyhow::Error::new(err)
                            .context("failed JIT auto-provisioning external AS user"),
                    ));
                }
            };
            if let Some(cutoff) = provisioned.identity.effective_tokens_valid_after()
                && claims.iat < cutoff.as_second()
            {
                return Err(AccessTokenVerifyError::InvalidToken(anyhow::anyhow!(
                    "external AS access token invalidated by tokens_valid_after"
                )));
            }
            if provisioned.created {
                state
                    .record_auth_audit(
                        Some(provisioned.identity.user.user_id),
                        AuthAuditAction::UserProvisioned,
                        "mcp-jit",
                        Some(provider.options.client.id.as_str()),
                        None,
                        serde_json::json!({ "via": "mcp" }),
                    )
                    .await;
            }
            provisioned.identity
        }
    };

    let client_id = claims
        .client_id
        .as_deref()
        .or(claims.azp.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("external-as")
        .to_string();
    let actor = derive_external_as_actor(&client_id);
    // Never use the self-reported MCP name for access. Ambiguous registrations
    // share a ceiling for this sign-in, but never a persistent secret grant.
    let token_expiry = Timestamp::from_second(claims.exp)
        .context("access token exp out of supported timestamp range")
        .map_err(AccessTokenVerifyError::InvalidToken)?;
    let registered = !claims
        .client_id
        .as_deref()
        .is_some_and(|id| id != client_id)
        && !claims.azp.as_deref().is_some_and(|id| id != client_id)
        && !client_id.chars().any(char::is_control)
        && (1..=253402300799).contains(&token_expiry.as_second());
    #[derive(serde::Serialize)]
    struct SecretClientBinding<'a> {
        #[serde(flatten)]
        client: &'a myctx_types::AgentClientIdentity,
        binding: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        connection_until: Option<i64>,
    }

    let verified = myctx_types::AgentClientIdentity {
        issuer: identity.issuer.clone(),
        subject: identity.subject.clone(),
        client_id: if registered {
            client_id.clone()
        } else {
            "external-as".to_string()
        },
    };
    #[expect(clippy::disallowed_methods, reason = "sign-in of an assistant")]
    let observer = Caller::new(identity.user.user_id, effective_scopes, "mcp");
    let effective_scopes = observe_agent(&state.pools, &observer, verified.clone(), token_expiry)
        .await
        .map_err(AccessTokenVerifyError::Unavailable)?;
    // Pending requests, retries and one-time grants always require this exact token.
    // Never turn an approval service outage into a bearer authentication
    // failure.
    let binding = if effective_scopes.can_ask() {
        match approval_binding(&state.pools, token).await {
            Ok(binding) => Some(binding),
            Err(err) => {
                tracing::warn!(error = %err, "secret approval binding key unavailable");
                None
            }
        }
    } else {
        None
    };
    let secret_client = binding
        .and_then(|binding| {
            serde_json::to_string(&SecretClientBinding {
                client: &verified,
                binding,
                connection_until: (1..=253402300799)
                    .contains(&claims.exp)
                    .then_some(claims.exp),
            })
            .ok()
        })
        .map(|text| SecretClient::new(text.into()));

    #[expect(clippy::disallowed_methods, reason = "a signed-in assistant")]
    let caller = Caller::new(identity.user.user_id, effective_scopes, actor)
        .with_credential_id(claims.jti.filter(|s| !s.trim().is_empty()))
        .with_secret_client(secret_client);
    Ok(AuthUser {
        caller,
        db_role: identity.user.username,
    })
}

fn check_required_external_scopes(
    ext: &ExternalAsOptions,
    token_scope: &str,
    effective_scopes: &EffectiveScopes,
) -> std::result::Result<(), AccessTokenVerifyError> {
    let missing: Vec<_> = ext
        .required_scopes
        .iter()
        .filter(|req| match AuthScope::parse_external(req) {
            Some(canonical) => !effective_scopes.has(canonical),
            None => !scope_contains(token_scope, req),
        })
        .map(|req| req.as_str())
        .collect();
    if !missing.is_empty() {
        return Err(AccessTokenVerifyError::InsufficientScope {
            required_scopes: ext.required_scopes.join(" "),
            detail: anyhow::anyhow!(
                "external AS access token missing required scope(s): {}",
                missing.join(" ")
            ),
        });
    }
    Ok(())
}

fn scope_contains(scope: &str, required: &str) -> bool {
    scope.split_ascii_whitespace().any(|s| s == required)
}

fn extract_external_token_scope(scope: Option<&str>, scp: Option<&[String]>) -> String {
    let mut seen = HashSet::new();
    scope
        .into_iter()
        .chain(scp.into_iter().flatten().map(String::as_str))
        .flat_map(str::split_ascii_whitespace)
        .filter(|tok| seen.insert(*tok))
        .collect::<Vec<_>>()
        .join(" ")
}

fn derive_external_as_actor(client_id: &str) -> String {
    if let Ok(parsed) = Url::parse(client_id)
        && matches!(parsed.scheme(), "https" | "http")
        && let Some(host) = parsed.host_str()
    {
        return sanitize_actor(&format!("cimd-{host}"));
    }
    let actor = sanitize_actor(client_id);
    if SERVER_ACTORS.contains(&actor.as_str()) {
        return format!("mcp-{actor}");
    }
    actor
}

/// Sanitize an OAuth actor string to `[a-z0-9._-]`, max 48 chars, fallback `"mcp-remote"`.
fn sanitize_actor(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "mcp-remote".to_string()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The page for a click warns about changes of assistants, and it knows them by this name.
    #[test]
    fn no_app_has_the_name_of_the_server() {
        SERVER_ACTORS.iter().for_each(|name| {
            assert_eq!(
                derive_external_as_actor(&name.to_ascii_uppercase()),
                format!("mcp-{name}")
            );
        });
        assert_eq!(derive_external_as_actor("Notes-App"), "notes-app");
    }
}
