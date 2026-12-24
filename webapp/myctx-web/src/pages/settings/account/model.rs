use std::collections::HashSet;

use myctx_ui::ConfirmDialogSpec;
use myctx_wire::auth::{AuthAuditEntryView, AuthProviderView, UserIdentityView};
use uuid::Uuid;

use crate::routes::AuditFilter;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PendingAccountAction {
    RevokeSession { id: Uuid, is_current: bool },
    LogoutAll,
    UnlinkIdentity { id: String, label: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingAccountConfirm {
    pub(super) spec: ConfirmDialogSpec,
    pub(super) action: PendingAccountAction,
}

#[cfg(test)]
pub(super) fn format_audit_details(details: &serde_json::Value) -> String {
    let Some(map) = details.as_object() else {
        return String::new();
    };
    let mut parts: Vec<String> = Vec::new();
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    keys.into_iter().for_each(|key| {
        let Some(val) = map.get(key) else {
            return;
        };
        let rendered = match val {
            serde_json::Value::Null => return,
            serde_json::Value::String(s) if s.trim().is_empty() => return,
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            other => other.to_string(),
        };
        parts.push(format!("{key}={rendered}"));
    });
    parts.join(", ")
}

pub(super) fn provider_display_name(
    provider_id: Option<&str>,
    fallback_issuer: &str,
    providers: &[AuthProviderView],
) -> String {
    if let Some(pid) = provider_id {
        if let Some(found) = providers.iter().find(|p| p.id.as_str() == pid) {
            let trimmed = found.display_name.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        return pid.to_string();
    }
    fallback_issuer
        .strip_prefix("https://")
        .or_else(|| fallback_issuer.strip_prefix("http://"))
        .and_then(|s| s.split('/').next())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_issuer)
        .to_string()
}

pub(super) fn format_user_agent_label(ua: &str) -> String {
    let trimmed = ua.trim();
    if trimmed.is_empty() {
        return "Browser session".to_string();
    }
    if !trimmed.contains("Mozilla/") && !trimmed.contains('/') {
        return trimmed.to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    let browser = if lower.contains("edg/") {
        "Edge"
    } else if lower.contains("firefox/") {
        "Firefox"
    } else if lower.contains("chrome/") || lower.contains("chromium/") {
        "Chrome"
    } else if lower.contains("safari/") {
        "Safari"
    } else {
        "Browser"
    };
    let os = if lower.contains("iphone") || lower.contains("ipad") {
        "iOS"
    } else if lower.contains("android") {
        "Android"
    } else if lower.contains("mac os x") || lower.contains("macintosh") {
        "macOS"
    } else if lower.contains("windows") {
        "Windows"
    } else if lower.contains("linux") {
        "Linux"
    } else {
        ""
    };
    if os.is_empty() {
        browser.to_string()
    } else {
        format!("{browser} on {os}")
    }
}

pub(super) fn short_subject(subject: &str) -> String {
    if subject.chars().count() <= 24 {
        subject.to_string()
    } else {
        let prefix: String = subject.chars().take(24).collect();
        format!("{prefix}...")
    }
}

pub(super) fn identity_display_label(
    provider_id: Option<&str>,
    email: &str,
    subject: &str,
) -> String {
    let provider = provider_id.unwrap_or("oidc");
    if !email.trim().is_empty() {
        format!("{provider} ({email})")
    } else {
        format!("{provider} ({subject})")
    }
}

/// Filter configured OIDC providers down to ones not already linked to this account.
pub(super) fn linkable_providers(
    providers: &[AuthProviderView],
    identities: &[UserIdentityView],
) -> Vec<AuthProviderView> {
    let linked: HashSet<&str> = identities
        .iter()
        .filter_map(|i| i.provider_id.as_deref())
        .collect();
    providers
        .iter()
        .filter(|p| !linked.contains(p.id.as_str()))
        .cloned()
        .collect()
}

pub(super) fn is_audit_error(entry: &AuthAuditEntryView) -> bool {
    let action = entry.action.to_ascii_lowercase();
    action.contains("fail")
        || action.contains("error")
        || entry.details.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
}

pub(super) fn format_activity_sentence(entry: &AuthAuditEntryView) -> String {
    let provider = entry
        .provider_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match entry.action.as_str() {
        "session.login" | "login" => match provider {
            Some(p) => format!("Signed in via {p}"),
            None => "Signed in".to_string(),
        },
        "session.logout" | "logout" => "Signed out".to_string(),
        "session.revoked" | "session_revoked" => "Signed out a browser session".to_string(),
        "session.revoked_all" => {
            let count = entry
                .details
                .get("revoked_count")
                .or_else(|| entry.details.get("revoked_sessions"))
                .and_then(serde_json::Value::as_u64);
            match count {
                Some(1) => "Signed out 1 browser session".to_string(),
                Some(n) => format!("Signed out {n} browser sessions"),
                None => "Signed out all browser sessions".to_string(),
            }
        }
        "session.backchannel_logout" => match provider {
            Some(p) => format!("Signed out by {p} (back-channel logout)"),
            None => "Signed out by identity provider".to_string(),
        },
        "identity.linked" | "identity_linked" => match provider {
            Some(p) => format!("Linked {p} identity"),
            None => "Linked sign-in identity".to_string(),
        },
        "identity.unlinked" | "identity_unlinked" => match provider {
            Some(p) => format!("Unlinked {p} identity"),
            None => "Unlinked sign-in identity".to_string(),
        },
        "invite.redeemed" => "Redeemed account invite".to_string(),
        "user.provisioned" => match provider {
            Some(p) => format!("Provisioned account via {p}"),
            None => "Provisioned account".to_string(),
        },
        other => other.replace(['.', '_'], " "),
    }
}

pub(super) fn audit_entry_matches_filter(entry: &AuthAuditEntryView, filter: AuditFilter) -> bool {
    let action = entry.action.to_ascii_lowercase();
    match filter {
        AuditFilter::All => true,
        AuditFilter::Sessions => {
            action.starts_with("session.")
                || action.contains("session")
                || action.contains("login")
                || action.contains("logout")
                || action.contains("reauth")
                || action.contains("auth")
        }
        AuditFilter::Identities => {
            action.starts_with("identity.")
                || action.starts_with("invite.")
                || action.starts_with("user.")
                || action.contains("identit")
                || action.contains("link")
        }
    }
}
