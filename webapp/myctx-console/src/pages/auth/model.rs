use std::collections::HashSet;

use myctx_console_api::auth::{AuthAuditEntryView, AuthProviderView, UserIdentityView};
use myctx_types::{OidcProviderId, SessionUuid};

use crate::routes::AuditFilter;
use crate::systems::access_label;
use crate::ui::{PendingConfirm, format_secret};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PendingAccountAction {
    RevokeSession { id: SessionUuid, is_current: bool },
    LogoutAll,
    UnlinkIdentity { id: String, label: String },
}

pub(super) type PendingAccountConfirm = PendingConfirm<PendingAccountAction>;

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
        .filter_map(|i| i.provider_id.as_ref().map(OidcProviderId::as_str))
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
        action => format_agent_activity(action, &entry.details)
            .unwrap_or_else(|| action.replace(['.', '_'], " ")),
    }
}

/// What an assistant asked for or read, and what the person decided. Older events are called `secret`.
/// The server adds names only for what the person can still see.
fn format_agent_activity(action: &str, details: &serde_json::Value) -> Option<String> {
    let text = |key: &str| details.get(key).and_then(serde_json::Value::as_str);
    let agent = text("agent_name").unwrap_or("an assistant");
    let record =
        text("title").map_or_else(|| "a record".to_string(), |title| format!("\"{title}\""));
    let verb = if text("level") == Some("edit") {
        "edit"
    } else {
        "read"
    };
    let account = account_named(details);
    let access = || {
        text("access")
            .and_then(|access| access.parse().ok())
            .map_or("another setting", access_label)
    };
    let sentence = match action {
        "approval.ask" | "secret.request" => format!("{agent} asked to {verb} {record}"),
        "approval.allow" | "secret.once" | "secret.always" => {
            format!("Allowed {agent} to {verb} {record}")
        }
        "approval.deny" | "secret.deny" => format!("Did not allow {agent} to {verb} {record}"),
        "approval.end" | "secret.revoke" | "secret.invalidate" => {
            format!("Access of {agent} to {record} ended")
        }
        "request.ask" => format!("{agent} asked to {}", request_verb(details, &record)),
        "request.allow" => format!("Allowed {agent} to {}", request_verb(details, &record)),
        "request.deny" => format!(
            "Did not allow {agent} to {}",
            request_verb(details, &record)
        ),
        // Reading it can still fail after this.
        "request.use" => format!("{agent} was allowed to read {}", asked_secret(details)),
        "approval.ask_again" => format!("Let {agent} ask again for {record}"),
        "request.ask_again" => format!(
            "Let {agent} ask again to {}",
            request_verb(details, &record)
        ),
        "secret.read" => format!("{agent} read {record}"),
        "agent.access" => format!("Changed the access of {agent}"),
        "account.access" => format!("Set {account} to {} for assistants", access()),
        "agent.account" if text("access").is_none() => {
            format!("Let the setting of {account} count for {agent}")
        }
        "agent.account" => format!("Set {account} to {} for {agent}", access()),
        "agent.default" => match details
            .get("selected_only")
            .and_then(serde_json::Value::as_bool)
        {
            Some(true) => "New assistants now start without access".to_string(),
            _ => "New assistants no longer start without access".to_string(),
        },
        _ => return None,
    };
    // Only the replacement for a missing name can start in lower case.
    Some(match sentence.strip_prefix("an assistant") {
        Some(rest) => format!("An assistant{rest}"),
        None => sentence,
    })
}

fn account_named(details: &serde_json::Value) -> String {
    details
        .get("account_name")
        .and_then(serde_json::Value::as_str)
        .map_or_else(
            || "a connected account".to_string(),
            |name| format!("\"{name}\""),
        )
}

/// The log does not name the item.
fn asked_secret(details: &serde_json::Value) -> String {
    let key = details.get("key").and_then(serde_json::Value::as_str);
    let secret = format_secret(key.unwrap_or("secret"), None);
    format!("the {secret} of an item in your password manager")
}

/// What an assistant asked the person to allow once. The log names only the first record.
fn request_verb(details: &serde_json::Value, record: &str) -> String {
    let text = |key: &str| details.get(key).and_then(serde_json::Value::as_str);
    let what = match details.get("records").and_then(serde_json::Value::as_u64) {
        Some(count) if count > 1 => format!("{record} and {} more", count - 1),
        _ => match text("circle") {
            Some(circle) => format!("the circle {circle}"),
            None => record.to_string(),
        },
    };
    match text("do").unwrap_or_default() {
        "move" => format!("move {what}"),
        "mark_ordinary" => format!("make {what} ordinary"),
        "restore" | "restore_circle" => format!("restore {what}"),
        "restore_version" => format!("go back to an earlier version of {what}"),
        "delete" => match details.get("version").and_then(serde_json::Value::as_u64) {
            Some(version) => format!("delete version {version} of {what}"),
            None => format!("delete {what}"),
        },
        "share" => format!("share {what}"),
        "unshare" | "unshare_member" => format!("stop sharing {what}"),
        "set_member_role" | "set_circle_access" => format!("change a role on {what}"),
        "set_circle_member_role" => format!("change a role in {what}"),
        "leave" => format!("give up access to {what}"),
        "add_circle_member" => format!("add someone to {what}"),
        "remove_circle_member" => format!("remove someone from {what}"),
        "leave_circle" => format!("leave {what}"),
        "join_ownership" => format!("turn on joint ownership of {what}"),
        "list_assistants" => "see your assistants".to_string(),
        "set_assistant_access" => "change what an assistant may do".to_string(),
        "end_approvals" => "end approvals".to_string(),
        "list_reads" => format!("see who opened {what}"),
        "list_sign_ins" => "see your sign-ins".to_string(),
        "show_password" => format!("see {}", asked_secret(details)),
        "use_account" => format!("use {}", account_named(details)),
        _ => format!("change who can use {what}"),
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
