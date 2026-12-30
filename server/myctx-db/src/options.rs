//! What the pools need to know. The caller reads its settings, checks them and fills in these types.

use std::time::Duration;

use myctx_age_keys::AgeIdentities;
use myctx_secret::SecretText;
use nutype::nutype;

/// The address of a PostgreSQL database, usually with a password.
#[nutype(
    sanitize(with = |url: SecretText| normalize(url.expose()).into()),
    derive(Debug, Clone, AsRef)
)]
pub struct DatabaseUrl(SecretText);

#[derive(Debug, Clone)]
pub struct PoolOptions {
    pub url: DatabaseUrl,
    pub max_connections: u32,
    /// Connections for old files that are still in the database.
    pub file_max_connections: u32,
    pub statement_timeout: Duration,
    /// The same for a transaction with a file.
    pub file_statement_timeout: Duration,
    /// The private `age` key that opens the key of the database.
    pub server_key: Option<AgeIdentities>,
    pub quotas: QuotaOptions,
}

/// How much people may store and use. PostgreSQL enforces it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuotaOptions {
    /// All limits as JSON for `context._quota_limits`. Empty if there are none.
    pub policy: String,
    /// Whether the server or anybody has a limit for embeddings.
    pub limits_embeddings: bool,
    /// Whether the server or anybody has a limit for files.
    pub limits_files: bool,
}

/// The same address works in `psql` and in `sqlx`:
/// 1. Strips `sslrootcert=system` (used by `libpq`, rejected by `sqlx` + `rustls-webpki`).
/// 2. Rewrites Unix-socket peer URLs of the form `postgres(ql)://<user>[:<pass>]@/<db>?...host=/...`
///    into `postgres(ql):///<db>?user=<user>&...` because `url::Url` rejects userinfo with an empty host.
fn normalize(raw: &str) -> String {
    let Some((base, query)) = raw.split_once('?') else {
        return raw.to_string();
    };

    let mut kept: Vec<String> = query
        .split('&')
        .filter(|kv| *kv != "sslrootcert=system" && !kv.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    let has_unix_socket_host = kept.iter().any(|kv| {
        kv.strip_prefix("host=")
            .is_some_and(|v| v.starts_with('/') || v.starts_with("%2F") || v.starts_with("%2f"))
    });

    let rewritten_base = if has_unix_socket_host {
        let scheme_split = base
            .strip_prefix("postgresql://")
            .map(|rest| ("postgresql://", rest))
            .or_else(|| {
                base.strip_prefix("postgres://")
                    .map(|rest| ("postgres://", rest))
            });
        if let Some((scheme, rest)) = scheme_split
            && let Some(slash_idx) = rest.find('/')
        {
            let authority = &rest[..slash_idx];
            let path = &rest[slash_idx..];
            if let Some(userinfo) = authority.strip_suffix('@')
                && !userinfo.is_empty()
            {
                let (user, pass) = match userinfo.split_once(':') {
                    Some((u, p)) => (u, Some(p)),
                    None => (userinfo, None),
                };
                let mut prefix = Vec::new();
                if !user.is_empty() && !kept.iter().any(|kv| kv.starts_with("user=")) {
                    prefix.push(format!("user={user}"));
                }
                if let Some(p) = pass
                    && !p.is_empty()
                    && !kept.iter().any(|kv| kv.starts_with("password="))
                {
                    prefix.push(format!("password={p}"));
                }
                if !prefix.is_empty() {
                    prefix.extend(kept);
                    kept = prefix;
                }
                Some(format!("{scheme}{path}"))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let final_base = rewritten_base.as_deref().unwrap_or(base);
    if kept.is_empty() {
        final_base.to_string()
    } else {
        format!("{final_base}?{}", kept.join("&"))
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::no_query(
        "postgresql://user:pass@db.example:5432/context",
        "postgresql://user:pass@db.example:5432/context"
    )]
    #[case::only_sslrootcert_system(
        "postgresql://user:pass@db.example:5432/context?sslrootcert=system",
        "postgresql://user:pass@db.example:5432/context"
    )]
    #[case::strips_trailing_sslrootcert_system(
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=system",
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full"
    )]
    #[case::strips_leading_sslrootcert_system(
        "postgresql://user:pass@db.example:5432/context?sslrootcert=system&connect_timeout=10",
        "postgresql://user:pass@db.example:5432/context?connect_timeout=10"
    )]
    #[case::preserves_custom_sslrootcert_path(
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=/etc/ssl/ca.pem",
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=/etc/ssl/ca.pem"
    )]
    #[case::drops_empty_query_segments(
        "postgresql://user:pass@db.example:5432/context?&&sslrootcert=system&&sslmode=require&",
        "postgresql://user:pass@db.example:5432/context?sslmode=require"
    )]
    #[case::unix_socket_peer_dsn(
        "postgresql://context@/context?host=/run/postgresql",
        "postgresql:///context?user=context&host=/run/postgresql"
    )]
    #[case::unix_socket_peer_dsn_strips_sslrootcert(
        "postgres://myctx_mcp@/context?host=/run/postgresql&sslrootcert=system",
        "postgres:///context?user=myctx_mcp&host=/run/postgresql"
    )]
    #[case::unix_socket_peer_dsn_encoded_host(
        "postgresql://alice@/context?host=%2Frun%2Fpostgresql",
        "postgresql:///context?user=alice&host=%2Frun%2Fpostgresql"
    )]
    #[case::non_socket_empty_host_untouched(
        "postgresql://context@/context",
        "postgresql://context@/context"
    )]
    fn an_address_for_psql_also_works_here(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(DatabaseUrl::new(raw.into()).as_ref().expose(), expected);
    }
}
