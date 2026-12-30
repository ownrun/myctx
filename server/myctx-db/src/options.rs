//! What the pools need to know. The caller reads its settings, checks them and fills in these types.

use std::iter::{once, repeat};
use std::time::Duration;

use myctx_age_keys::AgeIdentities;
use myctx_secret::SecretText;
use nutype::nutype;
use zeroize::Zeroizing;

/// The address of a PostgreSQL database, usually with a password.
#[nutype(
    sanitize(with = |url: SecretText| normalize(url.expose())),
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
fn normalize(raw: &str) -> SecretText {
    let Some((base, query)) = raw.split_once('?') else {
        return raw.into();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|kv| *kv != "sslrootcert=system" && !kv.is_empty())
        .collect();
    let is_socket = kept.iter().any(|kv| {
        kv.strip_prefix("host=")
            .is_some_and(|v| v.starts_with('/') || v.starts_with("%2F") || v.starts_with("%2f"))
    });
    let (scheme, login, path) = is_socket
        .then(|| login_without_host(base))
        .flatten()
        .unwrap_or((base, "", ""));
    let (user, password) = login.split_once(':').unwrap_or((login, ""));
    let moved = [("user=", user), ("password=", password)]
        .into_iter()
        .filter(|(name, value)| !value.is_empty() && !kept.iter().any(|kv| kv.starts_with(name)));

    // It has room for all of it. If it had to grow, it could leave an unwiped copy behind.
    let room = raw.len() + "user=&password=&".len();
    let mut url = Zeroizing::new(String::with_capacity(room));
    url.push_str(scheme);
    url.push_str(path);
    moved
        .chain(kept.iter().map(|kv| ("", *kv)))
        .zip(once('?').chain(repeat('&')))
        .for_each(|((name, value), separator)| {
            url.push(separator);
            url.push_str(name);
            url.push_str(value);
        });
    url.as_str().into()
}

/// The scheme, the login and the path, if the address has a login but no host.
fn login_without_host(base: &str) -> Option<(&str, &str, &str)> {
    let scheme = ["postgresql://", "postgres://"]
        .into_iter()
        .find(|scheme| base.starts_with(scheme))?;
    let (scheme, rest) = base.split_at(scheme.len());
    let (authority, path) = rest.split_at(rest.find('/')?);
    let login = authority.strip_suffix('@')?;
    (!login.is_empty()).then_some((scheme, login, path))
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
    #[case::unix_socket_with_a_password(
        "postgresql://context:pass@/context?host=/run/postgresql",
        "postgresql:///context?user=context&password=pass&host=/run/postgresql"
    )]
    #[case::unix_socket_keeps_the_login_of_the_query(
        "postgresql://alice:old@/context?user=context&password=pass&host=/run/postgresql",
        "postgresql:///context?user=context&password=pass&host=/run/postgresql"
    )]
    #[case::non_socket_empty_host_untouched(
        "postgresql://context@/context",
        "postgresql://context@/context"
    )]
    fn an_address_for_psql_also_works_here(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(DatabaseUrl::new(raw.into()).as_ref().expose(), expected);
    }
}
