//! What the pools need to know. The caller reads its settings, checks them and fills in these types.

use std::iter::{once, repeat};
use std::time::Duration;

use myctx_age_keys::AgeIdentities;
use myctx_secret::SecretText;
use nutype::nutype;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use zeroize::Zeroizing;

/// The address of a PostgreSQL database, usually with a password.
///
/// It is clear where the password ends. Otherwise `sqlx` could take a part of it for something else, such as a setting,
/// and show it in the log.
#[nutype(
    sanitize(with = |url: SecretText| normalize(url.expose())),
    validate(with = check_login, error = UnclearDatabaseUrl),
    derive(Debug, Clone, AsRef)
)]
pub struct DatabaseUrl(SecretText);

/// Does not show the address, because it has the password in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the address of the database must look like postgresql://user:password@host/database, without tabs and line breaks. Write %40 for every other @. In the password, also write %2F for /, %3F for ?, %23 for # and %25 for %"
)]
pub struct UnclearDatabaseUrl;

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
///    `sqlx` reads the query like a web form, so what has a meaning there is escaped.
/// 3. Escapes `?` and `#` in the password, see [`escape_password`].
fn normalize(raw: &str) -> SecretText {
    // Without `%`: the login may be escaped already.
    const IN_QUERY: &AsciiSet = &CONTROLS.add(b'&').add(b'+').add(b'#').add(b'@');

    let raw = escape_password(raw);
    let raw = raw.as_str();
    // The login comes first, because a password can have a `?`.
    let (scheme, login, rest) = login_without_host(raw).unwrap_or(("", "", raw));
    let Some((path, query)) = rest.split_once('?') else {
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
    let (scheme, login, path) = if is_socket {
        (scheme, login, path)
    } else {
        ("", "", &raw[..raw.len() - query.len() - 1])
    };
    let (user, password) = login.split_once(':').unwrap_or((login, ""));
    let moved = [("user=", user), ("password=", password)]
        .into_iter()
        .filter(|(name, value)| !value.is_empty() && !kept.iter().any(|kv| kv.starts_with(name)));

    // It has room for all of it. If it had to grow, it could leave an unwiped copy behind.
    // Escaping makes one byte into three.
    let room = 3 * raw.len() + "user=&password=&".len();
    let mut url = Zeroizing::new(String::with_capacity(room));
    url.push_str(scheme);
    url.push_str(path);
    let mut separators = once('?').chain(repeat('&'));
    moved
        .zip(&mut separators)
        .for_each(|((name, value), separator)| {
            url.push(separator);
            url.push_str(name);
            url.extend(utf8_percent_encode(value, IN_QUERY));
        });
    kept.iter().zip(separators).for_each(|(kv, separator)| {
        url.push(separator);
        url.push_str(kv);
    });
    url.as_str().into()
}

/// For `sqlx`, a `/`, `?` or `#` ends the login. If one of them is in the password, the `@` before the host comes after
/// it. Without `//` there is no login, and `sqlx` takes all of it for the name of the database. It also drops tabs and
/// line breaks without a word, which would change the password.
fn check_login(url: &SecretText) -> Result<(), UnclearDatabaseUrl> {
    let (_, address) = split_scheme(url.expose()).ok_or(UnclearDatabaseUrl)?;
    let (_, after_login) = address.split_once(['/', '?', '#']).unwrap_or_default();
    if after_login.contains('@') || address.contains(['\t', '\n', '\r']) {
        return Err(UnclearDatabaseUrl);
    }
    Ok(())
}

/// For `psql`, a login goes up to the first `@` before a `/`. For `sqlx`, a `?` or `#` also ends it.
fn escape_password(raw: &str) -> Zeroizing<String> {
    const IN_PASSWORD: &AsciiSet = &AsciiSet::EMPTY.add(b'?').add(b'#');

    let (before, password, after) = split_password(raw).unwrap_or((raw, "", ""));
    // It has room for all of it, as in `normalize`.
    let mut escaped = Zeroizing::new(String::with_capacity(3 * raw.len()));
    escaped.push_str(before);
    escaped.extend(utf8_percent_encode(password, IN_PASSWORD));
    escaped.push_str(after);
    escaped
}

/// The password, with what is before and after it.
///
/// `db.example:5432?user=alice@example.com` also looks like a login. It has none here, because `example.com` would
/// become the host. A password like `12?a=b` looks the same, so [`check_login`] refuses both.
fn split_password(raw: &str) -> Option<(&str, &str, &str)> {
    let (_, address) = split_scheme(raw)?;
    let (login, _) = address.split_once('@')?;
    let (name, password) = login.split_once(':')?;
    let is_host = name.starts_with('[') || name.contains(['?', '#']);
    let is_port_with_query = password.split_once('?').is_some_and(|(port, query)| {
        (port.is_empty() || port.parse::<u16>().is_ok()) && query.contains('=')
    });
    if login.contains('/') || is_host || is_port_with_query {
        return None;
    }
    let (before, rest) = raw.split_at(raw.len() - address.len() + name.len() + 1);
    let (password, after) = rest.split_at(password.len());
    Some((before, password, after))
}

fn split_scheme(raw: &str) -> Option<(&str, &str)> {
    ["postgresql://", "postgres://"]
        .into_iter()
        .find(|scheme| raw.starts_with(scheme))
        .map(|scheme| raw.split_at(scheme.len()))
}

/// The scheme, the login and what follows, if the address has a login but no host.
fn login_without_host(raw: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = split_scheme(raw)?;
    let (authority, rest) = rest.split_at(rest.find('/')?);
    let login = authority.strip_suffix('@')?;
    (!login.is_empty()).then_some((scheme, login, rest))
}

#[cfg(test)]
mod tests {
    use percent_encoding::percent_decode_str;
    use rstest::rstest;
    use sqlx::ConnectOptions as _;
    use sqlx::postgres::PgConnectOptions;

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
    #[case::a_name_with_an_at_sign_after_the_host(
        "postgresql://db.example:5432?user=alice%40example.com&dbname=context",
        "postgresql://db.example:5432?user=alice%40example.com&dbname=context"
    )]
    #[case::at_signs_in_the_login(
        "postgresql://alice@example.com:p@ss@db.example/context",
        "postgresql://alice@example.com:p@ss@db.example/context"
    )]
    #[case::non_socket_empty_host_untouched(
        "postgresql://context@/context",
        "postgresql://context@/context"
    )]
    fn an_address_for_psql_also_works_here(
        #[case] raw: &str,
        #[case] expected: &str,
    ) -> anyhow::Result<()> {
        assert_eq!(
            DatabaseUrl::try_new(raw.into())?.as_ref().expose(),
            expected
        );
        Ok(())
    }

    #[rstest]
    #[case::a_password_like_a_port_and_a_setting("postgresql://alice:12?a=b@db.example/context")]
    #[case::a_password_with_a_slash("postgresql://alice:12/horse@db.example/context")]
    #[case::a_password_with_an_at_sign_and_more("postgresql://alice:p@ss?horse@db.example")]
    #[case::the_same_for_a_socket("postgresql://alice:12/horse@/context?host=/run/postgresql")]
    #[case::two_possible_hosts("postgresql://alice:pass@db.example/report@archive.example/2025")]
    #[case::a_setting("postgresql://db.example:5432?user=alice@example.com")]
    #[case::a_setting_after_an_ipv6_host("postgresql://[::1]?user=alice@example.com")]
    #[case::a_number_sign("postgresql://db.example#note@example.com")]
    #[case::no_slashes("postgresql:alice:horse@db.example/context")]
    #[case::no_scheme("alice:horse@db.example/context")]
    #[case::a_line_break("postgresql://alice:12\nhorse@db.example/context")]
    #[case::a_carriage_return("postgresql://alice:12\rhorse@db.example/context")]
    #[case::a_tab("postgresql://alice:12\thorse@db.example/context")]
    fn an_unclear_address_is_refused(#[case] raw: &str) {
        assert_eq!(
            DatabaseUrl::try_new(raw.into()).err(),
            Some(UnclearDatabaseUrl)
        );
    }

    #[rstest]
    #[case::question_mark_after_a_number("12?abc")]
    #[case::number_sign("12#abc")]
    #[case::several("p?a=b#c&d+e?")]
    #[case::colon_before_a_number("abc:12?a=b")]
    #[case::number_that_is_no_port("123456?a=b")]
    fn sqlx_reads_the_whole_password_before_a_host(#[case] password: &str) -> anyhow::Result<()> {
        let raw = format!("postgresql://alice:{password}@db.example:5433/context?sslmode=require");
        let url = DatabaseUrl::try_new(raw.into())?;
        let read = url.as_ref().expose().parse::<PgConnectOptions>()?;
        assert_eq!((read.get_host(), read.get_port()), ("db.example", 5433));
        assert_eq!(read.get_username(), "alice");
        assert_eq!(read.get_database(), Some("context"));
        let read = read.to_url_lossy();
        let found = percent_decode_str(read.password().unwrap_or_default()).decode_utf8()?;
        assert_eq!(found, password);
        Ok(())
    }

    #[test]
    fn sqlx_reads_the_whole_login_of_an_address_for_a_socket() -> anyhow::Result<()> {
        let raw = "postgresql://a+b:c&d@e#f=g?h%26i%2Bé@/context?host=/run/postgresql";
        let url = DatabaseUrl::try_new(raw.into())?;
        let read = url
            .as_ref()
            .expose()
            .parse::<PgConnectOptions>()?
            .to_url_lossy();
        let login = [Some(read.username()), read.password()]
            .map(|text| percent_decode_str(text.unwrap_or_default()).decode_utf8_lossy());
        assert_eq!(login, ["a+b", "c&d@e#f=g?h&i+é"]);

        let again = DatabaseUrl::try_new(url.as_ref().clone())?;
        assert_eq!(again.as_ref().expose(), url.as_ref().expose());
        Ok(())
    }
}
