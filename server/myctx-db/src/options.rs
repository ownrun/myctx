//! What the pools need to know. The caller reads its settings, checks them and fills in these types.

use std::time::Duration;

use myctx_age_keys::AgeIdentities;
use myctx_secret::SecretText;
use nutype::nutype;
use percent_encoding::percent_decode_str;
use zeroize::Zeroizing;

/// The address of a PostgreSQL database, usually with a password.
///
/// The password is before the `@`, and it is clear where it ends. Otherwise `sqlx` could take a part of it for something
/// else, such as a setting, and show it in the log.
#[nutype(
    sanitize(with = |url: SecretText| normalize(url.expose())),
    validate(with = check_login, error = UnclearDatabaseUrl),
    derive(Debug, Clone, AsRef)
)]
pub struct DatabaseUrl(SecretText);

/// Does not show the address, because it has the password in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the address of the database must look like postgresql://user:password@host/database, with the password only before the @, and without tabs and line breaks. Write %40 for every other @ and %23 for every #. In the password, also write %2F for /, %3F for ? and %25 for %"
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

/// Makes an address for `psql` work in `sqlx`. [`check_login`] then says which ones are refused.
/// 1. Strips `sslrootcert=system` (used by `libpq`, rejected by `sqlx` + `rustls-webpki`).
/// 2. Gives the address of a Unix socket, `postgres(ql)://<user>[:<pass>]@/<db>?...host=/...`, a host, because
///    `url::Url` refuses a login without one. `sqlx` then uses the socket from the setting.
fn normalize(raw: &str) -> SecretText {
    let Some((address, query)) = raw.split_once('?') else {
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
    let (login, host, path) = address
        .split_once("@/")
        .filter(|_| is_socket)
        .map_or((address, "", ""), |(login, path)| (login, "@%2F/", path));
    let separator = if kept.is_empty() { "" } else { "?" };
    // `join` and `concat` make room for all of it first. If they had to grow, they could leave an unwiped copy behind.
    let query = Zeroizing::new(kept.join("&"));
    [login, host, path, separator, &query].concat().into()
}

/// For `sqlx`, a `/` or `?` ends the login. If one of them is in the password, the `@` before the host comes after it.
/// Without `//` there is no login, and `sqlx` takes all of it for the name of the database. It also drops tabs, line
/// breaks and all that follows a `#` without a word, which would change the password or the host.
///
/// In a setting, a `&` in the password would start the next setting, and `sqlx` logs the ones that it does not know.
/// `sslpassword` of `psql` is one of these.
fn check_login(url: &SecretText) -> Result<(), UnclearDatabaseUrl> {
    let (_, address) = split_scheme(url.expose()).ok_or(UnclearDatabaseUrl)?;
    let (_, after_login) = address.split_once(['/', '?']).unwrap_or_default();
    let (_, settings) = address.split_once('?').unwrap_or_default();
    let has_password = settings
        .split('&')
        .filter_map(|setting| setting.split('=').next())
        .any(|name| {
            let name = percent_decode_str(name).decode_utf8_lossy();
            name.to_lowercase().ends_with("password")
        });
    if has_password || after_login.contains('@') || address.contains(['#', '\t', '\n', '\r']) {
        return Err(UnclearDatabaseUrl);
    }
    Ok(())
}

fn split_scheme(raw: &str) -> Option<(&str, &str)> {
    ["postgresql://", "postgres://"]
        .into_iter()
        .find(|scheme| raw.starts_with(scheme))
        .map(|scheme| raw.split_at(scheme.len()))
}

#[cfg(test)]
mod tests {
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
        "postgresql://context@%2F/context?host=/run/postgresql"
    )]
    #[case::unix_socket_peer_dsn_strips_sslrootcert(
        "postgres://myctx_mcp@/context?host=/run/postgresql&sslrootcert=system",
        "postgres://myctx_mcp@%2F/context?host=/run/postgresql"
    )]
    #[case::unix_socket_peer_dsn_encoded_host(
        "postgresql://alice@/context?host=%2Frun%2Fpostgresql",
        "postgresql://alice@%2F/context?host=%2Frun%2Fpostgresql"
    )]
    #[case::unix_socket_with_a_password(
        "postgresql://context:pass@/context?host=/run/postgresql",
        "postgresql://context:pass@%2F/context?host=/run/postgresql"
    )]
    #[case::unix_socket_without_a_login(
        "postgresql:///context?host=/run/postgresql",
        "postgresql:///context?host=/run/postgresql"
    )]
    #[case::a_name_with_an_at_sign_after_the_host(
        "postgresql://db.example:5432?user=alice%40example.com&dbname=context",
        "postgresql://db.example:5432?user=alice%40example.com&dbname=context"
    )]
    #[case::a_setting_about_passwords(
        "postgresql://db.example/context?options[password_encryption]=scram-sha-256",
        "postgresql://db.example/context?options[password_encryption]=scram-sha-256"
    )]
    #[case::at_signs_in_the_login(
        "postgresql://alice@example.com:p@ss@db.example/context",
        "postgresql://alice@example.com:p@ss@db.example/context"
    )]
    #[case::non_socket_empty_host_untouched(
        "postgresql://context@/context?host=db.example",
        "postgresql://context@/context?host=db.example"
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
    #[case::a_password_with_a_question_mark("postgresql://alice:12?abc@db.example/context")]
    #[case::a_password_with_a_number_sign("postgresql://alice:12#abc@db.example/context")]
    #[case::a_password_with_a_slash("postgresql://alice:12/horse@db.example/context")]
    #[case::a_password_with_an_at_sign_and_more("postgresql://alice:p@ss?horse@db.example")]
    #[case::a_slash_for_a_socket("postgresql://alice:12/horse@/context?host=/run/postgresql")]
    #[case::a_question_mark_for_a_socket("postgresql://alice:12?abc@/context?host=/run/postgresql")]
    #[case::a_number_sign_for_a_socket("postgresql://alice:12#abc@/context?host=/run/postgresql")]
    #[case::a_password_in_a_setting("postgresql://db.example/context?user=alice&password=horse")]
    #[case::the_same_for_a_socket("postgresql:///context?password=horse&host=/run/postgresql")]
    #[case::an_escaped_name_of_a_setting("postgresql://db.example/context?passw%6Frd=horse")]
    #[case::a_password_for_a_certificate("postgresql://db.example/context?sslpassword=horse")]
    #[case::capital_letters("postgresql://db.example/context?sslmode=require&Password=horse")]
    #[case::two_possible_hosts("postgresql://alice:pass@db.example/report@archive.example/2025")]
    #[case::a_setting("postgresql://db.example:5432?user=alice@example.com")]
    #[case::a_setting_after_an_ipv6_host("postgresql://[::1]?user=alice@example.com")]
    #[case::a_number_sign("postgresql://db.example#note@example.com")]
    #[case::a_socket_after_a_number_sign(
        "postgresql://alice@/context?host=db.example#note&host=/run/postgresql"
    )]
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

    #[test]
    fn sqlx_reads_the_whole_escaped_password_before_a_host() -> anyhow::Result<()> {
        let raw = "postgresql://alice:p%3Fa=b%23c%2Fd%40e%25&f+@db.example:5433/context";
        let url = DatabaseUrl::try_new(raw.into())?;
        let read = url.as_ref().expose().parse::<PgConnectOptions>()?;
        assert_eq!((read.get_host(), read.get_port()), ("db.example", 5433));
        let read = read.to_url_lossy();
        let found = percent_decode_str(read.password().unwrap_or_default()).decode_utf8()?;
        assert_eq!(found, "p?a=b#c/d@e%&f+");
        Ok(())
    }

    #[test]
    fn a_name_in_a_setting_wins_over_the_login() -> anyhow::Result<()> {
        let raw = "postgresql://alice@/context?user=context&host=/run/postgresql";
        let url = DatabaseUrl::try_new(raw.into())?;
        let read = url.as_ref().expose().parse::<PgConnectOptions>()?;
        assert_eq!(read.get_username(), "context");
        Ok(())
    }

    #[test]
    fn sqlx_reads_the_whole_login_of_an_address_for_a_socket() -> anyhow::Result<()> {
        let raw = "postgresql://a+b:c&d@e%23f=g%3Fh%26i%2Bé@/context?host=/run/postgresql";
        let url = DatabaseUrl::try_new(raw.into())?;
        let read = url.as_ref().expose().parse::<PgConnectOptions>()?;
        assert_eq!(read.get_socket(), Some(&"/run/postgresql".into()));
        let read = read.to_url_lossy();
        let login = [Some(read.username()), read.password()]
            .map(|text| percent_decode_str(text.unwrap_or_default()).decode_utf8_lossy());
        assert_eq!(login, ["a+b", "c&d@e#f=g?h&i+é"]);

        let again = DatabaseUrl::try_new(url.as_ref().clone())?;
        assert_eq!(again.as_ref().expose(), url.as_ref().expose());
        Ok(())
    }
}
