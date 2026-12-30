//! What the pools need to know. The caller reads its settings, checks them and fills in these types.

use std::iter::{once, repeat};
use std::time::Duration;

use myctx_age_keys::AgeIdentities;
use myctx_secret::SecretText;
use nutype::nutype;
use percent_encoding::{
    AsciiSet, CONTROLS, PercentDecode, percent_decode_str, utf8_percent_encode,
};
use zeroize::Zeroizing;

/// All settings in an address that `sqlx` 0.9 reads, besides `options[...]`. Compare it with `parse_from_url` there
/// after an update.
const SQLX_SETTINGS: [&str; 18] = [
    "application_name",
    "dbname",
    "host",
    "hostaddr",
    "options",
    "password",
    "port",
    "ssl-ca",
    "ssl-cert",
    "ssl-key",
    "ssl-mode",
    "ssl-root-cert",
    "sslcert",
    "sslkey",
    "sslmode",
    "sslrootcert",
    "statement-cache-capacity",
    "user",
];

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
///    `sqlx` reads the query like a web form, so what has a meaning there is escaped.
/// 3. Escapes `?`, `#` and `/` in the password, see [`split_password`].
/// 4. Drops the settings that `sqlx` does not know, and replaces a wrong `sslmode`. It would show their values in the
///    log or in an error, and they can be a part of a password that it reads wrongly.
fn normalize(raw: &str) -> SecretText {
    // Without `%`: the login may be escaped already.
    const IN_QUERY: &AsciiSet = &CONTROLS.add(b'&').add(b'+').add(b'#');

    let raw = escape_password(raw);
    let raw = raw.as_str();
    // The login comes first, because a name can have a `?`.
    let (scheme, login, rest) = login_without_host(raw)
        .filter(|(_, _, rest)| has_socket(rest))
        .unwrap_or(("", "", raw));
    let Some((path, query)) = split_query(rest) else {
        return raw.into();
    };
    let (kept, unknown): (Vec<&str>, Vec<&str>) = query
        .split('&')
        .filter(|kv| *kv != "sslrootcert=system" && !kv.is_empty())
        .map(|kv| {
            if has_wrong_sslmode(kv) {
                "sslmode=not-a-mode"
            } else {
                kv
            }
        })
        .partition(|kv| is_sqlx_setting(kv));
    if !unknown.is_empty() {
        tracing::warn!(
            "ignoring settings in the address of the database that myctx does not know. They are not shown, because they can be a part of the password. If the password has a %, @, /, ? or #, write %25, %40, %2F, %3F or %23 for it"
        );
    }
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

/// For `sqlx`, a `?`, `#` or `/` ends the login.
fn escape_password(raw: &str) -> Zeroizing<String> {
    const IN_PASSWORD: &AsciiSet = &AsciiSet::EMPTY.add(b'?').add(b'#').add(b'/');

    let (before, password, after) = split_password(raw).unwrap_or((raw, "", ""));
    // It has room for all of it, as in `normalize`.
    let mut escaped = Zeroizing::new(String::with_capacity(3 * raw.len()));
    escaped.push_str(before);
    escaped.extend(utf8_percent_encode(password, IN_PASSWORD));
    escaped.push_str(after);
    escaped
}

/// The password, with what is before and after it. It goes from the first `:` to the first `@` that a host can follow.
///
/// Another `@` can come later, as in `alice:pass@db.example/my@name`. So `alice:12/abc@db.example` has no password
/// here: it can be a host with a port and the name `abc@db.example`. If a `/` follows, it is a password.
fn split_password(raw: &str) -> Option<(&str, &str, &str)> {
    let (_, address) = split_scheme(raw)?;
    let (name, rest) = without_query(address).split_once(':')?;
    let is_port_and_database = rest.split_once('/').is_some_and(|(port, database)| {
        let is_port = port.is_empty() || port.parse::<u16>().is_ok();
        is_port && !has_path_after_at(database)
    });
    if name.starts_with('[') || name.contains(['/', '?', '#']) || is_port_and_database {
        return None;
    }
    let (password, _) = rest
        .match_indices('@')
        .map(|(at, _)| rest.split_at(at))
        .find(|(_, after)| after.strip_prefix('@').is_some_and(is_host))?;
    let (before, rest) = raw.split_at(raw.len() - address.len() + name.len() + 1);
    let (password, after) = rest.split_at(password.len());
    Some((before, password, after))
}

/// Whether this is a host and what can follow it. A later `@` is in the name of the database or in a setting.
fn is_host(address: &str) -> bool {
    let host = address.split(['/', '?', '#']).next().unwrap_or_default();
    let Some((before, _)) = address.rsplit_once('@') else {
        return true;
    };
    !host.contains('@')
        && !has_path_after_at(address)
        && before.strip_prefix(host).is_some_and(|rest| {
            rest.starts_with('/') || rest.starts_with('?') && rest.contains('=')
        })
}

/// Whether a `/` comes after the last `@`. Then the `@` is before a host.
fn has_path_after_at(address: &str) -> bool {
    address
        .rsplit_once('@')
        .is_some_and(|(_, after)| after.contains('/'))
}

/// The query starts at the first `?` with a setting of `sqlx` before the next `?`. Any other `?` can be in a password.
fn without_query(address: &str) -> &str {
    address
        .match_indices('?')
        .map(|(at, _)| address.split_at(at))
        .find(|(_, query)| {
            let settings = query.split('?').nth(1).unwrap_or_default();
            settings.split('&').any(is_sqlx_setting)
        })
        .map_or(address, |(before, _)| before)
}

fn is_sqlx_setting(setting: &str) -> bool {
    let (name, _) = split_setting(setting);
    SQLX_SETTINGS
        .iter()
        .any(|known| name.clone().eq(known.bytes()))
        || name.take(8).eq(*b"options[")
}

fn has_wrong_sslmode(setting: &str) -> bool {
    let (name, value) = split_setting(setting);
    let is_sslmode = ["sslmode", "ssl-mode"]
        .iter()
        .any(|known| name.clone().eq(known.bytes()));
    let is_right = [
        "disable",
        "allow",
        "prefer",
        "require",
        "verify-ca",
        "verify-full",
    ]
    .iter()
    .any(|mode| {
        value
            .clone()
            .map(|byte| byte.to_ascii_lowercase())
            .eq(mode.bytes())
    });
    is_sslmode && !is_right
}

/// The name and the value, without their escapes.
fn split_setting(setting: &str) -> (PercentDecode<'_>, PercentDecode<'_>) {
    let (name, value) = setting.split_once('=').unwrap_or((setting, ""));
    (percent_decode_str(name), percent_decode_str(value))
}

/// The path and the query, without the fragment after a `#`, which `sqlx` ignores.
fn split_query(address: &str) -> Option<(&str, &str)> {
    let (address, _) = address.split_once('#').unwrap_or((address, ""));
    address.split_once('?')
}

fn split_scheme(raw: &str) -> Option<(&str, &str)> {
    ["postgresql://", "postgres://"]
        .into_iter()
        .find(|scheme| raw.starts_with(scheme))
        .map(|scheme| raw.split_at(scheme.len()))
}

fn has_socket(address: &str) -> bool {
    let (_, query) = split_query(address).unwrap_or_default();
    query
        .split('&')
        .filter_map(|setting| setting.strip_prefix("host="))
        .any(|host| {
            ["/", "%2F", "%2f"]
                .iter()
                .any(|root| host.starts_with(root))
        })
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
    use anyhow::Context as _;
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
        "postgresql://user:pass@db.example:5432/context?sslrootcert=system&application_name=myctx",
        "postgresql://user:pass@db.example:5432/context?application_name=myctx"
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
    #[case::a_query_after_the_host_is_no_login(
        "postgresql://db.example:5432?user=alice@example.com&dbname=context",
        "postgresql://db.example:5432?user=alice@example.com&dbname=context"
    )]
    #[case::nor_is_one_after_an_ipv6_host(
        "postgresql://[::1]?user=alice@example.com",
        "postgresql://[::1]?user=alice@example.com"
    )]
    #[case::nor_is_a_host_without_a_port(
        "postgresql://db.example?sslmode=require&user=alice@example.com",
        "postgresql://db.example?sslmode=require&user=alice@example.com"
    )]
    #[case::the_name_of_a_database_is_no_login(
        "postgresql://alice:pass@db.example:5432/my@name",
        "postgresql://alice:pass@db.example:5432/my@name"
    )]
    #[case::nor_is_it_after_a_port(
        "postgresql://db.example:5432/my@name?user=alice",
        "postgresql://db.example:5432/my@name?user=alice"
    )]
    #[case::nor_is_a_setting_that_is_dropped(
        "postgresql://alice:pass@db.example?abc=a@b",
        "postgresql://alice:pass@db.example"
    )]
    #[case::settings_that_sqlx_would_log(
        "postgresql://db.example/context?connect_timeout=10&options%5Bgeqo%5D=off&user=alice&abc",
        "postgresql://db.example/context?options%5Bgeqo%5D=off&user=alice"
    )]
    #[case::a_password_after_a_name_with_a_question_mark(
        "postgresql://a?b:pass@/context?user=alice",
        "postgresql://a"
    )]
    #[case::a_setting_after_the_fragment_does_not_count(
        "postgresql://alice:pass@db.example/context?abc=job#note&dbname=archive",
        "postgresql://alice:pass@db.example/context"
    )]
    #[case::a_host_in_the_name_of_a_database_is_no_socket(
        "postgresql://alice@/db&host=/run/postgresql?application_name=myctx",
        "postgresql://alice@/db&host=/run/postgresql?application_name=myctx"
    )]
    #[case::sslmode_in_capitals(
        "postgresql://db.example/context?sslmode=VERIFY-FULL&ssl-mode=verify%2Dca",
        "postgresql://db.example/context?sslmode=VERIFY-FULL&ssl-mode=verify%2Dca"
    )]
    #[case::a_part_of_a_password(
        "postgresql://alice:12?user=x&abc@db.example/context",
        "postgresql://alice:12?user=x"
    )]
    #[case::non_socket_empty_host_untouched(
        "postgresql://context@/context",
        "postgresql://context@/context"
    )]
    fn an_address_for_psql_also_works_here(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(DatabaseUrl::new(raw.into()).as_ref().expose(), expected);
    }

    #[rstest]
    #[case::question_mark_after_a_number("12?abc")]
    #[case::number_sign("12#abc")]
    #[case::several("p?a=b#c&d+e?")]
    #[case::colon_before_a_number("abc:12?a=b")]
    #[case::number_that_is_no_port("123456?a=b")]
    #[case::like_a_port_and_a_query("12?a=b")]
    #[case::two_parts_before_the_query("p?a&b")]
    #[case::like_a_port_and_a_database("12/abc")]
    #[case::like_a_host_and_a_database("p@s/s")]
    #[case::like_a_host_and_a_query("p@ss?a=b")]
    #[case::all_of_them("/@:?#&=+")]
    fn sqlx_reads_the_whole_password_before_a_host(#[case] password: &str) -> anyhow::Result<()> {
        let raw = format!("postgresql://alice:{password}@db.example:5433/context?sslmode=require");
        let url = DatabaseUrl::new(raw.into());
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
    fn a_wrong_sslmode_is_refused_without_its_value() -> anyhow::Result<()> {
        let raw = "postgresql://alice:12?sslmode=horse@db.example/context";
        let url = DatabaseUrl::new(raw.into());
        let error = url
            .as_ref()
            .expose()
            .parse::<PgConnectOptions>()
            .err()
            .context("a wrong mode was accepted")?;
        assert!(!format!("{error} {error:?}").contains("horse"), "{error}");
        Ok(())
    }

    #[test]
    fn a_later_at_sign_is_not_the_end_of_the_password() {
        let url = DatabaseUrl::new("postgresql://alice:a/b?c@db.example/my@name".into());
        assert_eq!(
            url.as_ref().expose(),
            "postgresql://alice:a%2Fb%3Fc@db.example/my@name"
        );
    }

    #[test]
    fn sqlx_reads_the_whole_login_of_an_address_for_a_socket() -> anyhow::Result<()> {
        let raw = "postgresql://a+b:c&d+e#f=g?h%26i%2Bé@/context?host=/run/postgresql";
        let url = DatabaseUrl::new(raw.into());
        let read = url
            .as_ref()
            .expose()
            .parse::<PgConnectOptions>()?
            .to_url_lossy();
        let login = [Some(read.username()), read.password()]
            .map(|text| percent_decode_str(text.unwrap_or_default()).decode_utf8_lossy());
        assert_eq!(login, ["a+b", "c&d+e#f=g?h&i+é"]);

        let again = DatabaseUrl::new(url.as_ref().clone());
        assert_eq!(again.as_ref().expose(), url.as_ref().expose());
        Ok(())
    }
}
