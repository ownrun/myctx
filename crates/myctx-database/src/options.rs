//! What the pools need to know. The caller reads its settings, checks them and fills in these types.

use std::time::Duration;

use anyhow::Context as _;
use myctx_secret::SecretText;
use nutype::nutype;
use percent_encoding::percent_decode_str;
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection as _, PgConnection};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::db::DatabaseUnreachable;

/// The address of a PostgreSQL database, usually with a password.
///
/// The password is before the `@`, and it is clear where it ends. Otherwise `sqlx` could take a part of it for something
/// else, such as a setting, and show it in the log. `sqlx` can read all of the address.
#[nutype(
    sanitize(with = |url: SecretText| normalize(url.expose())),
    validate(with = check, error = DatabaseUrlError),
    derive(Debug, Clone, AsRef)
)]
pub struct DatabaseUrl(SecretText);

/// The two application logins. A request always starts inside a runtime transaction.
#[derive(Debug, Clone, Copy)]
pub enum DatabaseLogin {
    Owner,
    Runtime,
}

impl DatabaseLogin {
    fn name(self) -> &'static str {
        match self {
            Self::Owner => "myctx_owner",
            Self::Runtime => "myctx_runtime",
        }
    }

    pub async fn check(self, conn: &mut PgConnection) -> sqlx::Result<()> {
        let expected = self.name();
        // No casts, functions or operators before the login is known.
        let (login, role): (String, String) = sqlx::query_as("SELECT session_user, current_user")
            .fetch_one(conn)
            .await?;
        if login != expected || role != expected {
            return Err(sqlx::Error::Protocol(format!(
                "must log in and start as {expected}"
            )));
        }
        Ok(())
    }
}

/// A completed comparison refused the override. Waiting for startup cannot fix it.
#[derive(Debug, thiserror::Error)]
pub enum DestinationMismatch {
    #[error("the two addresses reach different databases")]
    Database,
    #[error("the selected database login must be {0}")]
    Login(&'static str),
}

impl DatabaseUrl {
    async fn connect_for_comparison(&self, message: &'static str) -> anyhow::Result<PgConnection> {
        let options: PgConnectOptions = self
            .as_ref()
            .expose()
            .parse()
            .map_err(|_secret| anyhow::anyhow!(message))?;
        PgConnection::connect_with(&options).await.map_err(|error| {
            DatabaseUnreachable::redact(
                error,
                options.get_socket().is_some() || options.get_host().starts_with('/'),
                message,
            )
        })
    }

    /// Two addresses can use different logins. Even a restored copy with the same
    /// database name and records cannot see the live transaction lock.
    pub async fn check_destination(
        &self,
        original: &Self,
        login: DatabaseLogin,
    ) -> anyhow::Result<()> {
        let compare = async {
            let mut configured = original
                .connect_for_comparison("cannot connect to the configured database")
                .await?;
            let mut selected = self
                .connect_for_comparison("cannot connect to the selected database")
                .await?;
            let same = Self::shares_lock(&mut configured, &mut selected)
                .await
                .map_err(|error| {
                    DatabaseUnreachable::redact(
                        error,
                        false,
                        "cannot compare the two PostgreSQL connections",
                    )
                })?;
            anyhow::ensure!(same, DestinationMismatch::Database);
            match login.check(&mut selected).await {
                Err(sqlx::Error::Protocol(_)) => {
                    return Err(DestinationMismatch::Login(login.name()).into());
                }
                result => result.map_err(|error| {
                    DatabaseUnreachable::redact(
                        error,
                        false,
                        "cannot verify the selected database login",
                    )
                })?,
            }
            Ok(())
        };
        tokio::time::timeout(Duration::from_secs(10), compare)
            .await
            .context(DatabaseUnreachable(
                "timed out comparing the two PostgreSQL connections",
            ))?
    }

    async fn shares_lock(
        configured: &mut PgConnection,
        selected: &mut PgConnection,
    ) -> Result<bool, sqlx::Error> {
        // The low half of UUIDv7 is random apart from the two variant bits.
        let (_, key) = Uuid::now_v7().as_u64_pair();
        let (a, b) = ((key >> 32) as i32, key as i32);
        let mut tx = configured.begin().await?;
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1, $2)")
            .bind(a)
            .bind(b)
            .execute(&mut *tx)
            .await?;
        let visible = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM pg_catalog.pg_locks
               WHERE locktype = 'advisory' AND mode = 'ExclusiveLock' AND granted
                 AND database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())
                 AND classid = $1::int4::oid AND objid = $2::int4::oid AND objsubid = 2)",
        ).bind(a).bind(b).fetch_one(selected).await?;
        tx.rollback().await?;
        Ok(visible)
    }
}

/// Does not show the address, because it has the password in it.
#[derive(Debug, thiserror::Error)]
pub enum DatabaseUrlError {
    #[error(
        "the address of the database must look like postgresql://user:password@host/database, with the password only before the @, and without tabs and line breaks. Write %40 for every other @ and %23 for every #. In the password, also write %2F for /, %3F for ? and %25 for %"
    )]
    Unclear,
    #[error(
        "the address of the database has a host, a port or a setting after the ? that cannot be used"
    )]
    Unreadable(#[source] sqlx::Error),
}

#[derive(Debug, Clone)]
pub struct PoolOptions {
    pub url: DatabaseUrl,
    pub max_connections: u32,
    /// Connections for old files that are still in the database.
    pub file_max_connections: u32,
    /// For a transaction of a person. All other work has the limit of the login.
    pub statement_timeout: Duration,
    /// The same for a transaction with a file.
    pub file_statement_timeout: Duration,
    /// The setting `myctx.quotas` of each transaction of a person, as JSON that only PostgreSQL reads. None if there is no
    /// limit.
    pub quotas: Option<String>,
}

/// Makes an address for `psql` work in `sqlx`. [`check`] then says which ones are refused.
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

fn check(url: &SecretText) -> Result<(), DatabaseUrlError> {
    refuse_unclear(url)?;
    // Only now, because it logs the settings that it does not know.
    url.expose()
        .parse::<PgConnectOptions>()
        .map(drop)
        .map_err(DatabaseUrlError::Unreadable)
}

/// For `sqlx`, a `/` or `?` ends the login. If one of them is in the password, the `@` before the host comes after it.
/// Without `//` there is no login, and `sqlx` takes all of it for the name of the database. It also drops tabs, line
/// breaks and all that follows a `#` without a word, which would change the password or the host.
///
/// In a setting, a `&` in the password would start the next setting, and `sqlx` logs the ones that it does not know.
/// `sslpassword` of `psql` is one of these. After another separator, such as `;`, the password is a part of the setting
/// before it, and `sqlx` shows that too.
fn refuse_unclear(url: &SecretText) -> Result<(), DatabaseUrlError> {
    let (_, address) = split_scheme(url.expose()).ok_or(DatabaseUrlError::Unclear)?;
    let (_, after_login) = address.split_once(['/', '?']).unwrap_or_default();
    let (_, settings) = address.split_once('?').unwrap_or_default();
    let settings = percent_decode_str(settings).decode_utf8_lossy();
    let has_password = settings.to_lowercase().contains("password=");
    if has_password || after_login.contains('@') || address.contains(['#', '\t', '\n', '\r']) {
        return Err(DatabaseUrlError::Unclear);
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

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn a_wrong_override_login_is_not_a_connection_failure() -> anyhow::Result<()> {
        myctx_test_database::isolated(async |db| {
            let original = DatabaseUrl::try_new(db.prepare().await?.into())?;
            let selected = DatabaseUrl::try_new(db.owner_url.clone().into())?;
            let Err(error) = selected
                .check_destination(&original, DatabaseLogin::Runtime)
                .await
            else {
                anyhow::bail!("the owner passed the runtime check");
            };
            assert!(error.is::<DestinationMismatch>());
            assert!(!error.is::<DatabaseUnreachable>());
            Ok(())
        })
        .await
    }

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
        "postgresql://myctx_owner@/context?host=/run/postgresql",
        "postgresql://myctx_owner@%2F/context?host=/run/postgresql"
    )]
    #[case::unix_socket_peer_dsn_strips_sslrootcert(
        "postgres://myctx_runtime@/context?host=/run/postgresql&sslrootcert=system",
        "postgres://myctx_runtime@%2F/context?host=/run/postgresql"
    )]
    #[case::unix_socket_peer_dsn_encoded_host(
        "postgresql://alice@/context?host=%2Frun%2Fpostgresql",
        "postgresql://alice@%2F/context?host=%2Frun%2Fpostgresql"
    )]
    #[case::unix_socket_with_a_password(
        "postgresql://myctx_owner:pass@/context?host=/run/postgresql",
        "postgresql://myctx_owner:pass@%2F/context?host=/run/postgresql"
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
    #[case::a_password_after_a_wrong_separator(
        "postgresql://alice@db.example/context?sslmode=require;password=horse"
    )]
    #[case::the_same_after_an_unknown_setting(
        "postgresql://alice@db.example/context?connect_timeout=10;password=horse"
    )]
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
        assert!(matches!(
            DatabaseUrl::try_new(raw.into()),
            Err(DatabaseUrlError::Unclear)
        ));
    }

    #[rstest]
    #[case::the_highest_port("postgresql://alice:horse@db.example:65535/context", true)]
    #[case::a_port_that_is_too_high("postgresql://alice:horse@db.example:65536/context", false)]
    #[case::a_known_sslmode("postgresql://alice:horse@db.example/context?sslmode=require", true)]
    #[case::an_unknown_sslmode("postgresql://alice:horse@db.example/context?sslmode=on", false)]
    #[case::a_login_without_a_host("postgresql://alice:horse@/context?host=db.example", false)]
    fn an_address_that_sqlx_cannot_read_is_refused(#[case] raw: &str, #[case] accepted: bool) {
        match DatabaseUrl::try_new(raw.into()) {
            Ok(_) => assert!(accepted),
            Err(error) => {
                assert!(!accepted);
                assert!(matches!(error, DatabaseUrlError::Unreadable(_)));
                let shown = format!("{:?}", anyhow::Error::new(error));
                assert!(!shown.contains("horse"), "{shown}");
            }
        }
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
