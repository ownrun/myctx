use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};

use age::armor::ArmoredReader;
use age::{DecryptError, Decryptor};
use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_secret::SecretText;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::secret_file::{SecretFileError, read_secret_file};
use crate::secrets::SecretSetting;

pub(crate) type NamedSecrets = BTreeMap<String, SecretSetting>;

/// `[secrets]`: names and their values, encrypted with `age`. The other tables use the names.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RawSecrets {
    encrypted: Option<String>,
    /// A folder in memory, in which the key appears after the start.
    wait_for_key_in: Option<PathBuf>,
}

impl RawSecrets {
    pub(crate) fn open(&self, key: Option<&AgeIdentities>) -> Result<NamedSecrets> {
        let Some(encrypted) = &self.encrypted else {
            return Ok(NamedSecrets::new());
        };
        let key = key.context(
            "[secrets] is encrypted, and there is no key. Set MYCTX_MAIN_KEY_FILE for this command",
        )?;
        let opened = decrypt(encrypted, key)?;
        let text = std::str::from_utf8(&opened).context("what [secrets] has in it is not text")?;
        crate::parse_toml(text).context("failed to parse what [secrets] has in it")
    }

    pub(crate) fn key_folder(&self) -> Result<Option<KeyFolder>> {
        let Some(path) = &self.wait_for_key_in else {
            return Ok(None);
        };
        anyhow::ensure!(
            self.encrypted.is_some(),
            "[secrets] has wait_for_key_in, but nothing encrypted"
        );
        anyhow::ensure!(
            path.is_dir(),
            "the folder that wait_for_key_in in [secrets] names is missing: {}",
            path.display()
        );
        Ok(Some(KeyFolder(path.clone())))
    }
}

fn decrypt(encrypted: &str, key: &AgeIdentities) -> Result<Zeroizing<Vec<u8>>> {
    let encrypted = ArmoredReader::new(encrypted.trim().as_bytes());
    let mut opened = Zeroizing::new(Vec::new());
    Decryptor::new_buffered(encrypted)
        .and_then(|file| file.decrypt(key.iter()))
        .map_err(|error| match error {
            DecryptError::NoMatchingKeys => anyhow::anyhow!("this key does not open [secrets]"),
            error => anyhow::Error::new(error).context("what is encrypted in [secrets] is damaged"),
        })?
        .read_to_end(&mut opened)
        .context("what is encrypted in [secrets] is damaged")?;
    Ok(opened)
}

/// Each waits for a key of its own, because whoever takes one deletes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUser {
    Server,
    Worker,
}

impl KeyUser {
    pub const ALL: [Self; 2] = [Self::Server, Self::Worker];
}

impl fmt::Display for KeyUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Server => "server",
            Self::Worker => "worker",
        })
    }
}

/// The folder in which the key appears. Each program that waits has its own files there:
///
/// - `server.waiting` is locked while the server waits. The lock ends with the program, also after `kill -9`.
/// - `server.key` is the key. When it is gone, the server has looked at it.
/// - `server.refused` says why the server did not accept the last key.
#[derive(Debug)]
pub struct KeyFolder(PathBuf);

impl KeyFolder {
    fn file(&self, user: KeyUser, kind: &str) -> PathBuf {
        self.0.join(format!("{user}.{kind}"))
    }

    /// Say that the program waits, until the answer is dropped.
    pub fn start_waiting(&self, user: KeyUser) -> Result<File> {
        let path = self.file(user, "waiting");
        let wait = || {
            let file = File::create(&path)?;
            // Shared, so that only `is_waiting` is in the way, and that for a moment.
            file.lock_shared()?;
            io::Result::Ok(file)
        };
        wait().with_context(|| format!("cannot lock {}", path.display()))
    }

    pub fn is_waiting(&self, user: KeyUser) -> Result<bool> {
        let path = self.file(user, "waiting");
        let file = match File::open(&path) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            file => file.with_context(|| format!("cannot open {}", path.display()))?,
        };
        match file.try_lock() {
            Ok(()) => Ok(false),
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(error)) => {
                Err(error).with_context(|| format!("cannot lock {}", path.display()))
            }
        }
    }

    /// If there is a key, use it and delete it, also a wrong one. Nothing if there is none.
    pub fn take<T>(
        &self,
        user: KeyUser,
        open: impl FnOnce(AgeIdentities) -> Result<T>,
    ) -> Result<Option<Result<T>>> {
        let read = read_secret_file(&self.file(user, "key"));
        if matches!(&read, Err(SecretFileError::Io(error)) if error.kind() == ErrorKind::NotFound) {
            return Ok(None);
        }
        let opened = read
            .map_err(anyhow::Error::from)
            .and_then(|text| Ok(AgeIdentities::parse(&text, ClassicalKeys::Refused)?))
            .and_then(open);
        // Before the key is gone, because then `answer` looks for it.
        let told = opened.as_ref().err().map_or(Ok(()), |error| {
            fs::write(self.file(user, "refused"), format!("{error:#}"))
        });
        self.withdraw(user)?;
        told.context("cannot say why the key was refused")?;
        Ok(Some(opened))
    }

    /// Put the key where the program looks for it. It never sees half a key, because the file gets its name last.
    pub fn bring(&self, user: KeyUser, text: &SecretText) -> Result<()> {
        delete(&self.file(user, "refused"))?;
        let mut file = tempfile::Builder::new()
            .prefix(".key")
            .tempfile_in(&self.0)
            .with_context(|| format!("cannot write to {}", self.0.display()))?;
        file.write_all(text.expose().as_bytes())?;
        file.persist(self.file(user, "key"))?;
        Ok(())
    }

    /// Whether the program accepted the key. Nothing while it has not looked at it.
    pub fn answer(&self, user: KeyUser) -> Result<Option<Result<()>>> {
        if self.file(user, "key").try_exists()? {
            return Ok(None);
        }
        match fs::read_to_string(self.file(user, "refused")) {
            Ok(reason) => Ok(Some(Err(anyhow::anyhow!(reason)))),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Some(Ok(()))),
            Err(error) => Err(error.into()),
        }
    }

    /// Delete the key. Returns whether it was still there.
    pub fn withdraw(&self, user: KeyUser) -> Result<bool> {
        delete(&self.file(user, "key"))
    }
}

fn delete(file: &Path) -> Result<bool> {
    match fs::remove_file(file) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("cannot delete {}", file.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use myctx_age_keys::new_identity;

    use super::*;
    use crate::{RawConfig, parse_toml};

    const SECRETS: &str = "database = \"postgresql://DEMO\"\nlogin = \"DEMO-login\"\n";

    fn encrypted_for(contents: &str) -> Result<(SecretText, String)> {
        let (key, public) = new_identity()?;
        let public: age::pq::Recipient = public
            .to_string()
            .parse()
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let text = age::encrypt_and_armor(&public, contents.as_bytes())?;
        Ok((key.as_ref().clone(), text))
    }

    fn settings(encrypted: &str, login: &str) -> String {
        format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"
db_url = {{ secret = "database" }}
[auth.provider]
issuer = "https://auth.example.com"
client_id = "c"
client_auth = "client_secret_basic"
client_secret = {login}
[secrets]
encrypted = """
{encrypted}"""
"#
        )
    }

    fn resolve(toml: &str, key: &SecretText) -> Result<crate::Config> {
        let key = AgeIdentities::parse(key, ClassicalKeys::Refused)?;
        let mut raw: RawConfig = parse_toml(toml)?;
        assert!(!raw.has_secret(), "a name is not a secret");
        raw.open_names(Some(&key))?;
        crate::Config::resolve(raw, crate::FilesValidationMode::Strict, |_| {
            Ok(crate::RuntimeSecrets::default())
        })
    }

    #[test]
    fn a_name_gets_its_value_from_the_encrypted_part() -> Result<()> {
        let (key, encrypted) = encrypted_for(SECRETS)?;
        let config = resolve(&settings(&encrypted, "{ secret = \"login\" }"), &key)?;
        assert_eq!(config.server.db_url, Some("postgresql://DEMO".into()));
        let client_secret = config.auth.providers[0].client_secret.clone();
        assert_eq!(client_secret, Some("DEMO-login".into()));

        let missing = resolve(&settings(&encrypted, "{ secret = \"other\" }"), &key);
        let shown = format!(
            "{:#}",
            missing.err().context("a missing name was accepted")?
        );
        assert!(
            shown.contains("client_secret") && !shown.contains("DEMO"),
            "{shown}"
        );

        let (other, _) = encrypted_for(SECRETS)?;
        let wrong = resolve(&settings(&encrypted, "{ secret = \"login\" }"), &other);
        let shown = format!("{:#}", wrong.err().context("a wrong key was accepted")?);
        assert!(shown.contains("does not open"), "{shown}");
        Ok(())
    }

    #[test]
    fn a_key_is_gone_after_one_look_also_a_wrong_one() -> Result<()> {
        let (key, encrypted) = encrypted_for(SECRETS)?;
        let (other, _) = encrypted_for(SECRETS)?;
        let dir = tempfile::tempdir()?;
        let folder = KeyFolder(dir.path().into());
        let user = KeyUser::Server;
        let file = folder.file(user, "key");
        let open = |key| decrypt(&encrypted, &key);
        assert!(folder.take(user, open)?.is_none());

        folder.bring(user, &key)?;
        assert_eq!(fs::metadata(&file)?.permissions().mode() & 0o777, 0o600);
        assert!(folder.take(KeyUser::Worker, open)?.is_none());
        assert!(folder.answer(user)?.is_none());
        assert!(
            folder
                .take(user, open)?
                .is_some_and(|opened| opened.is_ok())
        );
        assert!(folder.answer(user)?.is_some_and(|answer| answer.is_ok()));
        assert!(folder.take(user, open)?.is_none());

        ["DEMO".into(), other].iter().try_for_each(|wrong| {
            folder.bring(user, wrong)?;
            assert!(
                folder
                    .take(user, open)?
                    .is_some_and(|opened| opened.is_err())
            );
            assert!(!file.try_exists()?);
            let answer = folder.answer(user)?.context("no answer")?;
            let shown = format!("{:#}", answer.err().context("a wrong key was accepted")?);
            assert!(
                !shown.contains("DEMO") && !shown.contains(wrong.expose()),
                "{shown}"
            );
            anyhow::Ok(())
        })?;
        folder.bring(user, &key)?;
        assert!(folder.take(user, open)?.is_some());
        assert!(
            folder.answer(user)?.is_some_and(|answer| answer.is_ok()),
            "the answer to an earlier key is still there"
        );
        Ok(())
    }

    #[test]
    fn only_a_program_that_runs_waits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let folder = KeyFolder(dir.path().into());
        assert!(!folder.is_waiting(KeyUser::Server)?);
        let waiting = folder.start_waiting(KeyUser::Server)?;
        assert!(folder.is_waiting(KeyUser::Server)?);
        assert!(!folder.is_waiting(KeyUser::Worker)?);
        drop(waiting);
        assert!(!folder.is_waiting(KeyUser::Server)?);
        Ok(())
    }
}
