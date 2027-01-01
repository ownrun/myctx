use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::SocketAddr;
use std::path::PathBuf;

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

    pub(crate) fn key_wait(self, bind_addr: SocketAddr) -> Result<Option<KeyWait>> {
        let Some(folder) = self.wait_for_key_in else {
            return Ok(None);
        };
        let encrypted = self
            .encrypted
            .context("[secrets] has wait_for_key_in, but nothing encrypted")?;
        anyhow::ensure!(
            folder.is_dir(),
            "the folder that wait_for_key_in in [secrets] names is missing: {}",
            folder.display()
        );
        Ok(Some(KeyWait {
            folder,
            encrypted,
            bind_addr,
        }))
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

impl fmt::Display for KeyUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Server => "server",
            Self::Worker => "worker",
        })
    }
}

/// What a look for the key found. A file that was there is gone after it.
#[derive(Debug)]
pub enum Delivered {
    Nothing,
    Refused(anyhow::Error),
    Key(AgeIdentities),
}

/// The program has the open part of the settings and waits until somebody brings the key.
#[derive(Debug)]
pub struct KeyWait {
    folder: PathBuf,
    encrypted: String,
    pub bind_addr: SocketAddr,
}

impl KeyWait {
    fn file(&self, user: KeyUser) -> PathBuf {
        self.folder.join(format!("{user}.key"))
    }

    fn checked(&self, text: &SecretText) -> Result<AgeIdentities> {
        let key = AgeIdentities::parse(text, ClassicalKeys::Refused)?;
        decrypt(&self.encrypted, &key)?;
        Ok(key)
    }

    /// Take the key and delete its file. That tells whoever brought it that it arrived.
    pub fn take(&self, user: KeyUser) -> Result<Delivered> {
        let read = read_secret_file(&self.file(user));
        if matches!(&read, Err(SecretFileError::Io(error)) if error.kind() == ErrorKind::NotFound) {
            return Ok(Delivered::Nothing);
        }
        // First of all, so that a wrong key does not stay there either.
        self.withdraw(user)?;
        Ok(read
            .map_err(anyhow::Error::from)
            .and_then(|text| self.checked(&text))
            .map_or_else(Delivered::Refused, Delivered::Key))
    }

    /// Put the key where the program looks for it. It never sees half a key, because the file gets its name last.
    pub fn bring(&self, user: KeyUser, text: &SecretText) -> Result<()> {
        self.checked(text)?;
        let mut file = tempfile::Builder::new()
            .prefix(".key")
            .tempfile_in(&self.folder)
            .with_context(|| format!("cannot write to {}", self.folder.display()))?;
        file.write_all(text.expose().as_bytes())?;
        file.persist(self.file(user))?;
        Ok(())
    }

    /// Whether the key is still there.
    pub fn is_waiting_to_be_taken(&self, user: KeyUser) -> Result<bool> {
        Ok(self.file(user).try_exists()?)
    }

    /// Delete the key. Returns whether it was still there.
    pub fn withdraw(&self, user: KeyUser) -> Result<bool> {
        let file = self.file(user);
        match fs::remove_file(&file) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => {
                Err(error).with_context(|| format!("cannot delete the key in {}", file.display()))
            }
        }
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
        let shown = format!("{:#}", missing.err().context("a missing name was accepted")?);
        assert!(shown.contains("client_secret") && !shown.contains("DEMO"), "{shown}");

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
        let wait = KeyWait {
            folder: dir.path().into(),
            encrypted,
            bind_addr: ([127, 0, 0, 1], 0).into(),
        };
        let user = KeyUser::Server;
        let file = wait.file(user);
        assert!(matches!(wait.take(user)?, Delivered::Nothing));

        wait.bring(user, &key)?;
        assert_eq!(fs::metadata(&file)?.permissions().mode() & 0o777, 0o600);
        assert!(matches!(wait.take(KeyUser::Worker)?, Delivered::Nothing));
        assert!(matches!(wait.take(user)?, Delivered::Key(_)));
        assert!(matches!(wait.take(user)?, Delivered::Nothing));

        assert!(wait.bring(user, &other).is_err());
        assert!(!file.try_exists()?);
        ["DEMO", other.expose()].into_iter().try_for_each(|wrong| {
            fs::write(&file, wrong)?;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
            assert!(matches!(wait.take(user)?, Delivered::Refused(_)));
            assert!(!file.try_exists()?);
            anyhow::Ok(())
        })
    }
}
