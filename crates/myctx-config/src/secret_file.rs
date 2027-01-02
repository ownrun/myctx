use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;
use std::str::Utf8Error;

use myctx_secret::SecretText;
use zeroize::Zeroizing;

pub const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

/// Why a file with a secret was refused. The caller names the file.
#[derive(Debug, thiserror::Error)]
pub enum SecretFileError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(
        "its mode is {mode:04o}, so others can use it. Only the user that runs myctx may have access: make them the owner and set mode 0600 or 0400"
    )]
    OpenToOthers { mode: u32 },
    #[error("it can have at most {} KiB, but has more", MAX_SECRET_FILE_BYTES / 1024)]
    TooLarge,
    #[error("it is not text")]
    NotText(#[from] Utf8Error),
}

/// Read a file with a key, password or token that only its owner may use. The check and the text are from the same
/// open file. For a group-readable systemd credential, also check the path in the service folder.
///
/// A pipe can have any mode, because it keeps nothing. Podman gives 0777 to the one for `/dev/stdin`.
pub fn read_secret_file(path: &Path) -> Result<SecretText, SecretFileError> {
    // Reopening a pipe through /dev/stdin can fail after sudo changes the user.
    // Duplicate the inherited handle so a redirected regular file also shares its position.
    #[cfg(unix)]
    let file = if path == Path::new("/dev/stdin") {
        use std::os::fd::AsFd as _;
        File::from(std::io::stdin().as_fd().try_clone_to_owned()?)
    } else {
        File::open(path)?
    };
    #[cfg(not(unix))]
    let file = File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};

        let found = file.metadata()?;
        let mode = found.permissions().mode() & 0o777;
        // systemd can put a read-only credential in its service-private folder with mode 0440.
        let credential = mode == 0o440
            && std::env::var_os("CREDENTIALS_DIRECTORY")
                .is_some_and(|dir| is_credential(path, Path::new(&dir)));
        let stream = found.file_type().is_fifo()
            || (path == Path::new("/dev/stdin") && found.file_type().is_socket());
        if mode & 0o077 != 0 && !credential && !stream {
            return Err(SecretFileError::OpenToOthers { mode });
        }
    }
    // As large as the text can get, because a buffer that grows leaves copies that nobody wipes.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SECRET_FILE_BYTES + 1));
    file.take(MAX_SECRET_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SECRET_FILE_BYTES {
        return Err(SecretFileError::TooLarge);
    }
    Ok(std::str::from_utf8(&bytes)?.into())
}

#[cfg(unix)]
fn is_credential(path: &Path, directory: &Path) -> bool {
    directory.is_absolute()
        && path.parent() == Some(directory)
        && path.symlink_metadata().is_ok_and(|entry| entry.is_file())
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use anyhow::{Context as _, Result};
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case(0o600, true)]
    #[case(0o400, true)]
    #[case(0o440, false)]
    #[case(0o640, false)]
    #[case(0o604, false)]
    #[case(0o610, false)]
    #[case(0o444, false)]
    fn only_a_file_of_its_owner_is_read(#[case] mode: u32, #[case] allowed: bool) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("key");
        fs::write(&file, "DEMO-key\n")?;
        fs::set_permissions(&file, Permissions::from_mode(mode))?;
        // Docker and systemd can put a link there. The rights of the file count, not those of the link.
        let link = dir.path().join("link");
        symlink(&file, &link)?;

        [&file, &link].into_iter().try_for_each(|path| {
            let read = read_secret_file(path);
            if allowed {
                assert_eq!(read?.expose(), "DEMO-key\n");
            } else {
                let error = read.err().context("a file that others can use was read")?;
                assert!(
                    matches!(error, SecretFileError::OpenToOthers { mode: found } if found == mode)
                );
                let shown = error.to_string();
                assert!(
                    shown.contains(&format!("{mode:04o}")) && shown.contains("0600"),
                    "{shown}"
                );
            }
            anyhow::Ok(())
        })
    }

    #[test]
    fn a_credential_must_be_a_file_in_the_service_folder() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let key = directory.path().join("credential");
        fs::write(&key, "demo")?;
        assert!(is_credential(&key, directory.path()));
        assert!(!is_credential(&key, Path::new("")));
        let link = directory.path().join("link");
        symlink(&key, &link)?;
        assert!(!is_credential(&link, directory.path()));
        Ok(())
    }

    /// macOS cannot change the mode of a pipe.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pipe_is_read_with_the_mode_that_podman_gives_it() -> Result<()> {
        use std::io::Write as _;
        use std::os::fd::AsRawFd as _;

        let (reader, mut writer) = io::pipe()?;
        writer.write_all(b"DEMO-key\n")?;
        drop(writer);
        let path = format!("/dev/fd/{}", reader.as_raw_fd());
        fs::set_permissions(&path, Permissions::from_mode(0o777))?;
        assert_eq!(read_secret_file(Path::new(&path))?.expose(), "DEMO-key\n");
        Ok(())
    }

    #[test]
    fn a_file_that_is_too_large_or_no_text_is_refused_and_not_shown() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("key");
        let write = |contents: &[u8]| -> Result<()> {
            fs::write(&file, contents)?;
            fs::set_permissions(&file, Permissions::from_mode(0o600))?;
            Ok(())
        };
        write(&vec![b'a'; MAX_SECRET_FILE_BYTES])?;
        assert_eq!(
            read_secret_file(&file)?.expose().len(),
            MAX_SECRET_FILE_BYTES
        );
        write(&vec![b'a'; MAX_SECRET_FILE_BYTES + 1])?;
        assert!(matches!(
            read_secret_file(&file),
            Err(SecretFileError::TooLarge)
        ));
        // The limit cuts the last letter in two.
        write(&[&vec![b'a'; MAX_SECRET_FILE_BYTES], "\u{e9}".as_bytes()].concat())?;
        assert!(matches!(
            read_secret_file(&file),
            Err(SecretFileError::TooLarge)
        ));
        write(b"DEMO\xff")?;
        let error = read_secret_file(&file).err().context("no text was read")?;
        assert!(matches!(error, SecretFileError::NotText(_)));
        assert!(!format!("{error:?}").contains("DEMO"), "{error:?}");
        Ok(())
    }
}
