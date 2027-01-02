//! Open the settings once. The private port stays with this process until it stops.

use std::fs;
use std::io::{ErrorKind, Write as _};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, ClassicalKeys, OpenError, new_identity};
use myctx_config::{Config, MAX_SECRET_FILE_BYTES, StartupSettings, UnlockError, read_secret_file};
use myctx_web_server::unlock::{Answer, Attempt};
use tempfile::NamedTempFile;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// The public half for `age -R`. The command and both services use the same file.
pub fn transport_key() -> Result<String> {
    let settings = StartupSettings::read()?;
    let identities = read_identity(settings.transport_key_file())?;
    let public = identities
        .recipients()?
        .pop()
        .context("missing transport key")?;
    Ok(public.to_string())
}

fn transport_identity(path: &Path) -> Result<AgeIdentities> {
    if !path
        .try_exists()
        .context("checking secrets.transport_key_file")?
    {
        provision(path).context("creating secrets.transport_key_file")?;
    }
    read_identity(path)
}

fn read_identity(path: &Path) -> Result<AgeIdentities> {
    let metadata = match path.symlink_metadata() {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Err(error).context(
                "no transport key yet. Start myctx once with unlock_listen before running transport-key",
            );
        }
        result => result.context("checking secrets.transport_key_file")?,
    };
    anyhow::ensure!(
        metadata.is_file(),
        "secrets.transport_key_file must name a regular file"
    );
    let text = read_secret_file(path).context("reading secrets.transport_key_file")?;
    let identities = AgeIdentities::parse(&text, ClassicalKeys::Refused)
        .context("invalid secrets.transport_key_file")?;
    anyhow::ensure!(
        identities.count() == 1,
        "secrets.transport_key_file must contain exactly one private key"
    );
    Ok(identities)
}

/// Publish only a complete owner-only file. If a worker or server won the race, read its key.
fn provision(path: &Path) -> Result<()> {
    let folder = path.parent().context("missing transport key directory")?;
    let mut file = NamedTempFile::new_in(folder)?;
    let (private, _) = new_identity()?;
    file.write_all(private.as_ref().expose().as_bytes())?;
    file.as_file().sync_all()?;
    match file.persist_noclobber(path) {
        Ok(_) => {}
        Err(error) if error.error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.error.into()),
    }
    fs::File::open(folder)?.sync_all()?;
    Ok(())
}

/// The server keeps both addresses while the database, stores and sign-in services start.
pub(crate) struct ListenerGuard {
    private: JoinHandle<std::io::Result<()>>,
    public: Option<Probes>,
}

struct Probes {
    socket: std::net::TcpListener,
    task: JoinHandle<std::io::Result<()>>,
}

impl ListenerGuard {
    /// Stop accepting probes before the application starts accepting on the same socket.
    pub(crate) async fn take_public(&mut self) -> Result<TcpListener> {
        let probes = self
            .public
            .take()
            .context("no public listener to hand over")?;
        probes.task.abort();
        match probes.task.await {
            Err(error) if error.is_cancelled() => {}
            result => result.context("startup probes failed")??,
        }
        Ok(TcpListener::from_std(probes.socket)?)
    }
}

impl Drop for ListenerGuard {
    fn drop(&mut self) {
        self.private.abort();
        if let Some(probes) = &self.public {
            probes.task.abort();
        }
    }
}

pub(crate) async fn wait(
    settings: StartupSettings,
    address: SocketAddr,
    serve: bool,
) -> Result<(Config, ListenerGuard)> {
    anyhow::ensure!(address.port() != 0, "unlock_listen needs a nonzero port");
    let public = settings.bind_addr();
    // Also check a separate worker, which never binds the public port itself.
    anyhow::ensure!(
        address.port() != public.port()
            || (!address.ip().is_unspecified()
                && !public.ip().is_unspecified()
                && address.ip().to_canonical() != public.ip().to_canonical()),
        "unlock_listen must be separate from server.bind_addr"
    );
    let private = TcpListener::bind(address)
        .await
        .with_context(|| format!("binding unlock_listen at {address}"))?;
    let probes = if serve {
        Some(
            TcpListener::bind(public)
                .await
                .with_context(|| format!("binding server.bind_addr at {public}"))?,
        )
    } else {
        None
    };
    wait_on(settings, private, probes).await
}

async fn wait_on(
    settings: StartupSettings,
    private: TcpListener,
    probes: Option<TcpListener>,
) -> Result<(Config, ListenerGuard)> {
    let identity = transport_identity(settings.transport_key_file())?;
    let (send, attempts) = mpsc::channel(1);
    let mut public = if let Some(listener) = probes {
        // Keep an unregistered handle so that the application never has to rebind this port.
        let socket = listener.into_std()?;
        let listener = TcpListener::from_std(socket.try_clone()?)?;
        let status = send.clone();
        let routes = myctx_web_server::startup_probes(move || !status.is_closed());
        Some((socket, axum::serve(listener, routes).into_future()))
    } else {
        None
    };
    // Allow room for age armor around a full key file.
    let routes = myctx_web_server::unlock::router(send, 2 * MAX_SECRET_FILE_BYTES);
    tracing::info!(unlock_listen = %private.local_addr()?, "waiting for the main key");
    let mut listener = axum::serve(private, routes).into_future();
    let config = tokio::select! {
        result = async {
            match &mut public {
                Some((_, probes)) => probes.await,
                None => std::future::pending().await,
            }
        } => {
            result.context("serving startup probes")?;
            anyhow::bail!("startup probes stopped")
        }
        result = &mut listener => {
            result.context("unlock listener failed")?;
            anyhow::bail!("unlock listener stopped")
        }
        config = open_settings(settings, identity, attempts) => config?,
    };
    let guard = ListenerGuard {
        private: tokio::spawn(listener),
        public: public.map(|(socket, probes)| Probes {
            socket,
            task: tokio::spawn(probes),
        }),
    };
    Ok((config, guard))
}

async fn open_settings(
    settings: StartupSettings,
    identity: AgeIdentities,
    mut attempts: mpsc::Receiver<Attempt>,
) -> Result<Config> {
    let settings = Arc::new(settings);
    let identity = Arc::new(identity);
    while let Some(Attempt { ciphertext, reply }) = attempts.recv().await {
        if reply.is_closed() {
            continue;
        }
        let settings = settings.clone();
        let identity = identity.clone();
        let result = tokio::task::spawn_blocking(move || {
            let main_key = ciphertext
                .expose_to(|text| identity.open_armored(text, MAX_SECRET_FILE_BYTES))
                .map_err(|error| match error {
                    OpenError::TooLarge => Answer::TooLarge,
                    OpenError::Format => Answer::InvalidArmor,
                    OpenError::CannotOpen => Answer::WrongTransport,
                    OpenError::NotText => Answer::WrongKey,
                })?;
            settings.open(&main_key).map_err(|error| match error {
                UnlockError::WrongKey => Answer::WrongKey,
                UnlockError::InvalidList => Answer::InvalidList,
                UnlockError::MissingEntry => Answer::MissingEntry,
                UnlockError::ExtraEntry => Answer::ExtraEntry,
                UnlockError::InvalidSettings => Answer::InvalidSettings,
            })
        })
        .await
        .context("opening the settings")?;

        // A request that timed out while opening the settings no longer counts.
        match result {
            Ok(config) => {
                if reply.send(Answer::Accepted).is_ok() {
                    return Ok(config);
                }
            }
            Err(reason) => {
                let _disconnected = reply.send(reason);
            }
        }
    }
    anyhow::bail!("unlock listener stopped")
}

#[cfg(test)]
mod tests;
