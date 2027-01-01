use std::path::{Path, PathBuf};

use anyhow::Result;
use uuid::Uuid;

/// RAII temporary directory backed by [`tempfile::TempDir`] and cleaned up automatically on drop
/// (preventing `/tmp` leaks on panic).
#[derive(Debug)]
pub struct TestTempDir {
    _guard: Option<tempfile::TempDir>,
    path: PathBuf,
    cleanup_fallback: bool,
}

impl TestTempDir {
    /// Reserve a unique path in `std::env::temp_dir()` and create the directory.
    pub fn new(label: &str) -> Result<Self> {
        let guard = tempfile::Builder::new()
            .prefix(&format!("myctx-{label}-"))
            .tempdir()?;
        let path = guard.path().to_path_buf();
        Ok(Self {
            _guard: Some(guard),
            path,
            cleanup_fallback: false,
        })
    }

    /// Reserve a unique path inside a managed temporary directory without creating the target
    /// subdirectory yet (still cleaned up automatically on drop).
    pub fn uncreated(label: &str) -> Self {
        match tempfile::Builder::new()
            .prefix(&format!("myctx-{label}-"))
            .tempdir()
        {
            Ok(guard) => {
                let path = guard.path().join("root");
                Self {
                    _guard: Some(guard),
                    path,
                    cleanup_fallback: false,
                }
            }
            Err(_) => {
                let path = std::env::temp_dir().join(format!("myctx-{label}-{}", Uuid::now_v7()));
                Self {
                    _guard: None,
                    path,
                    cleanup_fallback: true,
                }
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
        self.path.join(rel)
    }
}

impl AsRef<Path> for TestTempDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        if self.cleanup_fallback
            && let Err(err) = std::fs::remove_dir_all(&self.path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %err, "failed to clean up temporary path");
        }
    }
}
