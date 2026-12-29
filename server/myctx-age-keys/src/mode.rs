use std::path::Path;

use anyhow::Result;

/// Verify that a secret or key file has owner-only permissions (`mode & 0o077 == 0`) on Unix.
pub fn check_owner_only_file_mode(path: &Path, label: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        use anyhow::Context as _;

        let meta = std::fs::metadata(path)
            .with_context(|| format!("failed to stat {label} {}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "{label} {} has overly permissive mode {:04o}; expected 0600 or stricter",
                path.display(),
                mode
            );
        }
    }
    #[cfg(not(unix))]
    let _ = (path, label);
    Ok(())
}
