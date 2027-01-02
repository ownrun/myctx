use std::collections::{HashSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use clap::Args;
use myctx_blobs::maintenance::local_store_backup_paths;
use myctx_blobs::refuse_overlapping_stores;
use myctx_config::stores;
use myctx_config::{Config, StoreConfig, resolve_config_path};
use myctx_types::StoreName;
use serde::{Deserialize, Serialize};

/// Single local store summary emitted by `myctx backup-manifest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupLocalStoreEntry {
    pub name: String,
    pub kind: String,
    pub root: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_id: Option<String>,
}

/// Read-only validated backup path manifest emitted by `myctx backup-manifest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupManifest {
    pub config_path: PathBuf,
    pub backup_paths: Vec<PathBuf>,
    pub restic_excludes: Vec<String>,
    pub local_stores: Vec<BackupLocalStoreEntry>,
}

impl BackupManifest {
    /// Write exact NUL-delimited (`\0`) validated backup paths for shell scripts (`restic/backup.sh`).
    pub fn write_null_delimited(&self, mut writer: impl std::io::Write) -> Result<()> {
        self.backup_paths.iter().try_for_each(|path| {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt as _;
                writer.write_all(path.as_os_str().as_bytes())?;
            }
            #[cfg(not(unix))]
            {
                let s = path.to_str().with_context(|| {
                    format!(
                        "non-UTF-8 backup path cannot be serialized: {}",
                        path.display()
                    )
                })?;
                writer.write_all(s.as_bytes())?;
            }
            writer.write_all(b"\0")?;
            anyhow::Ok(())
        })?;
        writer.flush()?;
        Ok(())
    }

    /// Write exact NUL-delimited (`\0`) restic glob-escaped `--exclude` patterns.
    pub fn write_restic_excludes_null_delimited(
        &self,
        mut writer: impl std::io::Write,
    ) -> Result<()> {
        self.restic_excludes.iter().try_for_each(|pattern| {
            writer.write_all(pattern.as_bytes())?;
            writer.write_all(b"\0")?;
            anyhow::Ok(())
        })?;
        writer.flush()?;
        Ok(())
    }
}

/// Escape restic `--exclude` glob metacharacters (`\`, `*`, `?`, `[`, `]`) so an absolute path is
/// matched strictly as an anchored literal path rather than a glob pattern.
pub fn escape_restic_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    raw.chars().for_each(|ch| match ch {
        '\\' | '*' | '?' | '[' | ']' => {
            out.push('\\');
            out.push(ch);
        }
        _ => out.push(ch),
    });
    out
}

fn is_identity_file_env_var(name: &str) -> bool {
    name == "MYCTX_MAIN_KEY_FILE"
        || name == "MYCTX_BLOBS_IDENTITIES_FILE"
        || name
            .strip_prefix("MYCTX_STORE_")
            .and_then(|rest| rest.strip_suffix("_IDENTITIES_FILE"))
            .is_some()
}

fn collect_identity_env_vars_from_process() -> Result<Vec<(String, String)>> {
    let mut vars = Vec::new();
    std::env::vars_os()
        .into_iter()
        .try_for_each(|(key_os, val_os)| {
            let Some(key) = key_os.to_str() else {
                return anyhow::Ok(());
            };
            if !is_identity_file_env_var(key) {
                return anyhow::Ok(());
            }
            let val = val_os.to_str().with_context(|| {
                format!("backup-manifest: private age identity path ({key}) is not valid UTF-8")
            })?;
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                vars.push((key.to_string(), trimmed.to_string()));
            }
            anyhow::Ok(())
        })?;
    vars.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(vars)
}

/// Normalize an absolute path (collapsing duplicate `/` and trailing `/`) while rejecting empty
/// strings, control characters/newlines, relative paths, `.` or `..` components, and root `/`.
fn normalize_abs_path_strict(raw: &str, label: &str) -> Result<PathBuf> {
    if raw.is_empty() {
        anyhow::bail!("{label} must not be empty");
    }
    if raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
        anyhow::bail!("{label} must not contain newlines or NUL bytes");
    }
    if !raw.starts_with('/') {
        // Without the value, because somebody may have put the key itself where its path belongs.
        anyhow::bail!("{label} must be an absolute path");
    }
    let mut parts = Vec::new();
    raw.split('/').try_for_each(|seg| {
        if seg.is_empty() {
            return anyhow::Ok(());
        }
        if seg == "." || seg == ".." {
            anyhow::bail!("{label} must not contain '.' or '..' path components: {raw}");
        }
        parts.push(seg);
        anyhow::Ok(())
    })?;
    if parts.is_empty() {
        anyhow::bail!("{label} must not be root '/'");
    }
    Ok(PathBuf::from(format!("/{}", parts.join("/"))))
}

/// Resolve physical symlinks (both ancestor directories and final-file symlinks, including chained
/// or relative symlink targets and dangling targets) via `fs::canonicalize` with component-wise
/// POSIX fallback for not-yet-existing leaves. Fails closed on symlink loops (>40 hops) or errors.
fn resolve_physical_path(norm: &Path) -> Result<PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 40;
    match fs::canonicalize(norm) {
        Ok(canon) => return Ok(canon),
        Err(err) if err.kind() != ErrorKind::NotFound => {
            return Err(err)
                .with_context(|| format!("failed resolving physical path for {}", norm.display()));
        }
        Err(_) => {}
    }

    let mut pending: VecDeque<OsString> = norm
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    let mut resolved = PathBuf::from("/");
    let mut hops = 0usize;
    let mut missing_tail = false;

    std::iter::from_fn(|| {
        let comp = pending.pop_front()?;
        let mut visit = || {
            if comp == "." {
                return Ok(());
            }
            if comp == ".." {
                resolved.pop();
                missing_tail = false;
                return Ok(());
            }
            resolved.push(&comp);
            if missing_tail {
                return Ok(());
            }
            match fs::symlink_metadata(&resolved) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        anyhow::bail!(
                            "too many levels of symbolic links resolving path: {}",
                            norm.display()
                        );
                    }
                    let target = fs::read_link(&resolved).with_context(|| {
                        format!(
                            "failed reading symbolic link target: {}",
                            resolved.display()
                        )
                    })?;
                    if target.as_os_str().is_empty() {
                        anyhow::bail!("empty symbolic link target: {}", resolved.display());
                    }
                    if target.is_absolute() {
                        resolved = PathBuf::from("/");
                    } else {
                        resolved.pop();
                    }
                    target.components().rev().for_each(|component| {
                        if matches!(
                            component,
                            Component::Normal(_) | Component::ParentDir | Component::CurDir
                        ) {
                            pending.push_front(component.as_os_str().to_owned());
                        }
                    });
                }
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    missing_tail = true;
                }
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed inspecting {} while resolving {}",
                            resolved.display(),
                            norm.display()
                        )
                    });
                }
            }
            Ok(())
        };
        Some(visit())
    })
    .collect::<Result<()>>()?;
    Ok(resolved)
}

/// Strictly read-only, fail-closed manifest generator for `myctx backup-manifest`
/// (it connects to nothing and decrypts nothing).
///
/// Validates:
/// - `config_path` exists as a non-symlink regular file and parses cleanly under `[files]` rules.
/// - Every configured `LocalPlaintext` store has an existing non-symlink root, `sha256/` directory,
///   and ZERO encrypted store artifacts (`.myctx-store`, `keys`, `blobs`).
/// - Every configured `LocalEncrypted` store has an existing non-symlink root, ZERO `sha256`
///   artifact, valid `.myctx-store` matching `store_id`, existing `keys/` and `blobs/`
///   directories, and EVERY pinned `keys/gen-<N>.age` regular file present and size-bounded.
/// - Every `MYCTX_MAIN_KEY_FILE`, `MYCTX_BLOBS_IDENTITIES_FILE` and `MYCTX_STORE_*_IDENTITIES_FILE` env var
///   is an absolute path with no `.`/`..` components, resolves cleanly without symlink loops, and
///   neither it nor its physical target equals or resides inside any backup path.
/// - Emits restic glob-escaped (`\`, `*`, `?`, `[`, `]`) literal exclude patterns for `.tmp`,
///   `.maintenance.lock` (left by older versions), and all validated identity paths (both link and physical target).
pub fn build_backup_manifest(config_path: &Path) -> Result<BackupManifest> {
    manifest_with_key(config_path, Config::command_key_file().as_deref())
}

fn manifest_with_key(config_path: &Path, key_file: Option<&Path>) -> Result<BackupManifest> {
    let mut env_vars = collect_identity_env_vars_from_process()?;
    if let Some(path) = key_file {
        let path = path.to_str().context("--key-file must be a UTF-8 path")?;
        anyhow::ensure!(
            !path.is_empty() && path == path.trim(),
            "invalid --key-file path"
        );
        env_vars.push(("--key-file".into(), path.to_owned()));
    }
    let borrowed: Vec<(&str, &str)> = env_vars
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    build_backup_manifest_with_env(config_path, &borrowed)
}

/// Pure/testable manifest generator accepting explicit `(env_var_name, value)` pairs for identity
/// file containment validation and restic exclude generation.
pub fn build_backup_manifest_with_env(
    config_path: &Path,
    env_vars: &[(&str, &str)],
) -> Result<BackupManifest> {
    let cfg_lmeta = fs::symlink_metadata(config_path).with_context(|| {
        format!(
            "backup-manifest: config file {} does not exist or is unreadable",
            config_path.display()
        )
    })?;
    if cfg_lmeta.file_type().is_symlink() {
        anyhow::bail!(
            "backup-manifest: config path {} is a symlink; refusing to emit a symlink without its target (point --config or MYCTX_CONFIG at the underlying regular config file)",
            config_path.display()
        );
    }
    if !cfg_lmeta.is_file() {
        anyhow::bail!(
            "backup-manifest: config path {} is not a regular file",
            config_path.display()
        );
    }
    let abs_config_path = if config_path.is_absolute() {
        let cfg_str = config_path.to_str().with_context(|| {
            format!(
                "backup-manifest: config path {} is not valid UTF-8",
                config_path.display()
            )
        })?;
        normalize_abs_path_strict(cfg_str, "backup-manifest config path")?
    } else {
        let cwd = std::env::current_dir()
            .context("backup-manifest: failed reading current working directory")?;
        let joined = cwd.join(config_path);
        let parent = joined.parent().unwrap_or_else(|| Path::new("/"));
        let file_name = joined
            .file_name()
            .context("backup-manifest: config path has no filename")?;
        fs::canonicalize(parent)
            .with_context(|| {
                format!(
                    "backup-manifest: failed resolving config parent directory {}",
                    parent.display()
                )
            })?
            .join(file_name)
    };
    let toml_str = fs::read_to_string(&abs_config_path).with_context(|| {
        format!(
            "backup-manifest: failed reading config file {}",
            abs_config_path.display()
        )
    })?;
    let (files, key_files) = Config::backup_settings(&toml_str).with_context(|| {
        format!(
            "backup-manifest: failed validating [files] in {}",
            abs_config_path.display()
        )
    })?;

    let mut backup_paths: Vec<PathBuf> = vec![abs_config_path.clone()];
    let mut local_stores: Vec<BackupLocalStoreEntry> = Vec::new();
    let mut local_roots_for_overlap: Vec<(StoreName, PathBuf)> = Vec::new();

    files.stores.iter().try_for_each(|(name, store)| {
        let (kind, root, encryption) = match store {
            StoreConfig::LocalPlaintext(local) => ("local_cas", &local.blob_dir, None),
            StoreConfig::LocalEncrypted(local) => (
                "local_encrypted",
                &local.blob_dir,
                Some(stores::encryption(&local.encryption)?),
            ),
            StoreConfig::S3Encrypted(_) => return anyhow::Ok(()),
        };
        backup_paths.extend(
            local_store_backup_paths(name, root, encryption.as_ref()).with_context(|| {
                format!(
                    "backup-manifest: local store {name:?} at {} cannot be backed up",
                    root.display()
                )
            })?,
        );
        local_roots_for_overlap.push((name.clone(), root.clone()));
        local_stores.push(BackupLocalStoreEntry {
            name: name.to_string(),
            kind: kind.to_string(),
            root: root.clone(),
            store_id: encryption.map(|e| e.store_id.to_string()),
        });
        anyhow::Ok(())
    })?;

    #[cfg(unix)]
    refuse_overlapping_stores(&local_roots_for_overlap)
        .context("backup-manifest: overlapping local store roots detected")?;

    // Validate all configured private age identity file env vars and check fail-closed containment
    // against every backup path (both lexical and physical/symlink-resolved).
    let mut identity_entries: Vec<(&str, PathBuf, PathBuf)> = Vec::new();
    let sibling = env_vars
        .iter()
        .find(|(name, path)| *name == "MYCTX_MAIN_KEY_FILE" && !path.trim().is_empty())
        .map(|(_, old)| {
            (
                "database_key beside MYCTX_MAIN_KEY_FILE",
                Path::new(old.trim()).with_file_name("database_key"),
            )
        });
    key_files
        .into_iter()
        .map(|path| ("key file in config.toml", path))
        .chain(sibling)
        .try_for_each(|(name, path)| {
            let raw = path.to_str().context("key file path must be UTF-8")?;
            let normalized = normalize_abs_path_strict(raw, name)?;
            let physical = resolve_physical_path(&normalized)?;
            anyhow::ensure!(
                physical != Path::new("/"),
                "a key must not resolve to the root folder"
            );
            identity_entries.push((name, normalized, physical));
            anyhow::Ok(())
        })?;
    env_vars.iter().try_for_each(|&(var_name, raw_val)| {
        if var_name != "--key-file" && !is_identity_file_env_var(var_name) {
            return anyhow::Ok(());
        }
        let trimmed = raw_val.trim();
        if trimmed.is_empty() {
            return anyhow::Ok(());
        }
        let label = format!("private age identity path ({var_name})");
        let norm_id = normalize_abs_path_strict(trimmed, &label)?;
        let phys_id = resolve_physical_path(&norm_id)?;
        if phys_id == Path::new("/") {
            anyhow::bail!("{label} must not resolve to root '/'");
        }
        identity_entries.push((var_name, norm_id, phys_id));
        anyhow::Ok(())
    })?;

    let normalized_backup_paths = backup_paths.into_iter().map(|raw_bp| {
        let bp_str = raw_bp.to_str().with_context(|| {
            format!(
                "backup-manifest: path {} is not valid UTF-8",
                raw_bp.display()
            )
        })?;
        let norm_bp = normalize_abs_path_strict(bp_str, "backup-manifest path")?;
        if let Some(base) = norm_bp.file_name().and_then(|n| n.to_str())
            && (base == ".tmp" || base == ".maintenance.lock")
        {
            anyhow::bail!(
                "backup-manifest: refusing to back up excluded runtime path: {}",
                norm_bp.display()
            );
        }
        let phys_bp = resolve_physical_path(&norm_bp)?;
        if phys_bp == Path::new("/") {
            anyhow::bail!(
                "backup-manifest: refusing to back up filesystem root '/': {}",
                norm_bp.display()
            );
        }
        identity_entries.iter().try_for_each(|(var_name, norm_id, phys_id)| {
            if norm_id.starts_with(&norm_bp) || phys_id.starts_with(&phys_bp) {
                anyhow::bail!(
                    "backup-manifest: refusing to back up path containing a private key ({var_name}={}): {}",
                    norm_id.display(),
                    norm_bp.display()
                );
            }
            anyhow::Ok(())
        })?;
        Ok(norm_bp)
    }).collect::<Result<Vec<_>>>()?;

    // Build deduplicated restic glob-escaped exclude list (always includes runtime exclusions).
    let mut restic_excludes = vec![".tmp".to_string(), ".maintenance.lock".to_string()];
    let mut seen_excludes: HashSet<String> = restic_excludes.iter().cloned().collect();
    let mut push_literal_exclude = |path: &Path| -> Result<()> {
        let s = path.to_str().with_context(|| {
            format!(
                "backup-manifest: identity path {} is not valid UTF-8",
                path.display()
            )
        })?;
        let escaped = escape_restic_pattern(s);
        if seen_excludes.insert(escaped.clone()) {
            restic_excludes.push(escaped);
        }
        Ok(())
    };
    identity_entries
        .iter()
        .try_for_each(|(_, norm_id, phys_id)| {
            push_literal_exclude(norm_id)?;
            if phys_id != norm_id {
                push_literal_exclude(phys_id)?;
            }
            anyhow::Ok(())
        })?;

    Ok(BackupManifest {
        config_path: abs_config_path,
        backup_paths: normalized_backup_paths,
        restic_excludes,
        local_stores,
    })
}

#[derive(Args)]
pub struct BackupManifestArgs {
    /// Path to config.toml. Required for inline configuration. Otherwise defaults to MYCTX_CONFIG or the standard search path.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Emit NUL-delimited (`\0`) exact validated backup paths instead of JSON
    #[arg(long, conflicts_with = "restic_excludes_null")]
    null: bool,
    /// Emit NUL-delimited (`\0`) restic glob-escaped `--exclude` patterns instead of JSON
    #[arg(long, conflicts_with = "null")]
    restic_excludes_null: bool,
}

pub fn cmd_backup_manifest(args: BackupManifestArgs, key_file: Option<&Path>) -> Result<()> {
    if args.config.is_none() && std::env::var_os("MYCTX_CONFIG_TOML").is_some() {
        anyhow::bail!(
            "backup-manifest needs a file to back up. Save MYCTX_CONFIG_TOML to a private file and pass its path with --config"
        );
    }
    let config_path = match args.config {
        Some(path) => path,
        None => resolve_config_path()
            .context(
                "backup-manifest needs the path of the settings, in MYCTX_CONFIG or with --config",
            )?
            .into(),
    };
    let manifest = manifest_with_key(&config_path, key_file)?;
    if args.null {
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        manifest.write_null_delimited(&mut handle)?;
    } else if args.restic_excludes_null {
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        manifest.write_restic_excludes_null_delimited(&mut handle)?;
    } else {
        println!("{}", serde_json::to_string_pretty(&manifest)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
