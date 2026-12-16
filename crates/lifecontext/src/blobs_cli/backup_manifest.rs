use std::collections::{HashSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Read as _};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use lifecontext_blobs::{
    MAX_GEN_ENVELOPE_BYTES, SafeDir, check_local_cas_no_encrypted_artifacts,
    check_local_encrypted_no_cas_artifacts, read_and_validate_marker,
    validate_local_store_dirfd_overlaps,
};
use serde::{Deserialize, Serialize};

use crate::config::{Config, LOCAL_STORE_MARKER_FILE, StoreConfig};
use crate::validated::StoreName;

/// Single local store summary emitted by `lifecontext backup-manifest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupLocalStoreEntry {
    pub name: String,
    pub kind: String,
    pub root: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_id: Option<String>,
}

/// Read-only validated backup path manifest emitted by `lifecontext backup-manifest`
/// (RFC 0008 Section 6.5).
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
        for path in &self.backup_paths {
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
        }
        writer.flush()?;
        Ok(())
    }

    /// Write exact NUL-delimited (`\0`) restic glob-escaped `--exclude` patterns.
    pub fn write_restic_excludes_null_delimited(
        &self,
        mut writer: impl std::io::Write,
    ) -> Result<()> {
        for pattern in &self.restic_excludes {
            writer.write_all(pattern.as_bytes())?;
            writer.write_all(b"\0")?;
        }
        writer.flush()?;
        Ok(())
    }
}

/// Escape restic `--exclude` glob metacharacters (`\`, `*`, `?`, `[`, `]`) so an absolute path is
/// matched strictly as an anchored literal path rather than a glob pattern.
pub fn escape_restic_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '*' | '?' | '[' | ']' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn is_identity_file_env_var(name: &str) -> bool {
    name == "LIFECONTEXT_BLOBS_IDENTITIES_FILE"
        || name
            .strip_prefix("LIFECONTEXT_STORE_")
            .and_then(|rest| rest.strip_suffix("_IDENTITIES_FILE"))
            .is_some()
}

fn collect_identity_env_vars_from_process() -> Result<Vec<(String, String)>> {
    let mut vars = Vec::new();
    for (key_os, val_os) in std::env::vars_os() {
        let Some(key) = key_os.to_str() else {
            continue;
        };
        if !is_identity_file_env_var(key) {
            continue;
        }
        let val = val_os.to_str().with_context(|| {
            format!("backup-manifest: private age identity path ({key}) is not valid UTF-8")
        })?;
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            vars.push((key.to_string(), trimmed.to_string()));
        }
    }
    vars.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(vars)
}

/// Normalize an absolute path (collapsing duplicate `/` and trailing `/`) while rejecting empty
/// strings, control characters/newlines, relative paths, `.` or `..` components, and root `/`.
fn normalize_abs_path_strict(raw: &str, label: &str) -> Result<PathBuf> {
    if raw.is_empty() {
        bail!("{label} must not be empty");
    }
    if raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
        bail!("{label} must not contain newlines or NUL bytes");
    }
    if !raw.starts_with('/') {
        bail!("{label} must be an absolute path: {raw}");
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            bail!("{label} must not contain '.' or '..' path components: {raw}");
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        bail!("{label} must not be root '/'");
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

    while let Some(comp) = pending.pop_front() {
        if comp == "." {
            continue;
        }
        if comp == ".." {
            resolved.pop();
            missing_tail = false;
            continue;
        }
        resolved.push(&comp);
        if missing_tail {
            continue;
        }
        match fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    bail!(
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
                    bail!("empty symbolic link target: {}", resolved.display());
                }
                if target.is_absolute() {
                    resolved = PathBuf::from("/");
                } else {
                    resolved.pop();
                }
                let target_comps: Vec<OsString> = target
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(s) => Some(s.to_os_string()),
                        Component::ParentDir => Some(OsString::from("..")),
                        Component::CurDir => Some(OsString::from(".")),
                        _ => None,
                    })
                    .collect();
                for tc in target_comps.into_iter().rev() {
                    pending.push_front(tc);
                }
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
    }
    Ok(resolved)
}

/// Strictly read-only, fail-closed manifest generator for `lifecontext backup-manifest`
/// (zero PostgreSQL, OAuth, S3, or `age` identity decryption requirements; RFC 0008 Section 6.5).
///
/// Validates:
/// - `config_path` exists as a non-symlink regular file and parses cleanly under `[files]` rules.
/// - Every configured `LocalCas` store has an existing non-symlink root, `sha256/` directory,
///   and ZERO encrypted store artifacts (`.lifecontext-store`, `keys`, `blobs`).
/// - Every configured `LocalEncrypted` store has an existing non-symlink root, ZERO `sha256`
///   artifact, valid `.lifecontext-store` matching `store_id`, existing `keys/` and `blobs/`
///   directories, and EVERY pinned `keys/gen-<N>.age` regular file present and size-bounded.
/// - Every `LIFECONTEXT_BLOBS_IDENTITIES_FILE` and `LIFECONTEXT_STORE_*_IDENTITIES_FILE` env var
///   is an absolute path with no `.`/`..` components, resolves cleanly without symlink loops, and
///   neither it nor its physical target equals or resides inside any backup path.
/// - Emits restic glob-escaped (`\`, `*`, `?`, `[`, `]`) literal exclude patterns for `.tmp`,
///   `.maintenance.lock`, and all validated identity paths (both link and physical target).
pub fn build_backup_manifest(config_path: &Path) -> Result<BackupManifest> {
    let env_vars = collect_identity_env_vars_from_process()?;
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
        bail!(
            "backup-manifest: config path {} is a symlink; refusing to emit a symlink without its target (point --config or LIFECONTEXT_CONFIG at the underlying regular config file)",
            config_path.display()
        );
    }
    if !cfg_lmeta.is_file() {
        bail!(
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
    let files = Config::from_toml_files_only(&toml_str).with_context(|| {
        format!(
            "backup-manifest: failed validating [files] in {}",
            abs_config_path.display()
        )
    })?;

    let mut backup_paths: Vec<PathBuf> = vec![abs_config_path.clone()];
    let mut local_stores: Vec<BackupLocalStoreEntry> = Vec::new();
    let mut local_roots_for_overlap: Vec<(StoreName, PathBuf)> = Vec::new();

    for (name, store_cfg) in &files.stores {
        match store_cfg {
            StoreConfig::LocalCas(local) => {
                check_local_cas_no_encrypted_artifacts(&local.blob_dir).with_context(|| {
                    format!(
                        "backup-manifest: local CAS store {name:?} at {} failed downgrade guard",
                        local.blob_dir.display()
                    )
                })?;
                let root_dir = SafeDir::open_root(&local.blob_dir, false).with_context(|| {
                    format!(
                        "backup-manifest: local CAS store {name:?} root {} missing or invalid",
                        local.blob_dir.display()
                    )
                })?;
                let _sha_dir = root_dir.open_child_dir("sha256", false).with_context(|| {
                    format!(
                        "backup-manifest: local CAS store {name:?} missing sha256/ directory at {}",
                        local.blob_dir.join("sha256").display()
                    )
                })?;

                local_roots_for_overlap.push((name.clone(), local.blob_dir.clone()));
                backup_paths.push(local.blob_dir.join("sha256"));
                local_stores.push(BackupLocalStoreEntry {
                    name: name.to_string(),
                    kind: "local_cas".to_string(),
                    root: local.blob_dir.clone(),
                    store_id: None,
                });
            }
            StoreConfig::LocalEncrypted(enc) => {
                check_local_encrypted_no_cas_artifacts(&enc.blob_dir).with_context(|| {
                    format!(
                        "backup-manifest: local encrypted store {name:?} at {} contains plaintext sha256 artifact",
                        enc.blob_dir.display()
                    )
                })?;
                let expected_store_id = enc.encryption.require_store_id()?;
                let root_dir = SafeDir::open_root(&enc.blob_dir, false).with_context(|| {
                    format!(
                        "backup-manifest: local encrypted store {name:?} root {} missing or invalid",
                        enc.blob_dir.display()
                    )
                })?;
                let _marker = read_and_validate_marker(&root_dir, expected_store_id, name, false)
                    .with_context(|| {
                    format!(
                        "backup-manifest: local encrypted store {name:?} marker {} validation failed",
                        enc.blob_dir.join(LOCAL_STORE_MARKER_FILE).display()
                    )
                })?;
                let keys_dir = root_dir.open_child_dir("keys", false).with_context(|| {
                    format!(
                        "backup-manifest: local encrypted store {name:?} missing keys/ directory at {}",
                        enc.blob_dir.join("keys").display()
                    )
                })?;
                let _blobs_dir = root_dir.open_child_dir("blobs", false).with_context(|| {
                    format!(
                        "backup-manifest: local encrypted store {name:?} missing blobs/ directory at {}",
                        enc.blob_dir.join("blobs").display()
                    )
                })?;

                for g in &enc.encryption.generations {
                    let filename = format!("gen-{}.age", g.id);
                    let key_path = enc.blob_dir.join("keys").join(&filename);
                    let opened =
                        keys_dir
                            .open_regular_file_readonly(&filename)
                            .with_context(|| {
                                format!(
                                    "backup-manifest: local encrypted store {name:?} failed inspecting pinned key {}",
                                    key_path.display()
                                )
                            })?;
                    let Some((mut file, _st)) = opened else {
                        bail!(
                            "backup-manifest: local encrypted store {name:?} missing required pinned generation key {}",
                            key_path.display()
                        );
                    };
                    let mut buf = Vec::new();
                    let mut bounded = (&mut file).take((MAX_GEN_ENVELOPE_BYTES as u64) + 1);
                    bounded.read_to_end(&mut buf).with_context(|| {
                        format!(
                            "backup-manifest: local encrypted store {name:?} failed reading pinned generation key {}",
                            key_path.display()
                        )
                    })?;
                    if buf.is_empty() {
                        bail!(
                            "backup-manifest: local encrypted store {name:?} pinned generation key {} is empty (0 bytes; expected 1..={MAX_GEN_ENVELOPE_BYTES} bytes)",
                            key_path.display()
                        );
                    }
                    if buf.len() > MAX_GEN_ENVELOPE_BYTES {
                        bail!(
                            "backup-manifest: local encrypted store {name:?} pinned generation key {} exceeds maximum envelope size of {MAX_GEN_ENVELOPE_BYTES} bytes",
                            key_path.display()
                        );
                    }
                }

                local_roots_for_overlap.push((name.clone(), enc.blob_dir.clone()));
                backup_paths.push(enc.blob_dir.join(LOCAL_STORE_MARKER_FILE));
                backup_paths.push(enc.blob_dir.join("keys"));
                backup_paths.push(enc.blob_dir.join("blobs"));
                local_stores.push(BackupLocalStoreEntry {
                    name: name.to_string(),
                    kind: "local_encrypted".to_string(),
                    root: enc.blob_dir.clone(),
                    store_id: Some(expected_store_id.to_string()),
                });
            }
            StoreConfig::S3Encrypted(_) => {}
        }
    }

    #[cfg(unix)]
    validate_local_store_dirfd_overlaps(&local_roots_for_overlap)
        .context("backup-manifest: overlapping local store roots detected")?;

    // Validate all configured private age identity file env vars and check fail-closed containment
    // against every backup path (both lexical and physical/symlink-resolved).
    let mut identity_entries: Vec<(&str, PathBuf, PathBuf)> = Vec::new();
    for &(var_name, raw_val) in env_vars {
        if !is_identity_file_env_var(var_name) {
            continue;
        }
        let trimmed = raw_val.trim();
        if trimmed.is_empty() {
            continue;
        }
        let label = format!("private age identity path ({var_name})");
        let norm_id = normalize_abs_path_strict(trimmed, &label)?;
        let phys_id = resolve_physical_path(&norm_id)?;
        if phys_id == Path::new("/") {
            bail!("{label} must not resolve to root '/'");
        }
        identity_entries.push((var_name, norm_id, phys_id));
    }

    let mut normalized_backup_paths = Vec::with_capacity(backup_paths.len());
    for raw_bp in backup_paths {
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
            bail!(
                "backup-manifest: refusing to back up excluded runtime path: {}",
                norm_bp.display()
            );
        }
        let phys_bp = resolve_physical_path(&norm_bp)?;
        if phys_bp == Path::new("/") {
            bail!(
                "backup-manifest: refusing to back up filesystem root '/': {}",
                norm_bp.display()
            );
        }
        for (var_name, norm_id, phys_id) in &identity_entries {
            if norm_id.starts_with(&norm_bp) || phys_id.starts_with(&phys_bp) {
                bail!(
                    "backup-manifest: refusing to back up path containing private age identity file ({var_name}={}): {}",
                    norm_id.display(),
                    norm_bp.display()
                );
            }
        }
        normalized_backup_paths.push(norm_bp);
    }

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
    for (_, norm_id, phys_id) in &identity_entries {
        push_literal_exclude(norm_id)?;
        if phys_id != norm_id {
            push_literal_exclude(phys_id)?;
        }
    }

    Ok(BackupManifest {
        config_path: abs_config_path,
        backup_paths: normalized_backup_paths,
        restic_excludes,
        local_stores,
    })
}
