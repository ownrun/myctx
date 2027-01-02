//! Stores must have distinct IDs and may not share a folder or an S3 prefix.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::Result;
use myctx_types::{S3Prefix, StoreId, StoreName};

use crate::files::{S3StoreConfig, StoreConfig};

fn prefixes_overlap(a: &S3Prefix, b: &S3Prefix) -> bool {
    let a = a.as_str();
    let b = b.as_str();
    if a.is_empty() || b.is_empty() || a == b {
        return true;
    }
    (b.starts_with(a) && b.as_bytes().get(a.len()) == Some(&b'/'))
        || (a.starts_with(b) && a.as_bytes().get(b.len()) == Some(&b'/'))
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut has_root = false;
    path.components().for_each(|comp| match comp {
        Component::Prefix(p) => out.push(p.as_os_str()),
        Component::RootDir => {
            has_root = true;
            out.push(comp.as_os_str());
        }
        Component::CurDir => {}
        Component::ParentDir => {
            let last_is_normal = matches!(out.components().next_back(), Some(Component::Normal(_)));
            if last_is_normal {
                out.pop();
            } else if !has_root {
                out.push(comp.as_os_str());
            }
        }
        Component::Normal(seg) => out.push(seg),
    });
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Resolve a local `blob_dir` to see if it overlaps with another one:
/// canonicalize directly if it exists; otherwise normalize lexical components (`.`, `..`, trailing
/// slashes), canonicalize the deepest existing ancestor, and re-append the remaining tail.
fn resolve_local_path_for_overlap(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    let anchored = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let normalized = normalize_lexical_path(&anchored);
    normalized
        .ancestors()
        .find_map(|ancestor| {
            let mut resolved = fs::canonicalize(ancestor).ok()?;
            resolved.extend(normalized.strip_prefix(ancestor).ok()?);
            Some(resolved)
        })
        .unwrap_or(normalized)
}

fn path_components_equal(a: Component<'_>, b: Component<'_>, case_insensitive: bool) -> bool {
    if !case_insensitive {
        return a == b;
    }
    match (a, b) {
        (Component::Normal(sa), Component::Normal(sb)) => match (sa.to_str(), sb.to_str()) {
            (Some(ta), Some(tb)) => ta.to_lowercase() == tb.to_lowercase(),
            _ => sa == sb,
        },
        (Component::Prefix(pa), Component::Prefix(pb)) => {
            match (pa.as_os_str().to_str(), pb.as_os_str().to_str()) {
                (Some(ta), Some(tb)) => ta.to_lowercase() == tb.to_lowercase(),
                _ => pa == pb,
            }
        }
        _ => a == b,
    }
}

fn local_paths_overlap_with_case(a: &Path, b: &Path, case_insensitive: bool) -> bool {
    let a_comps: Vec<Component<'_>> = a.components().collect();
    let b_comps: Vec<Component<'_>> = b.components().collect();
    if a_comps.is_empty() || b_comps.is_empty() {
        return false;
    }
    let min_len = a_comps.len().min(b_comps.len());
    a_comps[..min_len]
        .iter()
        .zip(&b_comps[..min_len])
        .all(|(ca, cb)| path_components_equal(*ca, *cb, case_insensitive))
}

fn local_paths_overlap(a: &Path, b: &Path) -> bool {
    let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
    local_paths_overlap_with_case(a, b, case_insensitive)
}

pub(super) fn validate_store_namespaces<C>(
    stores: &BTreeMap<StoreName, StoreConfig<C>>,
) -> Result<()> {
    // 1. Global store_id uniqueness across ALL encrypted stores (LocalEncrypted + S3Encrypted).
    let mut seen_store_ids: HashMap<StoreId, &StoreName> = HashMap::new();
    let mut s3_entries: Vec<(&StoreName, &S3StoreConfig<C>, &str)> = Vec::new();
    let mut local_entries: Vec<(&StoreName, PathBuf)> = Vec::new();

    stores.iter().try_for_each(|(name, cfg)| {
        if let Some(enc) = cfg.encryption()
            && let Some(store_id) = enc.store_id
            && let Some(prev) = seen_store_ids.insert(store_id, name)
        {
            anyhow::bail!("duplicate encryption.store_id shared by stores {prev:?} and {name:?}");
        }

        match cfg {
            StoreConfig::S3Encrypted(s3) => {
                s3_entries.push((name, s3.as_ref(), s3.canonical_endpoint()));
            }
            StoreConfig::LocalPlaintext(local) => {
                let resolved = resolve_local_path_for_overlap(&local.blob_dir);
                local_entries.push((name, resolved));
            }
            StoreConfig::LocalEncrypted(local) => {
                let resolved = resolve_local_path_for_overlap(&local.blob_dir);
                local_entries.push((name, resolved));
            }
        }
        anyhow::Ok(())
    })?;

    // 2. S3 physical namespace overlap check on (canonical_endpoint, bucket, prefix).
    s3_entries.iter().enumerate().try_for_each(|(idx, (name_a, s3_a, endpoint_a))| {
        s3_entries[idx + 1..].iter().try_for_each(|(name_b, s3_b, endpoint_b)| {
            if endpoint_a == endpoint_b
                && s3_a.bucket == s3_b.bucket
                && prefixes_overlap(&s3_a.prefix, &s3_b.prefix)
            {
                anyhow::bail!("the S3 stores {name_a:?} and {name_b:?} have the same endpoint and bucket, and equal or nested prefixes");
            }
            anyhow::Ok(())
        })
    })?;

    // 3. Local directory overlap check across all LocalPlaintext and LocalEncrypted stores.
    local_entries.iter().enumerate().try_for_each(|(idx, (name_a, resolved_a))| {
        local_entries[idx + 1..].iter().try_for_each(|(name_b, resolved_b)| {
            if local_paths_overlap(resolved_a, resolved_b) {
                anyhow::bail!("the local stores {name_a:?} and {name_b:?} have equal or nested blob_dir paths, after following symlinks");
            }
            anyhow::Ok(())
        })
    })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use crate::fixtures::{
        local_enc_store_block, refused_without_the_secret, s3_store_block, store_test_secrets,
        wrap_files_toml,
    };

    #[test]
    fn stage1_namespace_overlap_and_global_store_id_uniqueness() -> anyhow::Result<()> {
        let pq = myctx_test_basics::test_pq_age_recipient(71)?;
        let id_a = StoreId::now_v7().to_string();
        let id_b = StoreId::now_v7().to_string();

        let two_local_toml = |dir_a: &str, id1: &str, dir_b: &str, id2: &str| {
            wrap_files_toml(&format!(
                "[files]\ndefault_store = \"enc_a\"\n{}\n{}",
                local_enc_store_block("enc_a", dir_a, id1, &pq, "pq-required"),
                local_enc_store_block("enc_b", dir_b, id2, &pq, "pq-required"),
            ))
        };

        // 1. Duplicate store_id across LocalEncrypted + S3Encrypted rejected
        let dup_cross = wrap_files_toml(&format!(
            "[files]\ndefault_store = \"local_enc\"\n{}\n{}",
            local_enc_store_block("local_enc", "/tmp/lc-dup-local", &id_a, &pq, "pq-required"),
            s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id_a, &pq),
        ));
        let secrets = store_test_secrets(&["local_enc", "myb2"])?;
        assert!(
            Config::from_toml_and_secrets(&dup_cross, secrets)
                .err()
                .is_some_and(|e| e.to_string().contains("duplicate encryption.store_id"))
        );

        // 2. Duplicate store_id across two LocalEncrypted stores rejected
        let dup_local = two_local_toml("/tmp/lc-dup-a", &id_a, "/tmp/lc-dup-b", &id_a);
        assert!(
            Config::from_toml_and_secrets(&dup_local, store_test_secrets(&["enc_a", "enc_b"])?)
                .err()
                .is_some_and(|e| e.to_string().contains("duplicate encryption.store_id"))
        );

        // 3. Lexical normalization: equal, trailing slash, .., and nested paths rejected; sibling allowed
        [
            ("/tmp/lc-ov-same", "/tmp/lc-ov-same/", false),
            ("/tmp/lc-ov-dot/./x/../y", "/tmp/lc-ov-dot/y", false),
            ("/tmp/lc-ov-parent", "/tmp/lc-ov-parent/child", false),
            ("/tmp/lc-ov-parent/child", "/tmp/lc-ov-parent", false),
            ("/tmp/lc-ov-sib", "/tmp/lc-ov-sib2", true),
        ]
        .into_iter()
        .try_for_each(|(dir_a, dir_b, allowed)| {
            let toml = two_local_toml(dir_a, &id_a, dir_b, &id_b);
            let res =
                Config::from_toml_and_secrets(&toml, store_test_secrets(&["enc_a", "enc_b"])?);
            assert_eq!(
                res.is_ok(),
                allowed,
                "unexpected overlap result for ({dir_a}, {dir_b}): {res:?}"
            );
            anyhow::Ok(())
        })?;

        let same = two_local_toml("/tmp/DEMO", &id_a, "/tmp/DEMO/child", &id_b);
        let same = Config::from_toml_and_secrets(&same, store_test_secrets(&["enc_a", "enc_b"])?);
        refused_without_the_secret(same, "equal or nested blob_dir")?;

        // 4. LocalPlaintext + LocalEncrypted overlap rejected (equal & nested)
        let cas_overlap = wrap_files_toml(&format!(
            "[files]\ndefault_store = \"local_enc\"\n\
         [files.stores.local]\ntype = \"local\"\nblob_dir = \"/tmp/lc-cas-root\"\n{}",
            local_enc_store_block(
                "local_enc",
                "/tmp/lc-cas-root/encrypted",
                &id_a,
                &pq,
                "pq-required"
            ),
        ));
        assert!(
            Config::from_toml_and_secrets(&cas_overlap, store_test_secrets(&["local_enc"])?)
                .err()
                .is_some_and(|e| e.to_string().contains("equal or nested blob_dir"))
        );

        // 5. Deepest-existing-ancestor canonicalization through a symlinked parent detects overlap
        //    even when the leaf store directories do NOT exist yet (pre-`keys init`).
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let base = tempfile::Builder::new()
                .prefix("lc-stage1-sym-")
                .tempdir()?;
            let real_parent = base.path().join("real");
            let link_parent = base.path().join("link");
            fs::create_dir_all(&real_parent)?;
            symlink(&real_parent, &link_parent)?;

            let path_a = real_parent.join("not-created-yet");
            let path_b = link_parent.join("not-created-yet").join("nested");
            let toml = two_local_toml(
                &path_a.display().to_string(),
                &id_a,
                &path_b.display().to_string(),
                &id_b,
            );
            let res =
                Config::from_toml_and_secrets(&toml, store_test_secrets(&["enc_a", "enc_b"])?);
            assert!(
                res.err()
                    .is_some_and(|e| e.to_string().contains("equal or nested blob_dir")),
                "symlinked ancestor overlap must be caught pre-init"
            );
        }

        // 6. Case sensitivity helper check
        assert!(local_paths_overlap_with_case(
            Path::new("/Var/Lib/Blobs"),
            Path::new("/var/lib/blobs/sub"),
            true
        ));
        assert!(!local_paths_overlap_with_case(
            Path::new("/Var/Lib/Blobs"),
            Path::new("/var/lib/blobs/sub"),
            false
        ));

        Ok(())
    }
}
