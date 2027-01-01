//! The two levels of folders that a local store divides its files into: `<hh>/<jj>/<name>`, each with two hex digits.

use myctx_pinned_dir::{DirError, OtherModes, PinnedDir};
use myctx_types::blob::BlobRef;

use crate::blob_store::{BlobListEntry, BlobListPage};
use crate::local_folder::last_changed::last_changed;

/// The folder `<hh>/<jj>`, or `None` if it does not exist.
pub fn open_shard(
    files_dir: &PinnedDir,
    hh: &str,
    jj: &str,
    other_modes: OtherModes,
) -> Result<Option<PinnedDir>, DirError> {
    match files_dir.open_child_dir_optional(hh, other_modes)? {
        Some(dir) => dir.open_child_dir_optional(jj, other_modes),
        None => Ok(None),
    }
}

/// At most `limit` files, and at least one if there are any, in the order of their places `<hh>/<jj>/<name>`. They start
/// after the place `cursor`. Reads only the folders that it needs.
///
/// `blob_at` gets `hh`, `jj` and the name of a file. It returns `None` if no file of the store can be there.
/// Such a file is skipped, and so is everything that is not a regular file.
pub fn list_files(
    files_dir: &PinnedDir,
    cursor: Option<&str>,
    limit: usize,
    blob_at: impl Fn(&str, &str, &str) -> Option<BlobRef>,
) -> Result<BlobListPage, DirError> {
    let limit = limit.max(1);
    let after = cursor.unwrap_or_default();
    let first_hh = after.get(..2).unwrap_or_default();
    let first_jj = after.get(3..5).unwrap_or_default();
    // One more than the limit shows that another page follows.
    let mut found: Vec<(String, BlobListEntry)> = Vec::new();
    shard_names(files_dir, first_hh)?
        .into_iter()
        .try_for_each(|hh| {
            if found.len() > limit {
                return Ok(());
            }
            let Some(outer) = open_if_dir(files_dir, &hh)? else {
                return Ok(());
            };
            let first_jj = if hh == first_hh { first_jj } else { "" };
            shard_names(&outer, first_jj)?
                .into_iter()
                .try_for_each(|jj| {
                    if found.len() > limit {
                        return Ok(());
                    }
                    let Some(shard) = open_if_dir(&outer, &jj)? else {
                        return Ok(());
                    };
                    let mut names = shard.read_dir_names()?;
                    names.sort();
                    names.into_iter().try_for_each(|name| {
                        let place = format!("{hh}/{jj}/{name}");
                        if place.as_str() <= after {
                            return Ok(());
                        }
                        let Some(blob_ref) = blob_at(&hh, &jj, &name) else {
                            return Ok(());
                        };
                        if let Some(entry) = shard.lstat_child(&name)?
                            && entry.is_file()
                        {
                            let listed = BlobListEntry {
                                blob_ref,
                                stored_size_bytes: entry.bytes(),
                                modified_at: last_changed(&entry),
                            };
                            found.push((place, listed));
                        }
                        Ok(())
                    })
                })
        })?;

    let more_follow = found.len() > limit;
    found.truncate(limit);
    let last = found.last().filter(|_| more_follow);
    Ok(BlobListPage {
        next_cursor: last.map(|(place, _)| place.clone()),
        entries: found.into_iter().map(|(_, listed)| listed).collect(),
    })
}

/// The names of folders in `parent` from `first` on, in order.
fn shard_names(parent: &PinnedDir, first: &str) -> Result<Vec<String>, DirError> {
    let mut names = parent.read_dir_names()?;
    names.retain(|name| is_shard_name(name) && name.as_str() >= first);
    names.sort();
    Ok(names)
}

/// `None` if there is something else, such as a file or a link, because opening that would be an error.
fn open_if_dir(parent: &PinnedDir, name: &str) -> Result<Option<PinnedDir>, DirError> {
    match parent.lstat_child(name)? {
        Some(entry) if entry.is_dir() => parent.open_child_dir_optional(name, OtherModes::Allowed),
        _ => Ok(None),
    }
}

fn is_shard_name(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::digits("09", true)]
    #[case::letters("af", true)]
    #[case::one("a", false)]
    #[case::three("abc", false)]
    #[case::capitals("AF", false)]
    #[case::other_letters("zz", false)]
    fn a_shard_has_two_lowercase_hex_digits(#[case] name: &str, #[case] expected: bool) {
        assert_eq!(is_shard_name(name), expected);
    }
}
