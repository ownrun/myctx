//! Whole stores with their keys, on this machine and on a fake S3 server, through the public interface.

mod both_encrypted;
mod copy;
mod local_encrypted;
mod maintenance;
mod multipart_uploads;
mod qualify;
mod s3_store;
mod saved;
mod store_registry;
mod sweep;

#[track_caller]
fn assert_refused<T>(result: Result<T, impl Into<anyhow::Error>>, reason: &str) {
    let shown = result.err().map(|error| format!("{:#}", error.into()));
    assert!(
        shown.as_ref().is_some_and(|shown| shown.contains(reason)),
        "expected an error with {reason:?}, got {shown:?}"
    );
}
