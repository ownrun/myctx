//! Whole stores with their keys, on this machine and on a fake S3 server, through the public interface.

mod local_encrypted;
mod maintenance;
mod registry;
mod s3_client;
mod s3_store;
mod saved;
mod uploads;
