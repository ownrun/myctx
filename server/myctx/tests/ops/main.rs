//! Commands of the program, most of them with a database. The functions behind them have their tests in `myctx-admin`.
mod backup;
mod bootstrap;
mod cli;
mod drain_uploads;
mod embeddings;
#[cfg(unix)]
mod key_files;
#[cfg(unix)]
mod setup_keys;
mod trash;
mod upgrade;
mod worker;
