//! End-to-end PostgreSQL 18 integration test suite for `lifecontext`.
//!
//! All tests live in `tests/e2e_pg18.rs` as a single integration test executable so
//! the process-local `ROLE_BOOTSTRAP_LOCK` serializes cluster-wide PostgreSQL role
//! setup across concurrent tests.
