-- Reverse 20261213000006_ingest_sources.up.sql: drop ingest tables and schema.

DROP TABLE IF EXISTS ingest.audit_log;
DROP TABLE IF EXISTS ingest.imap_cursors;
DROP TABLE IF EXISTS ingest.sources;
DROP SCHEMA IF EXISTS ingest;
