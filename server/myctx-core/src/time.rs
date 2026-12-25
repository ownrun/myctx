//! Timestamps in PostgreSQL rows and responses.
use jiff::Timestamp;
use sqlx::Row;
use sqlx::postgres::PgRow;

/// Read `timestamptz` columns as jiff timestamps. Like `Row::get`, panics on a wrong name or type.
pub trait RowTimestamp {
    fn timestamp(&self, column: &str) -> Timestamp;
    fn opt_timestamp(&self, column: &str) -> Option<Timestamp>;
}

impl RowTimestamp for PgRow {
    fn timestamp(&self, column: &str) -> Timestamp {
        self.get::<jiff_sqlx::Timestamp, _>(column).to_jiff()
    }

    fn opt_timestamp(&self, column: &str) -> Option<Timestamp> {
        self.get::<Option<jiff_sqlx::Timestamp>, _>(column)
            .map(|ts| ts.to_jiff())
    }
}

/// RFC 3339 in UTC without fractional seconds, such as `2026-12-10T09:00:00Z`.
pub fn format_ts(ts: Timestamp) -> String {
    format!("{ts:.0}")
}
