//! UTC timestamp stored in PostgreSQL `timestamptz` columns.
use std::fmt;
use std::ops::{Add, Deref, Sub};
use std::str::FromStr;

use jiff::civil::{Date, DateTime};
use jiff::tz::TimeZone;
use jiff::{Error, SignedDuration};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::{PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueFormat, PgValueRef};
use sqlx::{Decode, Encode, Postgres, Type};

/// 2000-01-01T00:00:00Z, from which PostgreSQL counts microseconds.
const PG_EPOCH_MICROS: i64 = 946_684_800_000_000;

/// A `jiff::Timestamp` that sqlx can bind and read.
///
/// jiff ends at 9999-12-30T22:00:00Z. PostgreSQL goes further, and people store 9999-12-31 for
/// "never", so values outside jiff's range become its first or last timestamp.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(jiff::Timestamp);

impl Timestamp {
    pub fn now() -> Self {
        Self(jiff::Timestamp::now())
    }

    pub fn from_second(second: i64) -> Option<Self> {
        jiff::Timestamp::from_second(second).ok().map(Self)
    }

    /// Read a date and time without an offset as UTC.
    pub fn from_utc(datetime: impl Into<DateTime>) -> Self {
        let datetime = datetime.into();
        Self(
            TimeZone::UTC
                .to_timestamp(datetime)
                .unwrap_or_else(|_out_of_range| limit(datetime.year() < 0)),
        )
    }

    /// Calendar date in UTC.
    pub fn date(self) -> Date {
        TimeZone::UTC.to_datetime(self.0).date()
    }

    /// RFC 3339 in UTC without fractional seconds, such as `2026-12-10T09:00:00Z`.
    pub fn to_rfc3339_secs(self) -> String {
        self.0.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
    }
}

fn limit(past: bool) -> jiff::Timestamp {
    if past {
        jiff::Timestamp::MIN
    } else {
        jiff::Timestamp::MAX
    }
}

impl Deref for Timestamp {
    type Target = jiff::Timestamp;

    fn deref(&self) -> &jiff::Timestamp {
        &self.0
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl FromStr for Timestamp {
    type Err = Error;

    /// Parse RFC 3339. The offset is required.
    fn from_str(raw: &str) -> Result<Self, Error> {
        raw.parse().map(Self).or_else(|err| {
            // Only the last day of 9999 has a valid date and offset outside jiff's range.
            let pieces = jiff::fmt::temporal::Pieces::parse(raw)?;
            if pieces.date().year() == 9999 && pieces.time().is_some() && pieces.offset().is_some()
            {
                Ok(Self(jiff::Timestamp::MAX))
            } else {
                Err(err)
            }
        })
    }
}

impl Add<SignedDuration> for Timestamp {
    type Output = Self;

    fn add(self, duration: SignedDuration) -> Self {
        Self(self.0 + duration)
    }
}

impl Sub<SignedDuration> for Timestamp {
    type Output = Self;

    fn sub(self, duration: SignedDuration) -> Self {
        Self(self.0 - duration)
    }
}

impl Sub for Timestamp {
    type Output = SignedDuration;

    fn sub(self, earlier: Self) -> SignedDuration {
        self.0.duration_since(earlier.0)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

impl Type<Postgres> for Timestamp {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_name("TIMESTAMPTZ")
    }
}

impl PgHasArrayType for Timestamp {
    fn array_type_info() -> PgTypeInfo {
        PgTypeInfo::with_name("_TIMESTAMPTZ")
    }
}

impl Encode<'_, Postgres> for Timestamp {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        Encode::<Postgres>::encode(self.0.as_microsecond() - PG_EPOCH_MICROS, buf)
    }
}

impl Decode<'_, Postgres> for Timestamp {
    fn decode(value: PgValueRef<'_>) -> Result<Self, BoxDynError> {
        match value.format() {
            PgValueFormat::Binary => {
                let micros = <i64 as Decode<Postgres>>::decode(value)?;
                Ok(Self(
                    jiff::Timestamp::from_microsecond(micros.saturating_add(PG_EPOCH_MICROS))
                        .unwrap_or_else(|_out_of_range| limit(micros < 0)),
                ))
            }
            PgValueFormat::Text => Ok(value.as_str()?.parse()?),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_writes_rfc3339() -> anyhow::Result<()> {
        let ts: Timestamp = "2026-12-10T10:00:00.120+01:00".parse()?;
        assert_eq!(ts.to_string(), "2026-12-10T09:00:00.12Z");
        assert_eq!(ts.to_rfc3339_secs(), "2026-12-10T09:00:00Z");
        assert_eq!(serde_json::to_string(&ts)?, "\"2026-12-10T09:00:00.12Z\"");
        // Cursors and records written before the move from chrono.
        let old: Timestamp = serde_json::from_str("\"2026-12-10T09:00:00.120000+00:00\"")?;
        assert_eq!(old, ts);
        assert!("2026-12-10".parse::<Timestamp>().is_err());
        assert!("2026-12-10T09:00:00".parse::<Timestamp>().is_err());
        assert!("2026-13-01T00:00:00Z".parse::<Timestamp>().is_err());
        Ok(())
    }

    #[test]
    fn dates_outside_the_range_use_its_limit() -> anyhow::Result<()> {
        let last = Timestamp(jiff::Timestamp::MAX);
        assert_eq!("9999-12-31T00:00:00Z".parse::<Timestamp>()?, last);
        assert_eq!("9999-12-31T23:59:59+00:00".parse::<Timestamp>()?, last);
        assert!("9999-12-32T00:00:00Z".parse::<Timestamp>().is_err());
        assert_eq!(Timestamp::from_utc(jiff::civil::date(9999, 12, 31)), last);
        Ok(())
    }
}
