single_line!(Title, TitleError);

macro_rules! single_line {
    ($ty:ident, $error:ident) => {
        impl $ty {
            fn validate(s: &str) -> Result<(), $error> {
                let count = s.chars().count();
                if count > Self::MAX || s.is_empty() || s.chars().any(char::is_control) {
                    return Err($error);
                }
                Ok(())
            }
        }
    };
}

#[nutype(sanitize(trim), validate(with = Title::validate, error = TitleError))]
pub struct Title(String);

impl Title {
    const MAX: usize = 20;
}

#[nutype(validate(with = StoreName::validate, error = StoreNameError))]
pub struct StoreName(String);

impl StoreName {
    const RESERVED: &[&str] = &["inline"];

    fn validate(s: &str) -> Result<(), StoreNameError> {
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return Err(StoreNameError::Empty);
        };
        if !first.is_ascii_lowercase() {
            return Err(StoreNameError::Start);
        }
        if !chars.all(|c| matches!(c, 'a'..='z' | '0'..='9') || c == '_') {
            return Err(StoreNameError::Characters);
        }
        if s.len() > 32 {
            return Err(StoreNameError::TooLong);
        }
        if Self::RESERVED.contains(&s) {
            return Err(StoreNameError::Reserved);
        }
        Ok(())
    }
}

/// Only the standard library.
pub struct OrderCode(String);

impl std::str::FromStr for OrderCode {
    type Err = OrderCodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return Err(OrderCodeError);
        };
        if !first.is_ascii_uppercase() || !chars.all(|c| c.is_ascii_digit()) || s.len() > 5 {
            return Err(OrderCodeError);
        }
        Ok(Self(s.to_owned()))
    }
}

#[strum(serialize_all = "snake_case")]
pub enum Role {
    Read,
    ReadWrite,
}

#[sqlx(rename_all = "kebab-case")]
pub enum Mood {
    VeryHappy,
    Sad,
}

/// No SQL type has this name, so nothing is compared.
pub struct Unrelated(u8);
