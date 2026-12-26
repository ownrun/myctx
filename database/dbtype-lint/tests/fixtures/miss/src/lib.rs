#[nutype(validate(with = Name::validate, error = NameError))]
pub struct Name(String);

impl Name {
    fn validate(s: &str) -> Result<(), NameError> {
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return Err(NameError);
        };
        if !first.is_ascii_lowercase()
            || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            || s.len() > 63
        {
            return Err(NameError);
        }
        Ok(())
    }
}

#[strum(serialize_all = "lowercase")]
pub enum Color {
    Red,
    Blue,
}

/// Changes the text on the way in.
pub struct Changing(String);

impl TryFrom<&str> for Changing {
    type Error = ChangingError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        if s.is_empty() {
            return Err(ChangingError);
        }
        Ok(Self(s.to_uppercase()))
    }
}

/// Another thing with the same name as an SQL type.
pub struct Reader {
    file: File,
}
