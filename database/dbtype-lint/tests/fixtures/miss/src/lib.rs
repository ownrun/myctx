#[dbtype("app.name", "app.nmae")]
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

#[dbtype("app.color")]
#[strum(serialize_all = "lowercase")]
pub enum Color {
    Red,
    Blue,
}

#[dbtype("app.items.note")]
#[nutype(validate(with = Note::validate, error = NoteError))]
pub struct Note(String);

impl Note {
    fn validate(s: &str) -> Result<(), NoteError> {
        if s.is_empty() {
            return Err(NoteError);
        }
        Ok(())
    }
}

#[dbtype("app.lower")]
#[nutype(validate(with = Lower::validate, error = LowerError))]
pub struct Lower(String);

impl Lower {
    fn validate(s: &str) -> Result<(), LowerError> {
        if s.starts_with("x") {
            return Err(LowerError);
        }
        Ok(())
    }
}
