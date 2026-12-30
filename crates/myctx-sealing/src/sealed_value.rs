use nutype::nutype;

pub(crate) const ID_BYTES: usize = 8;
pub(crate) const NONCE_BYTES: usize = 24;
/// Shows whether somebody changed the value.
const TAG_BYTES: usize = 16;

#[derive(Debug, thiserror::Error)]
#[error("the value is not encrypted")]
pub struct SealedValueError;

/// An encrypted text or login: one byte for the format, the ID of the key, the nonce, and the encrypted bytes with their
/// tag. The check only keeps readable text out. Whether it is damaged shows when it is opened.
#[nutype(
    validate(with = SealedValue::validate, error = SealedValueError),
    derive(Debug, Clone, PartialEq, Eq, AsRef)
)]
pub struct SealedValue(Vec<u8>);

impl SealedValue {
    const FORMAT: u8 = 2;
    /// How much longer it is than the readable value.
    pub(crate) const EXTRA_BYTES: usize = 1 + ID_BYTES + NONCE_BYTES + TAG_BYTES;

    fn validate(bytes: &[u8]) -> Result<(), SealedValueError> {
        if bytes.len() < Self::EXTRA_BYTES || bytes.first() != Some(&Self::FORMAT) {
            return Err(SealedValueError);
        }
        Ok(())
    }

    /// `encrypted` ends with its tag.
    pub(crate) fn from_parts(
        key_id: &[u8; ID_BYTES],
        nonce: &[u8; NONCE_BYTES],
        encrypted: &[u8],
    ) -> Result<Self, SealedValueError> {
        Self::try_new([&[Self::FORMAT][..], key_id, nonce, encrypted].concat())
    }

    /// The same parts again. They are never missing, because the check wants all of them.
    pub(crate) fn parts(&self) -> Option<(&[u8; ID_BYTES], &[u8; NONCE_BYTES], &[u8])> {
        let (_format, rest) = self.as_bytes().split_first()?;
        let (key_id, rest) = rest.split_first_chunk()?;
        let (nonce, encrypted) = rest.split_first_chunk()?;
        Some((key_id, nonce, encrypted))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_known_format_with_all_its_parts_fits() {
        let fits = |format: u8, rest: usize| {
            let bytes = [vec![format], vec![0; rest]].concat();
            SealedValue::try_new(bytes).is_ok()
        };
        assert!(fits(2, 48) && fits(2, 49));
        assert!(!fits(2, 47), "too short");
        assert!(!fits(1, 48) && !fits(3, 48), "another format");
        assert!(SealedValue::try_new(Vec::new()).is_err());
    }
}
