use nutype::nutype;

pub(crate) const ID_BYTES: usize = 8;
pub(crate) const NONCE_BYTES: usize = 24;
/// Shows whether somebody changed the value.
const TAG_BYTES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the value is not encrypted")]
pub struct SealedValueError;

/// An encrypted text or login: one byte for the format, the ID of the key, the nonce, and the encrypted bytes with their
/// tag. The check only keeps readable text out.
#[nutype(
    validate(with = SealedValue::validate, error = SealedValueError),
    derive(Debug, Clone, PartialEq, Eq, AsRef)
)]
pub struct SealedValue(Vec<u8>);

impl SealedValue {
    pub(crate) const FORMAT: u8 = 2;
    /// How much longer it is than the readable value.
    pub(crate) const EXTRA_BYTES: usize = 1 + ID_BYTES + NONCE_BYTES + TAG_BYTES;

    fn validate(bytes: &[u8]) -> Result<(), SealedValueError> {
        if bytes.len() < Self::EXTRA_BYTES || bytes.first() != Some(&Self::FORMAT) {
            return Err(SealedValueError);
        }
        Ok(())
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.as_ref()
    }
}
