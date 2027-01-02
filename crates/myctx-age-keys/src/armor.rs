use std::io::Read as _;

use myctx_secret::SecretText;
use zeroize::Zeroizing;

use crate::AgeIdentities;

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("expected an armored age message")]
    Format,
    #[error("the key does not open this age message")]
    CannotOpen,
    #[error("the opened text exceeds its size limit")]
    TooLarge,
    #[error("the opened message is not UTF-8")]
    NotText,
}

impl AgeIdentities {
    /// Read the whole message, including the last authenticated chunk. Do not repeat any input in errors.
    pub fn open_armored(&self, text: &str, max_bytes: usize) -> Result<SecretText, OpenError> {
        if !text.starts_with("-----BEGIN AGE ENCRYPTED FILE-----") {
            return Err(OpenError::Format);
        }
        let armor = age::armor::ArmoredReader::new(text.as_bytes());
        let message = age::Decryptor::new_buffered(armor).map_err(|_secret| OpenError::Format)?;
        let reader = message
            .decrypt(self.iter())
            .map_err(|_secret| OpenError::CannotOpen)?;
        let limit = max_bytes.checked_add(1).ok_or(OpenError::TooLarge)?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(limit)
            .map_err(|_secret| OpenError::TooLarge)?;
        reader
            .take(limit as u64)
            .read_to_end(&mut bytes)
            .map_err(|_secret| OpenError::CannotOpen)?;
        if bytes.len() > max_bytes {
            return Err(OpenError::TooLarge);
        }
        Ok(std::str::from_utf8(&bytes)
            .map_err(|_secret| OpenError::NotText)?
            .into())
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;
    use crate::{ClassicalKeys, new_identity};

    #[test]
    fn only_the_complete_message_up_to_the_limit_opens() -> Result<()> {
        let (key, recipient) = new_identity()?;
        let keys = AgeIdentities::parse(key.as_ref(), ClassicalKeys::Refused)?;
        let message = age::encrypt_and_armor(&recipient.to_age()?, b"demo")?;
        assert_eq!(keys.open_armored(&message, 4)?.expose(), "demo");
        assert!(matches!(
            keys.open_armored(&message, 3),
            Err(OpenError::TooLarge)
        ));
        assert!(matches!(
            keys.open_armored("demo", 4),
            Err(OpenError::Format)
        ));
        let (other, _) = new_identity()?;
        let wrong = AgeIdentities::parse(other.as_ref(), ClassicalKeys::Refused)?;
        assert!(matches!(
            wrong.open_armored(&message, 4),
            Err(OpenError::CannotOpen)
        ));
        assert!(keys.open_armored(&message[..message.len() / 2], 4).is_err());
        Ok(())
    }
}
