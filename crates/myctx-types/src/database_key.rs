use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use myctx_secret::{SecretKey, SecretText};
use nutype::nutype;
use zeroize::Zeroizing;

/// The random bytes used by both the old sealed key and server.database_key.
#[nutype(derive(Debug, AsRef, PartialEq, Eq))]
pub struct DatabaseKey(SecretKey<32>);

#[derive(Debug, thiserror::Error)]
#[error("expected one database key (32 bytes in standard Base64)")]
pub struct InvalidDatabaseKey;

impl DatabaseKey {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Self {
        Self::new(SecretKey::generate())
    }

    pub fn parse(text: &SecretText) -> Result<Self, InvalidDatabaseKey> {
        text.expose_to(|text| {
            let mut bytes = Zeroizing::new(vec![0; 32]);
            let mut lines = text.lines();
            let line = lines.next().ok_or(InvalidDatabaseKey)?;
            if lines.next().is_some() || STANDARD.decode_slice(line, &mut bytes).ok() != Some(32) {
                return Err(InvalidDatabaseKey);
            }
            let key = std::mem::take(&mut *bytes)
                .try_into()
                .map_err(|_secret| InvalidDatabaseKey)?;
            Ok(Self::new(key))
        })
    }

    pub fn encode(&self) -> SecretText {
        self.as_ref().expose_to(|key| STANDARD.encode(key).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_complete_key_is_accepted() -> anyhow::Result<()> {
        let key = DatabaseKey::generate();
        let text = key.encode();
        ["", "\n", "\r\n"].into_iter().try_for_each(|end| {
            let file = format!("{}{end}", text.expose()).into();
            assert_eq!(DatabaseKey::parse(&file)?, key);
            anyhow::Ok(())
        })?;
        [
            STANDARD.encode([7; 31]),
            STANDARD.encode([7; 33]),
            format!("{}\n{}", text.expose(), text.expose()),
            "not-a-key".to_owned(),
        ]
        .into_iter()
        .for_each(|wrong| {
            let result = DatabaseKey::parse(&wrong.as_str().into());
            assert!(result.is_err());
            assert!(!format!("{result:?} {key:?}").contains(&wrong));
        });
        Ok(())
    }
}
