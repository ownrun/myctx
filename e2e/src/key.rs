//! A new key, as a person makes it with the image.

use anyhow::{Context as _, Result};

use crate::stack::{Settings, compose};

pub struct Key {
    pub private: String,
    pub public: String,
}

impl Key {
    pub fn new() -> Result<Self> {
        let new = "run --rm --no-deps -T bootstrap db key new";
        let printed = String::from_utf8(compose(&Settings::new(), new, b"")?)?;
        let (public, private) = printed.trim().split_once('\n').context("no key")?;
        Ok(Self {
            private: private.to_owned(),
            public: public.trim_start_matches("# public key: ").to_owned(),
        })
    }
}
