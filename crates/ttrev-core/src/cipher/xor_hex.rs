//! Passport form field obfuscation (XOR 0x05 + lowercase hex).

use crate::error::{CoreError, CoreResult};

const MASK: u8 = 0x05;

pub fn obfuscate_field(plain: &str) -> String {
    let raw: Vec<u8> = plain.as_bytes().iter().map(|&b| b ^ MASK).collect();
    hex::encode(raw)
}

pub fn deobfuscate_field(encoded: &str) -> CoreResult<String> {
    let raw = hex::decode(encoded)?;
    let bytes: Vec<u8> = raw.into_iter().map(|b| b ^ MASK).collect();
    String::from_utf8(bytes)
        .map_err(|e| CoreError::InvalidInput(format!("invalid UTF-8 after XOR decode: {e}")))
}
