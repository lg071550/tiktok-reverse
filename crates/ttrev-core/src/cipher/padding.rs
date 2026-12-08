//! Strict PKCS#7 padding and unpadding.

use crate::error::{CoreError, CoreResult};

pub fn pkcs7_pad(data: &[u8], block: usize) -> Vec<u8> {
    assert!((1..=255).contains(&block));
    let rem = block - (data.len() % block);
    let mut out = Vec::with_capacity(data.len() + rem);
    out.extend_from_slice(data);
    out.resize(data.len() + rem, rem as u8);
    out
}

pub fn pkcs7_unpad(data: &[u8], block: usize) -> CoreResult<&[u8]> {
    if data.is_empty() || data.len() % block != 0 {
        return Err(CoreError::BadPadding);
    }
    let n = usize::from(*data.last().ok_or(CoreError::BadPadding)?);
    if n == 0 || n > block || n > data.len() {
        return Err(CoreError::BadPadding);
    }
    let split = data.len() - n;
    if data[split..].iter().any(|&b| usize::from(b) != n) {
        return Err(CoreError::BadPadding);
    }
    Ok(&data[..split])
}
