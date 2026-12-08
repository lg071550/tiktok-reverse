//! Simon-128/256 (72 rounds, ECB mode).

use crate::error::{CoreError, CoreResult};

const Z4_SEQ: &[u8; 68] = b"11010001111001101011011000100000010111000011001010010011101111110100";

pub fn expand_key(key: &[u8; 32]) -> [u64; 72] {
    let mut rk = [0u64; 72];
    for (i, slot) in rk.iter_mut().take(4).enumerate() {
        *slot = u64::from_le_bytes(key[i * 8..i * 8 + 8].try_into().expect("8"));
    }
    for i in 4..72 {
        let z = u64::from(Z4_SEQ[i - 4] - b'0');
        let t = rk[i - 1].rotate_right(3) ^ rk[i - 3];
        rk[i] = ((u64::MAX - 3) ^ z) ^ rk[i - 4] ^ t ^ t.rotate_right(1);
    }
    rk
}

#[inline]
fn round_f(x: u64) -> u64 {
    (x.rotate_left(1) & x.rotate_left(8)) ^ x.rotate_left(2)
}

fn enc_block(block: &[u8; 16], rk: &[u64; 72]) -> [u8; 16] {
    let mut lo = u64::from_le_bytes(block[..8].try_into().expect("8"));
    let mut hi = u64::from_le_bytes(block[8..16].try_into().expect("8"));
    for &k in rk {
        let next = round_f(hi) ^ lo ^ k;
        lo = hi;
        hi = next;
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&lo.to_le_bytes());
    out[8..].copy_from_slice(&hi.to_le_bytes());
    out
}

fn dec_block(block: &[u8; 16], rk: &[u64; 72]) -> [u8; 16] {
    let mut lo = u64::from_le_bytes(block[..8].try_into().expect("8"));
    let mut hi = u64::from_le_bytes(block[8..16].try_into().expect("8"));
    for &k in rk.iter().rev() {
        let prev_hi = lo;
        let prev_lo = hi ^ round_f(prev_hi) ^ k;
        lo = prev_lo;
        hi = prev_hi;
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&lo.to_le_bytes());
    out[8..].copy_from_slice(&hi.to_le_bytes());
    out
}

pub fn encrypt_ecb(input: &[u8], rk: &[u64; 72]) -> CoreResult<Vec<u8>> {
    if input.len() % 16 != 0 {
        return Err(CoreError::InvalidInput(
            "Simon input must be 16-byte aligned".into(),
        ));
    }
    let mut out = Vec::with_capacity(input.len());
    for chunk in input.chunks_exact(16) {
        out.extend_from_slice(&enc_block(chunk.try_into().expect("16"), rk));
    }
    Ok(out)
}

pub fn decrypt_ecb(input: &[u8], rk: &[u64; 72]) -> CoreResult<Vec<u8>> {
    if input.len() % 16 != 0 {
        return Err(CoreError::InvalidInput(
            "Simon ciphertext must be 16-byte aligned".into(),
        ));
    }
    let mut out = Vec::with_capacity(input.len());
    for chunk in input.chunks_exact(16) {
        out.extend_from_slice(&dec_block(chunk.try_into().expect("16"), rk));
    }
    Ok(out)
}
