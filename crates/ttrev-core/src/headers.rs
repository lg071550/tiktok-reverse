//! X-Gorgon and X-Ladon header encoders/decoders.

use std::collections::VecDeque;

use base64::{engine::general_purpose, Engine as _};

use crate::{
    build_spec::BuildSpec,
    cipher::{md5_lower, md5_raw, padding},
    error::{CoreError, CoreResult},
};

pub fn compute_gorgon(
    build: &BuildSpec,
    query: &str,
    timestamp: u64,
    stub: Option<&[u8]>,
) -> String {
    let mut state = [0u8; 20];
    state[..4].copy_from_slice(&md5_raw(query.as_bytes())[..4]);
    if let Some(s) = stub {
        let n = s.len().min(4);
        state[4..4 + n].copy_from_slice(&s[..n]);
    }
    state[16..20].copy_from_slice(&(timestamp as u32).to_be_bytes());

    let mut block: [u8; 20] = std::array::from_fn(|i| state[i] ^ build.gorgon_mask[i]);
    for i in 0..20 {
        let a = block[i].rotate_right(4);
        let b = block[(i + 1) % 20];
        block[i] = !((a ^ b).reverse_bits() ^ 20);
    }

    let mut out = [0u8; 26];
    out[..6].copy_from_slice(&build.gorgon_prefix);
    out[6..].copy_from_slice(&block);
    hex::encode(out)
}

fn ladon_round_keys(salt: &[u8; 4], app_id: u64) -> [u64; 36] {
    let mut seed = Vec::with_capacity(24);
    seed.extend_from_slice(salt);
    seed.extend_from_slice(app_id.to_string().as_bytes());
    let hex_digest = md5_lower(&seed);
    let raw = hex_digest.as_bytes();

    let mut w = [0u64; 4];
    for (i, dst) in w.iter_mut().enumerate() {
        *dst = u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().expect("8"));
    }

    let mut left = w[0];
    let mut right = w[1];
    let mut fifo = VecDeque::from([w[2], w[3]]);
    let mut keys = [0u64; 36];
    keys[..4].copy_from_slice(&w);

    for step in 0..34u64 {
        let mixed = right.rotate_right(8).wrapping_add(left) ^ step;
        fifo.push_back(mixed);
        let next = mixed ^ left.rotate_right(61);
        keys[step as usize + 1] = next;
        left = next;
        right = fifo.pop_front().expect("non-empty");
    }
    keys
}

fn ladon_enc_block(rk: &[u64; 36], blk: &[u8; 16]) -> [u8; 16] {
    let mut lo = u64::from_le_bytes(blk[..8].try_into().expect("8"));
    let mut hi = u64::from_le_bytes(blk[8..16].try_into().expect("8"));
    for &k in rk.iter().take(34) {
        hi = k ^ lo.wrapping_add(hi.rotate_right(8));
        lo = hi ^ lo.rotate_right(61);
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&lo.to_le_bytes());
    out[8..].copy_from_slice(&hi.to_le_bytes());
    out
}

fn ladon_dec_block(rk: &[u64; 36], blk: &[u8; 16]) -> [u8; 16] {
    let mut lo = u64::from_le_bytes(blk[..8].try_into().expect("8"));
    let mut hi = u64::from_le_bytes(blk[8..16].try_into().expect("8"));
    for &k in rk.iter().take(34).rev() {
        let prev_lo = (lo ^ hi).rotate_left(61);
        let prev_hi = (hi ^ k).wrapping_sub(prev_lo).rotate_left(8);
        lo = prev_lo;
        hi = prev_hi;
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&lo.to_le_bytes());
    out[8..].copy_from_slice(&hi.to_le_bytes());
    out
}

pub fn compute_ladon(timestamp: u64, license_id: u64, app_id: u64, salt: [u8; 4]) -> String {
    let text = format!("{timestamp}-{license_id}-{app_id}");
    let padded = padding::pkcs7_pad(text.as_bytes(), 16);
    let rk = ladon_round_keys(&salt, app_id);
    let mut buf = Vec::with_capacity(4 + padded.len());
    buf.extend_from_slice(&salt);
    for chunk in padded.chunks_exact(16) {
        buf.extend_from_slice(&ladon_enc_block(&rk, chunk.try_into().expect("16")));
    }
    general_purpose::STANDARD.encode(buf)
}

pub fn decode_ladon(token_b64: &str, app_id: u64) -> CoreResult<Vec<u8>> {
    let raw = general_purpose::STANDARD.decode(token_b64)?;
    if raw.len() < 20 || (raw.len() - 4) % 16 != 0 {
        return Err(CoreError::InvalidInput(format!(
            "invalid ladon token length: {}",
            raw.len()
        )));
    }
    let salt: [u8; 4] = raw[..4].try_into().expect("4");
    let rk = ladon_round_keys(&salt, app_id);
    let mut plain = Vec::with_capacity(raw.len() - 4);
    for chunk in raw[4..].chunks_exact(16) {
        plain.extend_from_slice(&ladon_dec_block(&rk, chunk.try_into().expect("16")));
    }
    Ok(padding::pkcs7_unpad(&plain, 16)?.to_vec())
}
