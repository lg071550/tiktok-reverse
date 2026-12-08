//! X-Argus outer envelope seal/open and structured tag inspection.

pub mod nonce;
pub mod payload;
pub mod tasks;

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};

use crate::{
    build_spec::BuildSpec,
    cipher::{cbc_decrypt_blocks, cbc_encrypt_blocks, padding, simon, sm3},
    error::{CoreError, CoreResult},
    wire::{decode_wire_tags, DecodedTag},
};

fn derive_block_key(build: &BuildSpec, salt: &[u8; 4]) -> [u8; 32] {
    let mut material = [0u8; 68];
    material[..32].copy_from_slice(&build.sign_key);
    material[32..36].copy_from_slice(salt);
    material[36..68].copy_from_slice(&build.sign_key);
    sm3::digest(&material)
}

pub fn fold_checksum(bytes: &[u8]) -> u32 {
    let mut acc = 0u32;
    for (idx, &b) in bytes.iter().enumerate() {
        if idx & 1 == 1 {
            let mixed = (u32::from(b) | acc.wrapping_shl(11)) ^ (acc >> 5) ^ acc;
            acc = !mixed;
        } else {
            acc ^= u32::from(b) ^ acc.wrapping_shl(7) ^ (acc >> 3);
        }
    }
    acc
}

pub fn mask_from_salt(salt: &[u8; 4]) -> [u8; 4] {
    fold_checksum(&salt[2..]).to_be_bytes()
}

pub fn seal_envelope(
    build: &BuildSpec,
    payload: &[u8],
    prefix: &[u8; 9],
    mask: &[u8; 4],
    salt: &[u8; 4],
    suffix: &[u8; 13],
) -> CoreResult<String> {
    let padded = padding::pkcs7_pad(payload, 16);
    let rk = simon::expand_key(&derive_block_key(build, salt));
    let inner = simon::encrypt_ecb(&padded, &rk)?;

    let mut body = Vec::with_capacity(inner.len() + 8);
    body.extend(inner.iter().rev());
    body.extend_from_slice(&[0u8; 8]);
    for (i, b) in body.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }

    let mut frame = Vec::with_capacity(9 + body.len() + 2 + 13);
    frame.extend_from_slice(prefix);
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&salt[2..]);
    frame.extend_from_slice(suffix);

    let ct = cbc_encrypt_blocks(&frame, &build.aes_key, &build.aes_iv)?;
    let mut raw = Vec::with_capacity(2 + ct.len());
    raw.extend_from_slice(&salt[..2]);
    raw.extend_from_slice(&ct);
    Ok(general_purpose::STANDARD.encode(raw))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedEnvelope {
    pub payload: Vec<u8>,
    pub prefix: [u8; 9],
    pub mask: [u8; 4],
    pub salt: [u8; 4],
    pub suffix: [u8; 13],
}

pub fn open_envelope(build: &BuildSpec, token_b64: &str) -> CoreResult<OpenedEnvelope> {
    let raw = general_purpose::STANDARD.decode(token_b64)?;
    if raw.len() < 18 {
        return Err(CoreError::InvalidInput("envelope token too short".into()));
    }
    let frame = cbc_decrypt_blocks(&raw[2..], &build.aes_key, &build.aes_iv)?;
    if frame.len() < 32 {
        return Err(CoreError::InvalidInput("envelope frame too short".into()));
    }

    let prefix: [u8; 9] = frame[..9].try_into().expect("9");
    let body = &frame[9..frame.len() - 15];
    if body.len() < 8 {
        return Err(CoreError::InvalidInput("envelope body too short".into()));
    }

    let mut salt = [0u8; 4];
    salt[..2].copy_from_slice(&raw[..2]);
    salt[2..].copy_from_slice(&frame[frame.len() - 15..frame.len() - 13]);
    let suffix: [u8; 13] = frame[frame.len() - 13..].try_into().expect("13");

    let mask: [u8; 4] = body[body.len() - 8..body.len() - 4].try_into().expect("4");
    let unmasked: Vec<u8> = body
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ mask[i & 3])
        .collect();
    if unmasked[unmasked.len() - 8..] != [0u8; 8] {
        return Err(CoreError::InvalidInput(
            "envelope integrity zero trailer missing".into(),
        ));
    }

    let reversed: Vec<u8> = unmasked[..unmasked.len() - 8]
        .iter()
        .rev()
        .copied()
        .collect();
    let rk = simon::expand_key(&derive_block_key(build, &salt));
    let padded = simon::decrypt_ecb(&reversed, &rk)?;
    let payload = padding::pkcs7_unpad(&padded, 16)?.to_vec();

    Ok(OpenedEnvelope {
        payload,
        prefix,
        mask,
        salt,
        suffix,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnvelopeReport {
    pub build_id: String,
    pub prefix_hex: String,
    pub suffix_hex: String,
    pub salt_hex: String,
    pub mask_hex: String,
    pub mask_valid: bool,
    pub nonce_ticket: Option<u32>,
    pub nonce_valid: Option<bool>,
    pub payload_len: usize,
    pub tags: Vec<DecodedTag>,
}

pub fn analyze_envelope(build: &BuildSpec, token_b64: &str) -> CoreResult<EnvelopeReport> {
    let opened = open_envelope(build, token_b64)?;
    let tags = decode_wire_tags(&opened.payload)?;
    let nonce_ticket = tags
        .iter()
        .find(|t| t.tag == 3 && t.wire_type == 0)
        .and_then(|t| t.varint)
        .and_then(|v| u32::try_from(v).ok());
    let nonce_valid = nonce_ticket.map(|v| {
        nonce::check_nonce_ticket(v, build.schema.nonce_mid_mask, build.schema.nonce_tail_mask)
    });
    Ok(EnvelopeReport {
        build_id: build.id.clone(),
        prefix_hex: hex::encode(opened.prefix),
        suffix_hex: hex::encode(opened.suffix),
        salt_hex: hex::encode(opened.salt),
        mask_hex: hex::encode(opened.mask),
        mask_valid: opened.mask == mask_from_salt(&opened.salt),
        nonce_ticket,
        nonce_valid,
        payload_len: opened.payload.len(),
        tags,
    })
}
