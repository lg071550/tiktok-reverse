//! Dynamic challenge task computation (v1..v6) and extraction from sealed envelopes.

use serde::{Deserialize, Serialize};

use crate::{
    build_spec::BuildSpec,
    cipher::{md5_lower, md5_raw, ofb_tail_u32, sm3},
    device::TaskEntry,
    envelope::open_envelope,
    error::{CoreError, CoreResult},
    wire::{WireDecoder, WireValue},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedTasks {
    pub challenge_seed: String,
    pub challenge_version: u32,
    pub seed_flag: u64,
    pub nonce: u32,
    pub timestamp: u64,
    pub extra_tasks: Vec<TaskEntry>,
}

pub fn compute_task(version: u32, query: &[u8], stub: &[u8], nonce: u32) -> CoreResult<[u8; 12]> {
    let mut out = [0u8; 12];
    match version {
        1..=4 => {
            let digests = [md5_raw(&[0, 0, 0, 1]), md5_raw(stub), md5_raw(query)];
            for (idx, digest) in digests.iter().enumerate() {
                let word: [u8; 4] = digest[..4].try_into().expect("4");
                let mixed = match version {
                    1 => u32::from_le_bytes(word) ^ nonce,
                    2 => u32::from_le_bytes(word.map(|b| b.rotate_right(4))) ^ nonce,
                    3 => {
                        let swapped = u32::from_be_bytes(word).to_le_bytes();
                        u32::from_be_bytes(swapped) ^ 0x5a5a_5a5a ^ nonce
                    }
                    4 => u32::from_be_bytes(word).reverse_bits() ^ nonce,
                    _ => unreachable!(),
                };
                out[idx * 4..idx * 4 + 4].copy_from_slice(&mixed.to_be_bytes());
            }
        }
        5 => {
            let digests = [
                sm3::digest(&[0, 0, 0, 1]),
                sm3::digest(stub),
                sm3::digest(query),
            ];
            for (idx, digest) in digests.iter().enumerate() {
                let tail: [u8; 4] = digest[28..32].try_into().expect("4");
                let mixed = u32::from_le_bytes(tail) ^ nonce;
                out[idx * 4..idx * 4 + 4].copy_from_slice(&mixed.to_be_bytes());
            }
        }
        6 => {
            let key_hex = md5_lower(&nonce.to_be_bytes());
            let key_bytes: &[u8; 32] = key_hex.as_bytes().try_into().expect("32");
            let vals = [
                ofb_tail_u32(&[0, 0, 0, 1], key_bytes) ^ nonce,
                ofb_tail_u32(stub, key_bytes) ^ nonce,
                ofb_tail_u32(query, key_bytes) ^ nonce,
            ];
            for (idx, val) in vals.iter().enumerate() {
                out[idx * 4..idx * 4 + 4].copy_from_slice(&val.to_be_bytes());
            }
        }
        _ => return Err(CoreError::UnsupportedTaskVersion(version)),
    }
    Ok(out)
}

pub fn extract_tasks(
    build: &BuildSpec,
    token_b64: &str,
    query: &str,
    body_stub: &[u8],
) -> CoreResult<ExtractedTasks> {
    let opened = open_envelope(build, token_b64)?;
    let mut dec = WireDecoder::new(&opened.payload);
    let mut seed = None;
    let mut seed_flag = None;
    let mut nonce = None;
    let mut timestamp = None;
    let mut tasks: Vec<(u64, &[u8])> = Vec::new();

    while let Some((tag, val)) = dec.next_tag()? {
        match (tag, val) {
            (3, WireValue::Varint(v)) => nonce = Some(v >> 1),
            (12, WireValue::Varint(v)) => timestamp = Some(v >> 1),
            (24, WireValue::Bytes(b)) => {
                seed = Some(String::from_utf8(b.to_vec()).map_err(|e| {
                    CoreError::InvalidInput(format!("challenge seed is not UTF-8: {e}"))
                })?);
            }
            (25, WireValue::Varint(v)) => seed_flag = Some(v >> 1),
            (26, WireValue::Bytes(b)) => {
                let mut inner = WireDecoder::new(b);
                let mut alg = None;
                let mut bytes = None;
                while let Some((it, iv)) = inner.next_tag()? {
                    match (it, iv) {
                        (1, WireValue::Varint(v)) => alg = Some(v >> 1),
                        (2, WireValue::Bytes(raw)) => bytes = Some(raw),
                        _ => {}
                    }
                }
                let alg =
                    alg.ok_or_else(|| CoreError::Wire("task entry missing algorithm".into()))?;
                let bytes =
                    bytes.ok_or_else(|| CoreError::Wire("task entry missing output".into()))?;
                tasks.push((alg, bytes));
            }
            _ => {}
        }
    }

    let challenge_seed =
        seed.ok_or_else(|| CoreError::InvalidInput("envelope missing seed (tag 24)".into()))?;
    let nonce_u64 =
        nonce.ok_or_else(|| CoreError::InvalidInput("envelope missing nonce (tag 3)".into()))?;
    let nonce = u32::try_from(nonce_u64)
        .map_err(|_| CoreError::InvalidInput("envelope nonce out of u32 range".into()))?;
    let timestamp = timestamp
        .ok_or_else(|| CoreError::InvalidInput("envelope missing timestamp (tag 12)".into()))?;
    let seed_flag = seed_flag
        .ok_or_else(|| CoreError::InvalidInput("envelope missing seed flag (tag 25)".into()))?;

    let mut matched = None;
    for (idx, (alg, out)) in tasks.iter().enumerate() {
        if let Ok(ver) = u32::try_from(*alg) {
            if let Ok(expected) = compute_task(ver, query.as_bytes(), body_stub, nonce) {
                if *out == expected.as_slice() {
                    matched = Some((idx, ver));
                    break;
                }
            }
        }
    }
    let (primary_idx, challenge_version) = matched.ok_or_else(|| {
        CoreError::InvalidInput("no task entry in envelope matches request".into())
    })?;

    let mut extra_tasks = Vec::new();
    for (idx, (alg, out)) in tasks.iter().enumerate() {
        if idx != primary_idx {
            let algorithm = u32::try_from(*alg)
                .map_err(|_| CoreError::InvalidInput("task algorithm out of u32 range".into()))?;
            extra_tasks.push(TaskEntry {
                algorithm,
                output_hex: hex::encode(out),
            });
        }
    }

    Ok(ExtractedTasks {
        challenge_seed,
        challenge_version,
        seed_flag,
        nonce,
        timestamp,
        extra_tasks,
    })
}
