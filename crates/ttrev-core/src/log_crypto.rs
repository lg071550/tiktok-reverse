//! Device log payload encryption (`tt-data=a`, AES-128-CBC + SHA-512 + gzip).

use std::io::{Read, Write};

use flate2::{read::GzDecoder, write::GzEncoder, Compression, GzBuilder};
use sha2::{Digest, Sha512};

use crate::{
    cipher::{cbc_decrypt_blocks, cbc_encrypt_blocks, padding},
    error::{CoreError, CoreResult},
};

pub const FRAME_MAGIC: [u8; 6] = [0x74, 0x63, 0x05, 0x10, 0x00, 0x00];
pub const SEED_LEN: usize = 32;

const DERIVATION_SALT: [u8; 64] = [
    0x4d, 0xd4, 0xc2, 0xe6, 0xb8, 0x31, 0x62, 0x09, 0x0e, 0x52, 0xb3, 0xc7, 0xa6, 0x73, 0x3b, 0xa4,
    0x1c, 0xb2, 0x46, 0x2b, 0x82, 0x9a, 0xb5, 0x8a, 0x19, 0x6b, 0x39, 0xdb, 0x57, 0x17, 0x75, 0x24,
    0xf4, 0x9b, 0xaf, 0x7f, 0x08, 0xe8, 0xd6, 0x8d, 0x26, 0xa7, 0x2e, 0x37, 0xc1, 0xa9, 0x5a, 0x2f,
    0x1f, 0x05, 0xa5, 0x18, 0x92, 0xae, 0xf2, 0x94, 0x97, 0x32, 0xb6, 0x2a, 0x38, 0xaa, 0xdd, 0x58,
];

fn expand_seed(seed: &[u8; SEED_LEN]) -> [u8; 64] {
    let mut buf = [0u8; 128];
    buf[..64].copy_from_slice(&Sha512::digest(seed));
    buf[64..].copy_from_slice(&DERIVATION_SALT);
    Sha512::digest(buf).into()
}

pub fn seal_log_with_seed(data: &[u8], seed: &[u8; SEED_LEN]) -> CoreResult<Vec<u8>> {
    if data.is_empty() {
        return Err(CoreError::InvalidInput(
            "log payload must not be empty".into(),
        ));
    }
    let key_iv = expand_seed(seed);
    let mut framed = Vec::with_capacity(64 + data.len());
    framed.extend_from_slice(&Sha512::digest(data));
    framed.extend_from_slice(data);
    let padded = padding::pkcs7_pad(&framed, 16);

    let key: &[u8; 16] = key_iv[..16].try_into().expect("16");
    let iv: &[u8; 16] = key_iv[16..32].try_into().expect("16");
    let ct = cbc_encrypt_blocks(&padded, key, iv)?;

    let mut out = Vec::with_capacity(FRAME_MAGIC.len() + SEED_LEN + ct.len());
    out.extend_from_slice(&FRAME_MAGIC);
    out.extend_from_slice(seed);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn seal_log(data: &[u8]) -> CoreResult<Vec<u8>> {
    seal_log_with_seed(data, &rand::random::<[u8; SEED_LEN]>())
}

pub fn open_log(frame: &[u8]) -> CoreResult<Vec<u8>> {
    if frame.len() < FRAME_MAGIC.len() + SEED_LEN + 16 || !frame.starts_with(&FRAME_MAGIC) {
        return Err(CoreError::InvalidInput("invalid log crypto frame".into()));
    }
    let seed: &[u8; SEED_LEN] = frame[FRAME_MAGIC.len()..FRAME_MAGIC.len() + SEED_LEN]
        .try_into()
        .expect("32");
    let ct = &frame[FRAME_MAGIC.len() + SEED_LEN..];
    if ct.len() % 16 != 0 {
        return Err(CoreError::InvalidInput(
            "log ciphertext not block-aligned".into(),
        ));
    }
    let key_iv = expand_seed(seed);
    let dec = cbc_decrypt_blocks(
        ct,
        key_iv[..16].try_into().expect("16"),
        key_iv[16..32].try_into().expect("16"),
    )?;
    let plain = padding::pkcs7_unpad(&dec, 16)?;
    if plain.len() < 64 {
        return Err(CoreError::InvalidInput(
            "log plaintext shorter than digest".into(),
        ));
    }
    let body = &plain[64..];
    if plain[..64] != Sha512::digest(body)[..] {
        return Err(CoreError::Cipher("log payload SHA-512 mismatch".into()));
    }
    Ok(body.to_vec())
}

pub fn seal_log_gzip_with_seed(data: &[u8], seed: &[u8; SEED_LEN]) -> CoreResult<Vec<u8>> {
    let mut gz: GzEncoder<Vec<u8>> = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::default());
    gz.write_all(data)
        .map_err(|e| CoreError::InvalidInput(format!("gzip compress failed: {e}")))?;
    let compressed = gz
        .finish()
        .map_err(|e| CoreError::InvalidInput(format!("gzip finish failed: {e}")))?;
    seal_log_with_seed(&compressed, seed)
}

pub fn seal_log_gzip(data: &[u8]) -> CoreResult<Vec<u8>> {
    seal_log_gzip_with_seed(data, &rand::random::<[u8; SEED_LEN]>())
}

pub fn open_log_gzip(frame: &[u8]) -> CoreResult<Vec<u8>> {
    let compressed = open_log(frame)?;
    let mut dec = GzDecoder::new(compressed.as_slice());
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| CoreError::InvalidInput(format!("gzip decompress failed: {e}")))?;
    Ok(out)
}
