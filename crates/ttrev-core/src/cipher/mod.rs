pub mod padding;
pub mod simon;
pub mod sm3;
pub mod xor_hex;

use aes::cipher::{BlockEncrypt, KeyInit};
use cbc::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use md5::{Digest, Md5};

use crate::error::{CoreError, CoreResult};

pub fn md5_raw(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}

pub fn md5_lower(data: &[u8]) -> String {
    hex::encode(md5_raw(data))
}

pub fn cbc_encrypt_blocks(data: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> CoreResult<Vec<u8>> {
    if data.len() % 16 != 0 {
        return Err(CoreError::InvalidInput(
            "CBC input must be 16-byte aligned".into(),
        ));
    }
    Ok(cbc::Encryptor::<aes::Aes128>::new(key.into(), iv.into())
        .encrypt_padded_vec_mut::<NoPadding>(data))
}

pub fn cbc_decrypt_blocks(data: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> CoreResult<Vec<u8>> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err(CoreError::InvalidInput(
            "CBC ciphertext must be non-empty and 16-byte aligned".into(),
        ));
    }
    cbc::Decryptor::<aes::Aes128>::new(key.into(), iv.into())
        .decrypt_padded_vec_mut::<NoPadding>(data)
        .map_err(|_| CoreError::BadPadding)
}

pub fn ofb_tail_u32(data: &[u8], ascii_key_iv: &[u8; 32]) -> u32 {
    let key: &[u8; 16] = ascii_key_iv[..16].try_into().expect("16");
    let mut counter: [u8; 16] = ascii_key_iv[16..32].try_into().expect("16");
    let cipher = aes::Aes128::new(key.into());
    let padded = padding::pkcs7_pad(data, 16);
    let mut out = [0u8; 16];
    for chunk in padded.chunks_exact(16) {
        cipher.encrypt_block((&mut counter).into());
        for i in 0..16 {
            out[i] = chunk[i] ^ counter[i];
        }
    }
    u32::from_le_bytes(out[12..16].try_into().expect("4"))
}
