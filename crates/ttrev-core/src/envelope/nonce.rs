//! 48.x structured 32-bit envelope nonce validation and generation.

use rand::Rng;

use crate::error::{CoreError, CoreResult};

pub const DEFAULT_MID_MASK: u8 = 0x6E;
pub const DEFAULT_TAIL_MASK: u8 = 0x84;

pub fn check_nonce_ticket(raw: u32, mid_mask: u8, tail_mask: u8) -> bool {
    let [b0, b1, b2, b3] = raw.to_be_bytes();
    ((b0 ^ b1) & 1) == 1
        && (b2 & 1) == 1
        && ((b1 ^ b2) & 0xfe) == (mid_mask & 0xfe)
        && ((b0 ^ b3) & 0xfe) == (tail_mask & 0xfe)
}

pub fn make_nonce_ticket(
    lead: Option<u8>,
    delta: Option<u8>,
    tail_bit: u8,
    mid_mask: u8,
    tail_mask: u8,
) -> CoreResult<u32> {
    let mut rng = rand::thread_rng();
    let b0 = lead.unwrap_or_else(|| rng.gen());
    let k = match delta {
        Some(v) if v & 1 == 0 => {
            return Err(CoreError::InvalidInput(format!(
                "nonce delta must be odd, got 0x{v:02x}"
            )));
        }
        Some(v) => v,
        None => rng.gen::<u8>() | 1,
    };
    let b1 = b0 ^ k;
    let b2 = (b1 ^ mid_mask) | 1;
    let b3 = ((b0 ^ tail_mask) & 0xfe) | (tail_bit & 1);
    Ok(u32::from_be_bytes([b0, b1, b2, b3]))
}

pub fn random_valid_nonce(mid_mask: u8, tail_mask: u8) -> u32 {
    make_nonce_ticket(None, None, 0, mid_mask, tail_mask).expect("random odd delta is valid") >> 1
}
