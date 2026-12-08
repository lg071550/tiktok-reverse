//! SM3 cryptographic digest (GB/T 32905-2016).

const INIT: [u32; 8] = [
    0x7380_166f,
    0x4914_b2b9,
    0x1724_42d7,
    0xda8a_0600,
    0xa96f_30bc,
    0x1631_38aa,
    0xe38d_ee4d,
    0xb0fb_0e4e,
];

#[inline]
fn perm0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

#[inline]
fn perm1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

pub fn digest(input: &[u8]) -> [u8; 32] {
    let bits = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());

    let mut v = INIT;
    for blk in msg.chunks_exact(64) {
        let mut w = [0u32; 68];
        for (i, dst) in w.iter_mut().take(16).enumerate() {
            *dst = u32::from_be_bytes(blk[i * 4..i * 4 + 4].try_into().expect("4"));
        }
        for j in 16..68 {
            w[j] = perm1(w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15))
                ^ w[j - 13].rotate_left(7)
                ^ w[j - 6];
        }
        let mut wp = [0u32; 64];
        for j in 0..64 {
            wp[j] = w[j] ^ w[j + 4];
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = v;
        for j in 0..64 {
            let t: u32 = if j < 16 { 0x79cc_4519 } else { 0x7a87_9d8a };
            let s1 = a
                .rotate_left(12)
                .wrapping_add(e)
                .wrapping_add(t.rotate_left(j as u32))
                .rotate_left(7);
            let s2 = s1 ^ a.rotate_left(12);
            let (ff, gg) = if j < 16 {
                (a ^ b ^ c, e ^ f ^ g)
            } else {
                ((a & b) | (a & c) | (b & c), (e & f) | ((!e) & g))
            };
            let t1 = ff.wrapping_add(d).wrapping_add(s2).wrapping_add(wp[j]);
            let t2 = gg.wrapping_add(h).wrapping_add(s1).wrapping_add(w[j]);
            d = c;
            c = b.rotate_left(9);
            b = a;
            a = t1;
            h = g;
            g = f.rotate_left(19);
            f = e;
            e = perm0(t2);
        }
        for (slot, delta) in v.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot ^= delta;
        }
    }

    let mut out = [0u8; 32];
    for (i, word) in v.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
