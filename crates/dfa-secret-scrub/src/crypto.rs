//! Pure-Rust FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256 primitives with
//! best-effort memory zeroization (`fill(0)` + `core::hint::black_box`).

use core::fmt;
use core::hint::black_box;

use crate::redact::{RedactionError, MAX_HMAC_KEY_BYTES, MIN_HMAC_KEY_BYTES};

const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[inline]
pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    black_box(buf);
}

#[inline]
fn zeroize_u32s(buf: &mut [u32]) {
    buf.fill(0);
    black_box(buf);
}

/// Non-clonable HMAC key wrapper performing best-effort zeroization on drop.
pub struct ZeroizingKey(Vec<u8>);

impl ZeroizingKey {
    /// Validates key length (`16..=1024` bytes) and wraps the key bytes.
    /// Invalid key buffers are best-effort zeroized before returning an error.
    pub fn new(mut key: Vec<u8>) -> Result<Self, RedactionError> {
        let len = key.len();
        if !(MIN_HMAC_KEY_BYTES..=MAX_HMAC_KEY_BYTES).contains(&len) {
            zeroize_bytes(&mut key);
            return Err(RedactionError::InvalidKeyLength {
                len,
                min: MIN_HMAC_KEY_BYTES,
                max: MAX_HMAC_KEY_BYTES,
            });
        }
        Ok(Self(key))
    }

    /// Length of the wrapped key in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the key is empty (never true for valid keys).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ZeroizingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingKey([REDACTED])")
    }
}

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Incremental FIPS 180-4 SHA-256 hasher with best-effort zeroization on drop.
pub(crate) struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Sha256 {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            state: SHA256_H0,
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    #[inline]
    pub(crate) fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.block_len > 0 {
            let need = 64 - self.block_len;
            let take = need.min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let blk = self.block;
                compress(&mut self.state, &blk);
                self.block_len = 0;
            }
        }

        let mut chunks = data.chunks_exact(64);
        for chunk in &mut chunks {
            let blk: &[u8; 64] = chunk.try_into().expect("64-byte chunk");
            compress(&mut self.state, blk);
        }

        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.block[..rem.len()].copy_from_slice(rem);
            self.block_len = rem.len();
        }
    }

    pub(crate) fn finalize(mut self) -> [u8; 32] {
        let bit_len = (u128::from(self.total_len) * 8) as u64;
        self.block[self.block_len] = 0x80;
        self.block_len += 1;

        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let blk = self.block;
            compress(&mut self.state, &blk);
            self.block_len = 0;
        }

        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.block;
        compress(&mut self.state, &blk);

        let mut out = [0u8; 32];
        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        zeroize_u32s(&mut self.state);
        zeroize_bytes(&mut self.block);
        self.block_len = 0;
        self.total_len = 0;
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, slot) in w.iter_mut().enumerate().take(16) {
        let off = i * 4;
        *slot = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);

    zeroize_u32s(&mut w);
}

/// Incremental RFC 2104 HMAC-SHA256 state (`O(1)` memory, best-effort zeroized on drop).
pub(crate) struct HmacSha256State {
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256State {
    pub(crate) fn new(key: &[u8]) -> Self {
        let mut key_block = [0u8; 64];
        if key.len() > 64 {
            let mut hashed = Sha256::digest(key);
            key_block[..32].copy_from_slice(&hashed);
            zeroize_bytes(&mut hashed);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }

        let mut inner = Sha256::new();
        inner.update(&ipad);
        let mut outer = Sha256::new();
        outer.update(&opad);

        zeroize_bytes(&mut key_block);
        zeroize_bytes(&mut ipad);
        zeroize_bytes(&mut opad);

        Self { inner, outer }
    }

    #[inline]
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub(crate) fn finalize(self) -> [u8; 32] {
        let Self { inner, mut outer } = self;
        let mut inner_digest = inner.finalize();
        outer.update(&inner_digest);
        zeroize_bytes(&mut inner_digest);
        outer.finalize()
    }
}

/// One-shot RFC 2104 HMAC-SHA256 helper.
#[inline]
pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut state = HmacSha256State::new(key);
    state.update(msg);
    state.finalize()
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Formats the first `hex_chars` lowercase hex nibbles (`<= 64`) of `digest`
/// into stack buffer `buf` with zero heap allocation.
#[inline]
pub(crate) fn format_hex_prefix<'a>(
    digest: &[u8; 32],
    hex_chars: usize,
    buf: &'a mut [u8; 64],
) -> &'a [u8] {
    let count = hex_chars.min(64);
    for (i, slot) in buf.iter_mut().take(count).enumerate() {
        let byte = digest[i / 2];
        let nibble = if i & 1 == 0 { byte >> 4 } else { byte & 0x0F };
        *slot = HEX_LOWER[usize::from(nibble)];
    }
    &buf[..count]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_chunked(data: &[u8], chunk_size: usize) -> [u8; 32] {
        let mut h = Sha256::new();
        for c in data.chunks(chunk_size) {
            h.update(c);
        }
        h.finalize()
    }

    fn hmac_chunked(k: &[u8], data: &[u8], chunk_size: usize) -> [u8; 32] {
        let mut h = HmacSha256State::new(k);
        for c in data.chunks(chunk_size) {
            h.update(c);
        }
        h.finalize()
    }

    #[test]
    fn fips_180_4_sha256_kats_oneshot_and_incremental() {
        let exp_empty: [u8; 32] = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        assert_eq!(Sha256::digest(b""), exp_empty);

        let exp_abc: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(Sha256::digest(b"abc"), exp_abc);
        assert_eq!(sha256_chunked(b"abc", 1), exp_abc);

        let msg_448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let exp_448: [u8; 32] = [
            0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e,
            0x60, 0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4,
            0x19, 0xdb, 0x06, 0xc1,
        ];
        assert_eq!(Sha256::digest(msg_448), exp_448);
        assert_eq!(sha256_chunked(msg_448, 1), exp_448);
        assert_eq!(sha256_chunked(msg_448, 7), exp_448);

        let million_a = vec![b'a'; 1_000_000];
        let exp_1m: [u8; 32] = [
            0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92, 0x81, 0xa1, 0xc7, 0xe2, 0x84, 0xd7,
            0x3e, 0x67, 0xf1, 0x80, 0x9a, 0x48, 0xa4, 0x97, 0x20, 0x0e, 0x04, 0x6d, 0x39, 0xcc,
            0xc7, 0x11, 0x2c, 0xd0,
        ];
        assert_eq!(Sha256::digest(&million_a), exp_1m);
        assert_eq!(sha256_chunked(&million_a, 1021), exp_1m);
    }

    #[test]
    fn rfc_4231_hmac_sha256_kats_oneshot_and_incremental() {
        // Test Case 1
        let k1 = [0x0bu8; 20];
        let d1 = b"Hi There";
        let exp1: [u8; 32] = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ];
        assert_eq!(hmac_sha256(&k1, d1), exp1);
        assert_eq!(hmac_chunked(&k1, d1, 1), exp1);

        // Test Case 2
        let k2 = b"Jefe";
        let d2 = b"what do ya want for nothing?";
        let exp2: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(hmac_sha256(k2, d2), exp2);
        assert_eq!(hmac_chunked(k2, d2, 1), exp2);
        assert_eq!(hmac_chunked(k2, d2, 5), exp2);

        // Test Case 3
        let k3 = [0xaau8; 20];
        let d3 = [0xddu8; 50];
        let exp3: [u8; 32] = [
            0x77, 0x3e, 0xa9, 0x1e, 0x36, 0x80, 0x0e, 0x46, 0x85, 0x4d, 0xb8, 0xeb, 0xd0, 0x91,
            0x81, 0xa7, 0x29, 0x59, 0x09, 0x8b, 0x3e, 0xf8, 0xc1, 0x22, 0xd9, 0x63, 0x55, 0x14,
            0xce, 0xd5, 0x65, 0xfe,
        ];
        assert_eq!(hmac_sha256(&k3, &d3), exp3);
        assert_eq!(hmac_chunked(&k3, &d3, 1), exp3);

        // Test Case 4
        let k4: [u8; 25] = core::array::from_fn(|i| (i + 1) as u8);
        let d4 = [0xcdu8; 50];
        let exp4: [u8; 32] = [
            0x82, 0x55, 0x8a, 0x38, 0x9a, 0x44, 0x3c, 0x0e, 0xa4, 0xcc, 0x81, 0x98, 0x99, 0xf2,
            0x08, 0x3a, 0x85, 0xf0, 0xfa, 0xa3, 0xe5, 0x78, 0xf8, 0x07, 0x7a, 0x2e, 0x3f, 0xf4,
            0x67, 0x29, 0x66, 0x5b,
        ];
        assert_eq!(hmac_sha256(&k4, &d4), exp4);
        assert_eq!(hmac_chunked(&k4, &d4, 1), exp4);

        // Test Case 6 (key > 64 bytes -> hash key first)
        let k6 = [0xaau8; 131];
        let d6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let exp6: [u8; 32] = [
            0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5,
            0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f,
            0x0e, 0xe3, 0x7f, 0x54,
        ];
        assert_eq!(hmac_sha256(&k6, d6), exp6);
        assert_eq!(hmac_chunked(&k6, d6, 3), exp6);
    }

    #[test]
    fn format_hex_prefix_handles_odd_and_full_lengths() {
        let digest: [u8; 32] = core::array::from_fn(|i| ((i * 17 + 3) & 0xFF) as u8);
        let mut buf = [0u8; 64];
        let s16 = format_hex_prefix(&digest, 16, &mut buf);
        assert_eq!(s16, b"031425364758697a");
        let s17 = format_hex_prefix(&digest, 17, &mut buf);
        assert_eq!(s17, b"031425364758697a8");
        let s64 = format_hex_prefix(&digest, 64, &mut buf);
        assert_eq!(s64.len(), 64);
    }
}
