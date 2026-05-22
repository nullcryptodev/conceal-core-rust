//! Pure Rust implementation of Cryptonight Conceal (CCX) Proof-of-Work algorithm.
//!
//! Translated directly from the Conceal Network C++ reference implementation.
//! This variant uses FP32 floating-point operations in the inner loop,
//! differentiating it from standard Cryptonight variants.
//!
//! Activation height: 195,765
use std::alloc::{alloc, Layout};

// ─── Keccak-f[1600] permutation (self-contained, no external dep needed) ─────

/// Keccak-f[1600] round constants
const KECCAK_ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
    0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

/// Rotation offsets for each lane
const KECCAK_ROTATION: [u32; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

/// Keccak-f[1600] permutation on a 25-element u64 state.
/// This operates on `state` in-place.
const KECCAKF_ROTC: [u32; 24] = [
    1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14, 
    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44
];

const KECCAKF_PILN: [usize; 24] = [
    10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4, 
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1
];

const KECCAKF_RNDC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
    0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 
    0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008
];

fn keccakf_1600(st: &mut [u64; 25]) {
    let mut bc = [0u64; 5];
    let mut t;
    
    for round in 0..24 {
        // Theta
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }

        // Rho Pi
        t = st[1];
        for i in 0..24 {
            let j = KECCAKF_PILN[i];
            bc[0] = st[j];
            st[j] = t.rotate_left(KECCAKF_ROTC[i]);
            t = bc[0];
        }

        // Chi
        for j in (0..25).step_by(5) {
            for i in 0..5 {
                bc[i] = st[j + i];
            }
            for i in 0..5 {
                st[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }

        // Iota
        st[0] ^= KECCAKF_RNDC[round];
    }
}

/// Run Keccak-f[1600] on a 200-byte buffer (absorb, permute, squeeze).
/// The 200-byte state is interpreted as 25 little-endian u64 values.
fn keccak_permute_200(state: &mut [u8; 200]) {
    let mut lanes = [0u64; 25];
    for i in 0..25 {
        let offset = i * 8;
        lanes[i] = u64::from_le_bytes(state[offset..offset + 8].try_into().unwrap());
    }
    keccakf_1600(&mut lanes);
    for i in 0..25 {
        let bytes = lanes[i].to_le_bytes();
        state[i * 8..(i + 1) * 8].copy_from_slice(&bytes);
    }
}

fn keccak_sponge(input: &[u8], output: &mut [u8; 200], mdlen: usize) {
    // When mdlen equals the state size (200), use HASH_DATA_AREA (136)
    let rsiz = if mdlen == 200 { 136 } else { 200 - 2 * mdlen };
    let rsizw = rsiz / 8;
    
    let mut st = [0u64; 25];
    let mut in_ptr = input;
    let mut inlen = input.len();
    
    // Absorb full blocks
    while inlen >= rsiz {
        for i in 0..rsizw {
            st[i] ^= u64::from_le_bytes(in_ptr[i*8..(i+1)*8].try_into().unwrap());
        }
        keccakf_1600(&mut st);
        inlen -= rsiz;
        in_ptr = &in_ptr[rsiz..];
    }
    
    // Last block with padding
    let mut temp = [0u8; 200];
    temp[..inlen].copy_from_slice(in_ptr);
    temp[inlen] = 1;
    // Zero padding is already there
    temp[rsiz - 1] |= 0x80;
    
    for i in 0..rsizw {
        st[i] ^= u64::from_le_bytes(temp[i*8..(i+1)*8].try_into().unwrap());
    }
    
    keccakf_1600(&mut st);
    
    // Squeeze
    for i in 0..mdlen {
        output[i] = (st[i / 8] >> ((i % 8) * 8)) as u8;
    }
}

// ─── Constants ───────────────────────────────────────────────────────────────

/// Scratchpad size: 2 MB
pub const MEMORY: usize = 2 * 1024 * 1024;

/// Mask applied to the index when accessing scratchpad
const MASK: u32 = 0x1FFFF0;

/// Number of iterations for the Conceal variant (262,144)
const ITER: u32 = 0x40000;

/// Fork height for Conceal Cryptonight variant
pub const CONCEAL_FORK_HEIGHT: u64 = 195_765;

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

// ─── Context ─────────────────────────────────────────────────────────────────

/// Scratchpad context for Cryptonight hashing.
///
/// Contains a 2MB page-aligned scratchpad and a 200-byte hash state.
/// Reuse this across multiple hash operations within the same thread.
pub struct CnContext {
    /// 2MB scratchpad, page-aligned (matches `_mm_malloc` alignment)
    pub long_state: Vec<u8>,
    /// 200-byte hash state for Keccak permutation
    pub hash_state: [u8; 200],
}

impl CnContext {
    /// Create a new context with a properly aligned 2MB scratchpad.
    pub fn new() -> Self {
        let layout = Layout::from_size_align(MEMORY, 2097152)
            .expect("Failed to create layout for Cryptonight scratchpad");

        let long_state = unsafe {
            let ptr = alloc(layout);
            if ptr.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            Vec::from_raw_parts(ptr, MEMORY, MEMORY)
        };

        Self {
            long_state,
            hash_state: [0u8; 200],
        }
    }
}

impl Default for CnContext {
    fn default() -> Self {
        Self::new()
    }
}

// AES lookup tables (same as C++ saes_table)
const SAES_TABLE: [[u32; 256]; 4] = {
    let mut table = [[0u32; 256]; 4];
    let mut i = 0;
    while i < 256 {
        let p = SBOX[i] as u32;
        let f2 = ((p << 1) ^ (((p >> 7) & 1) * 0x1b));
        let f3 = f2 ^ p;
        table[0][i] = f2 | (p << 8) | (p << 16) | (f3 << 24);
        table[1][i] = f3 | (f2 << 8) | (p << 16) | (p << 24);
        table[2][i] = p | (f3 << 8) | (f2 << 16) | (p << 24);
        table[3][i] = p | (p << 8) | (f3 << 16) | (f2 << 24);
        i += 1;
    }
    table
};

#[inline]
fn aes_round(block: &mut [u8; 16], key: &[u8; 16]) {
    let x0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
    let x1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
    let x2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]);
    let x3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);
    
    let k0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
    let k1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
    let k2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
    let k3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);

    let r0 = SAES_TABLE[0][(x0 & 0xff) as usize]
        ^ SAES_TABLE[1][((x1 >> 8) & 0xff) as usize]
        ^ SAES_TABLE[2][((x2 >> 16) & 0xff) as usize]
        ^ SAES_TABLE[3][(x3 >> 24) as usize]
        ^ k0;
    let r1 = SAES_TABLE[0][(x1 & 0xff) as usize]
        ^ SAES_TABLE[1][((x2 >> 8) & 0xff) as usize]
        ^ SAES_TABLE[2][((x3 >> 16) & 0xff) as usize]
        ^ SAES_TABLE[3][(x0 >> 24) as usize]
        ^ k1;
    let r2 = SAES_TABLE[0][(x2 & 0xff) as usize]
        ^ SAES_TABLE[1][((x3 >> 8) & 0xff) as usize]
        ^ SAES_TABLE[2][((x0 >> 16) & 0xff) as usize]
        ^ SAES_TABLE[3][(x1 >> 24) as usize]
        ^ k2;
    let r3 = SAES_TABLE[0][(x3 & 0xff) as usize]
        ^ SAES_TABLE[1][((x0 >> 8) & 0xff) as usize]
        ^ SAES_TABLE[2][((x1 >> 16) & 0xff) as usize]
        ^ SAES_TABLE[3][(x2 >> 24) as usize]
        ^ k3;

    block[0..4].copy_from_slice(&r0.to_le_bytes());
    block[4..8].copy_from_slice(&r1.to_le_bytes());
    block[8..12].copy_from_slice(&r2.to_le_bytes());
    block[12..16].copy_from_slice(&r3.to_le_bytes());
}

/// `sl_xor`: Shift-and-XOR across 4 x 32-bit lanes.
/// Implements: sl_xor(a1 a2 a3 a4) = a1 (a2^a1) (a3^a2^a1) (a4^a3^a2^a1)
fn sl_xor(tmp: &mut [u8; 16]) {
    // Interpret as 4 little-endian u32
    let mut x0 = u32::from_le_bytes([tmp[0], tmp[1], tmp[2], tmp[3]]);
    let mut x1 = u32::from_le_bytes([tmp[4], tmp[5], tmp[6], tmp[7]]);
    let mut x2 = u32::from_le_bytes([tmp[8], tmp[9], tmp[10], tmp[11]]);
    let mut x3 = u32::from_le_bytes([tmp[12], tmp[13], tmp[14], tmp[15]]);
    x1 ^= x0;
    x2 ^= x1;
    x3 ^= x2;
    tmp[0..4].copy_from_slice(&x0.to_le_bytes());
    tmp[4..8].copy_from_slice(&x1.to_le_bytes());
    tmp[8..12].copy_from_slice(&x2.to_le_bytes());
    tmp[12..16].copy_from_slice(&x3.to_le_bytes());
}

/// Generate 10 AES round keys from a 32-byte memory block.
fn aes_genkey(memory: &[u8; 32], keys: &mut [[u8; 16]; 10]) {
    fn subword(word: [u8; 4]) -> [u8; 4] {
        [SBOX[word[0] as usize], SBOX[word[1] as usize], SBOX[word[2] as usize], SBOX[word[3] as usize]]
    }
    fn rotword(word: [u8; 4]) -> [u8; 4] {
        [word[1], word[2], word[3], word[0]]
    }
    fn aeskeygenassist(x: &[u8; 16], rcon: u8) -> [u8; 16] {
        let high = [x[12], x[13], x[14], x[15]];
        let rotated = rotword(high);
        let substituted = subword(rotated);
        let mut result = [0u8; 16];
        result[12] = substituted[0] ^ rcon;
        result[13] = substituted[1];
        result[14] = substituted[2];
        result[15] = substituted[3];
        result
    }
    fn shuffle_epi32(x: &[u8; 16], imm8: u8) -> [u8; 16] {
        let selector = imm8 as usize;
        let indices = [selector & 3, (selector>>2)&3, (selector>>4)&3, (selector>>6)&3];
        let mut result = [0u8; 16];
        for i in 0..4 {
            result[i*4..(i+1)*4].copy_from_slice(&x[indices[i]*4..indices[i]*4+4]);
        }
        result
    }

    keys[0].copy_from_slice(&memory[0..16]);
    keys[1].copy_from_slice(&memory[16..32]);
    let mut xout0 = keys[0];
    let mut xout2 = keys[1];

    // aes_genkey_sub<0x01>
    let mut xout1 = aeskeygenassist(&xout2, 0x01);
    xout1 = shuffle_epi32(&xout1, 0xFF);
    sl_xor(&mut xout0);
    for i in 0..16 { xout0[i] ^= xout1[i]; }
    xout1 = aeskeygenassist(&xout0, 0x00);
    xout1 = shuffle_epi32(&xout1, 0xAA);
    sl_xor(&mut xout2);
    for i in 0..16 { xout2[i] ^= xout1[i]; }
    keys[2] = xout0;
    keys[3] = xout2;

    // aes_genkey_sub<0x02>
    xout1 = aeskeygenassist(&xout2, 0x02);
    xout1 = shuffle_epi32(&xout1, 0xFF);
    sl_xor(&mut xout0);
    for i in 0..16 { xout0[i] ^= xout1[i]; }
    xout1 = aeskeygenassist(&xout0, 0x00);
    xout1 = shuffle_epi32(&xout1, 0xAA);
    sl_xor(&mut xout2);
    for i in 0..16 { xout2[i] ^= xout1[i]; }
    keys[4] = xout0;
    keys[5] = xout2;

    // aes_genkey_sub<0x04>
    xout1 = aeskeygenassist(&xout2, 0x04);
    xout1 = shuffle_epi32(&xout1, 0xFF);
    sl_xor(&mut xout0);
    for i in 0..16 { xout0[i] ^= xout1[i]; }
    xout1 = aeskeygenassist(&xout0, 0x00);
    xout1 = shuffle_epi32(&xout1, 0xAA);
    sl_xor(&mut xout2);
    for i in 0..16 { xout2[i] ^= xout1[i]; }
    keys[6] = xout0;
    keys[7] = xout2;

    // aes_genkey_sub<0x08>
    xout1 = aeskeygenassist(&xout2, 0x08);
    xout1 = shuffle_epi32(&xout1, 0xFF);
    sl_xor(&mut xout0);
    for i in 0..16 { xout0[i] ^= xout1[i]; }
    xout1 = aeskeygenassist(&xout0, 0x00);
    xout1 = shuffle_epi32(&xout1, 0xAA);
    sl_xor(&mut xout2);
    for i in 0..16 { xout2[i] ^= xout1[i]; }
    keys[8] = xout0;
    keys[9] = xout2;
}

// ─── Scratchpad Explode / Implode ────────────────────────────────────────────

fn cn_explode_scratchpad(input: &[u8; 200], output: &mut [u8]) {
    let mut keys = [[0u8; 16]; 10];
    aes_genkey(input[0..32].try_into().unwrap(), &mut keys);

    let mut x = [[0u8; 16]; 8];
    for i in 0..8 {
        x[i].copy_from_slice(&input[64 + i * 16..64 + (i + 1) * 16]);
    }

    let blocks = MEMORY / 16;
    for i in (0..blocks).step_by(8) {
        for k in 0..10 {
            for xi in x.iter_mut() {
                aes_round(xi, &keys[k]);
            }
        }
        for j in 0..8 {
            let offset = (i + j) * 16;
            if offset + 16 <= output.len() {
                output[offset..offset + 16].copy_from_slice(&x[j]);
            }
        }
    }
}

fn cn_implode_scratchpad(input: &[u8], output: &mut [u8; 200]) {
    let mut keys = [[0u8; 16]; 10];
    aes_genkey((&output[32..64]).try_into().unwrap(), &mut keys);

    let mut x = [[0u8; 16]; 8];
    for i in 0..8 {
        x[i].copy_from_slice(&output[64 + i * 16..64 + (i + 1) * 16]);
    }

    let blocks = MEMORY / 16;
    for i in (0..blocks).step_by(8) {
        for j in 0..8 {
            let offset = (i + j) * 16;
            for b in 0..16 {
                x[j][b] ^= input[offset + b];
            }
        }
        for k in 0..10 {
            for xi in x.iter_mut() {
                aes_round(xi, &keys[k]);
            }
        }
    }

    for i in 0..8 {
        output[64 + i * 16..64 + (i + 1) * 16].copy_from_slice(&x[i]);
    }
}

// ─── Main Hash Function ─────────────────────────────────────────────────────

/// Compute the Cryptonight Conceal hash.
///
/// # Arguments
/// * `ctx` - Scratchpad context (reuse for multiple hashes)
/// * `input` - Data to hash (typically the serialized block header)
/// * `output` - 32-byte output hash
pub fn cryptonight_conceal_hash(
    ctx: &mut CnContext,
    input: &[u8],
    output: &mut [u8; 32],
) {
    // ── Step 1: Keccak ──────────────────────────────────────────────────────
    
    let copy_len = input.len().min(200);
    ctx.hash_state[..copy_len].copy_from_slice(&input[..copy_len]);
    // Zero-pad the rest if input was shorter
    if copy_len < 200 {
        ctx.hash_state[copy_len..].fill(0);
    }
    keccak_sponge(input, &mut ctx.hash_state, 200);

    // ── Step 2: Expand scratchpad ───────────────────────────────────────────
    cn_explode_scratchpad(&ctx.hash_state.clone(), &mut ctx.long_state);

    // ── Step 3: Inner loop with Conceal FP32 variant ────────────────────────
    let h = &ctx.hash_state[0..64];
    let h0 = u64::from_le_bytes(h[0..8].try_into().unwrap());
    let h1 = u64::from_le_bytes(h[8..16].try_into().unwrap());
    let h2 = u64::from_le_bytes(h[16..24].try_into().unwrap());
    let h3 = u64::from_le_bytes(h[24..32].try_into().unwrap());
    let h4 = u64::from_le_bytes(h[32..40].try_into().unwrap());
    let h5 = u64::from_le_bytes(h[40..48].try_into().unwrap());
    let h6 = u64::from_le_bytes(h[48..56].try_into().unwrap());
    let h7 = u64::from_le_bytes(h[56..64].try_into().unwrap());

    let mut al0 = h0 ^ h4;
    let mut ah0 = h1 ^ h5;
    let mut bx0 = {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&(h2 ^ h6).to_le_bytes());
        buf[8..16].copy_from_slice(&(h3 ^ h7).to_le_bytes());
        buf
    };

    // Conceal FP32 accumulator — exactly 4 single-precision floats
    let mut conc_var: [f32; 4] = [0.0; 4];
    let mut idx0 = h0 ^ h4;
    let l0 = &mut ctx.long_state;

    for _ in 0..ITER {
        let idx = (idx0 & MASK as u64) as usize;
        let mut cx: [u8; 16] = l0[idx..idx + 16].try_into().unwrap();

                // ── CONCEAL FP32 VARIANT ────────────────────────────────────────────
        // conc_var is 4 separate f32 accumulators (one per SIMD lane).
        // The C++ original:
        //   __m128 r = _mm_cvtepi32_ps(cx);     // cx as float
        //   __m128 c_old = conc_var;
        //   r = _mm_add_ps(r, conc_var);         // r += conc_var
        //   r = _mm_mul_ps(r, _mm_mul_ps(r, r));// r = r^3
        //   r = _mm_and_ps(mask, r);             // mask
        //   r = _mm_or_ps(0x40000000, r);        // or
        //   conc_var = _mm_add_ps(conc_var, r);  // conc_var += r
        //
        //   c_old = _mm_and_ps(mask, c_old);
        //   c_old = _mm_or_ps(0x40000000, c_old);
        //   __m128 nc = _mm_mul_ps(c_old, 536870880.0f);
        //   cx = _mm_xor_si128(cx, _mm_cvttps_epi32(nc));

        let cx_i32: [i32; 4] = [
            i32::from_le_bytes([cx[0], cx[1], cx[2], cx[3]]),
            i32::from_le_bytes([cx[4], cx[5], cx[6], cx[7]]),
            i32::from_le_bytes([cx[8], cx[9], cx[10], cx[11]]),
            i32::from_le_bytes([cx[12], cx[13], cx[14], cx[15]]),
        ];

        // Save c_old BEFORE updating conc_var
        let c_old = conc_var;

        // r = cx_f32 + conc_var, then cube, mask, or, and conc_var += r
        for i in 0..4 {
            let mut r = cx_i32[i] as f32;
            r += conc_var[i];                          // r = cx_f32 + conc_var
            r = r * r * r;                             // r = r^3
            let bits = r.to_bits();
            let masked = (bits & 0x807FFFFF) | 0x40000000;
            r = f32::from_bits(masked);
            conc_var[i] += r;                          // conc_var += r
        }

        // c_old masking and multiply to produce nc, then XOR into cx
        for i in 0..4 {
            let c_bits = c_old[i].to_bits();
            let c_masked = f32::from_bits((c_bits & 0x807FFFFF) | 0x40000000);
            let nc = c_masked * 536870880.0f32;
            let nc_i32 = nc as i32;  // cvttps_epi32 — truncates toward zero
            let bytes = nc_i32.to_le_bytes();
            cx[i * 4..(i + 1) * 4].copy_from_slice(&bytes);
        }
        // ── END CONCEAL FP32 VARIANT ────────────────────────────────────────

        // AES encrypt cx
        let mut key = [0u8; 16];
        key[0..8].copy_from_slice(&al0.to_le_bytes());
        key[8..16].copy_from_slice(&ah0.to_le_bytes());
        aes_round(&mut cx, &key);

        // Store bx0 ^ cx
        let mut stored = [0u8; 16];
        for i in 0..16 {
            stored[i] = bx0[i] ^ cx[i];
        }
        l0[idx..idx + 16].copy_from_slice(&stored);

        // Update idx0 and bx0
        idx0 = u64::from_le_bytes(cx[0..8].try_into().unwrap());
        bx0 = cx;

        // Read next scratchpad entry
        let idx2 = (idx0 & MASK as u64) as usize;
        let cl = u64::from_le_bytes(l0[idx2..idx2 + 8].try_into().unwrap());
        let ch = u64::from_le_bytes(l0[idx2 + 8..idx2 + 16].try_into().unwrap());

        // 128-bit multiply: idx0 * cl
        let product = (idx0 as u128).wrapping_mul(cl as u128);
        let hi = (product >> 64) as u64;
        let lo = product as u64;

        al0 = al0.wrapping_add(hi);
        ah0 = ah0.wrapping_add(lo);

        l0[idx2..idx2 + 8].copy_from_slice(&al0.to_le_bytes());
        l0[idx2 + 8..idx2 + 16].copy_from_slice(&ah0.to_le_bytes());

        ah0 ^= ch;
        al0 ^= cl;
        idx0 = al0;
    }

    // ── Step 4: Implode scratchpad ──────────────────────────────────────────
    cn_implode_scratchpad(&ctx.long_state.clone(), &mut ctx.hash_state);

    // ── Step 5: Final Keccak ────────────────────────────────────────────────
    keccak_permute_200(&mut ctx.hash_state);

    // ── Step 6: Final hash selection ────────────────────────────────────────
    match ctx.hash_state[0] & 3 {
        0 => blake256_hash(&ctx.hash_state, output),
        1 => groestl_hash(&ctx.hash_state, output),
        2 => jh_hash(&ctx.hash_state, output),
        _ => skein_hash(&ctx.hash_state, output),
    }
}

// ============================================================================
// BLAKE-256 (optimized for 200-byte input)
// ============================================================================

const SIGMA: [[usize; 16]; 14] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
];

const CST: [u32; 16] = [
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
    0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89,
    0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C,
    0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917,
];

fn u8to32(p: &[u8]) -> u32 {
    ((p[0] as u32) << 24) | ((p[1] as u32) << 16) | ((p[2] as u32) << 8) | (p[3] as u32)
}

fn u32to8(p: &mut [u8], v: u32) {
    p[0] = (v >> 24) as u8;
    p[1] = (v >> 16) as u8;
    p[2] = (v >> 8) as u8;
    p[3] = v as u8;
}

fn blake256_compress(h: &mut [u32; 8], s: &mut [u32; 4], t: &mut [u32; 2], block: &[u8]) {
    let mut v = [0u32; 16];
    let mut m = [0u32; 16];

    for i in 0..16 {
        m[i] = u8to32(&block[i * 4..]);
    }
    for i in 0..8 {
        v[i] = h[i];
    }
    v[8] = s[0] ^ 0x243F6A88;
    v[9] = s[1] ^ 0x85A308D3;
    v[10] = s[2] ^ 0x13198A2E;
    v[11] = s[3] ^ 0x03707344;
    v[12] = 0xA4093822;
    v[13] = 0x299F31D0;
    v[14] = 0x082EFA98;
    v[15] = 0xEC4E6C89;
    v[12] ^= t[0];
    v[13] ^= t[0];
    v[14] ^= t[1];
    v[15] ^= t[1];

    for i in 0..14 {
        // G(0, 4, 8, 12, 0)
        let a = 0; let b = 4; let c = 8; let d = 12; let e = 0;
        v[a] = v[a].wrapping_add(m[SIGMA[i][e]] ^ CST[SIGMA[i][e + 1]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(m[SIGMA[i][e + 1]] ^ CST[SIGMA[i][e]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);

        // G(1, 5, 9, 13, 2)
        let a = 1; let b = 5; let c = 9; let d = 13; let e = 2;
        v[a] = v[a].wrapping_add(m[SIGMA[i][e]] ^ CST[SIGMA[i][e + 1]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(m[SIGMA[i][e + 1]] ^ CST[SIGMA[i][e]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);

        // G(2, 6, 10, 14, 4)
        let a = 2; let b = 6; let c = 10; let d = 14; let e = 4;
        v[a] = v[a].wrapping_add(m[SIGMA[i][e]] ^ CST[SIGMA[i][e + 1]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(m[SIGMA[i][e + 1]] ^ CST[SIGMA[i][e]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);

        // G(3, 7, 11, 15, 6)
        let a = 3; let b = 7; let c = 11; let d = 15; let e = 6;
        v[a] = v[a].wrapping_add(m[SIGMA[i][e]] ^ CST[SIGMA[i][e + 1]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(m[SIGMA[i][e + 1]] ^ CST[SIGMA[i][e]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);

        // G(3, 4, 9, 14, 14)
        let a = 3; let b = 4; let c = 9; let d = 14; let e = 14;
        v[a] = v[a].wrapping_add(m[SIGMA[i][e]] ^ CST[SIGMA[i][e + 1]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(m[SIGMA[i][e + 1]] ^ CST[SIGMA[i][e]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);

        // G(2, 7, 8, 13, 12)
        let a = 2; let b = 7; let c = 8; let d = 13; let e = 12;
        v[a] = v[a].wrapping_add(m[SIGMA[i][e]] ^ CST[SIGMA[i][e + 1]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(m[SIGMA[i][e + 1]] ^ CST[SIGMA[i][e]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);

        // G(0, 5, 10, 15, 8)
        let a = 0; let b = 5; let c = 10; let d = 15; let e = 8;
        v[a] = v[a].wrapping_add(m[SIGMA[i][e]] ^ CST[SIGMA[i][e + 1]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(m[SIGMA[i][e + 1]] ^ CST[SIGMA[i][e]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);

        // G(1, 6, 11, 12, 10)
        let a = 1; let b = 6; let c = 11; let d = 12; let e = 10;
        v[a] = v[a].wrapping_add(m[SIGMA[i][e]] ^ CST[SIGMA[i][e + 1]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(m[SIGMA[i][e + 1]] ^ CST[SIGMA[i][e]]).wrapping_add(v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }

    for i in 0..16 {
        h[i % 8] ^= v[i];
    }
    for i in 0..8 {
        h[i] ^= s[i % 4];
    }
}

pub fn blake256_hash(state: &[u8; 200], output: &mut [u8; 32]) {
    let mut h: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ];
    let mut s = [0u32; 4];
    let mut t = [0u32; 2];

    t[0] += 512;
    blake256_compress(&mut h, &mut s, &mut t, &state[0..64]);

    t[0] += 512;
    blake256_compress(&mut h, &mut s, &mut t, &state[64..128]);

    t[0] += 512;
    blake256_compress(&mut h, &mut s, &mut t, &state[128..192]);

    let mut buf = [0u8; 64];
    buf[0..8].copy_from_slice(&state[192..200]);
    buf[8] = 0x80;
    buf[55] = 0x01;
    t[0] += 64;
    u32to8(&mut buf[56..], t[1]);
    u32to8(&mut buf[60..], t[0]);
    blake256_compress(&mut h, &mut s, &mut t, &buf);

    for i in 0..8 {
        u32to8(&mut output[i * 4..], h[i]);
    }
}

// ============================================================================
// Groestl (optimized for 200-byte input)
// ============================================================================

const T: [u32; 512] = [
    0xa5f432c6, 0xc6a597f4, 0x84976ff8, 0xf884eb97, 0x99b05eee, 0xee99c7b0, 0x8d8c7af6, 0xf68df78c,
    0xd17e8ff, 0xff0de517, 0xbddc0ad6, 0xd6bdb7dc, 0xb1c816de, 0xdeb1a7c8, 0x54fc6d91, 0x915439fc,
    0x50f09060, 0x6050c0f0, 0x3050702, 0x2030405, 0xa9e02ece, 0xcea987e0, 0x7d87d156, 0x567dac87,
    0x192bcce7, 0xe719d52b, 0x62a613b5, 0xb56271a6, 0xe6317c4d, 0x4de69a31, 0x9ab559ec, 0xec9ac3b5,
    0x45cf408f, 0x8f4505cf, 0x9dbca31f, 0x1f9d3ebc, 0x40c04989, 0x894009c0, 0x879268fa, 0xfa87ef92,
    0x153fd0ef, 0xef15c53f, 0xeb2694b2, 0xb2eb7f26, 0xc940ce8e, 0x8ec90740, 0xb1de6fb, 0xfb0bed1d,
    0xec2f6e41, 0x41ec822f, 0x67a91ab3, 0xb3677da9, 0xfd1c435f, 0x5ffdbe1c, 0xea256045, 0x45ea8a25,
    0xbfdaf923, 0x23bf46da, 0xf7025153, 0x53f7a602, 0x96a145e4, 0xe496d3a1, 0x5bed769b, 0x9b5b2ded,
    0xc25d2875, 0x75c2ea5d, 0x1c24c5e1, 0xe11cd924, 0xaee9d43d, 0x3dae7ae9, 0x6abef24c, 0x4c6a98be,
    0x5aee826c, 0x6c5ad8ee, 0x41c3bd7e, 0x7e41fcc3, 0x206f3f5, 0xf502f106, 0x4fd15283, 0x834f1dd1,
    0x5ce48c68, 0x685cd0e4, 0xf4075651, 0x51f4a207, 0x345c8dd1, 0xd134b95c, 0x818e1f9, 0xf908e918,
    0x93ae4ce2, 0xe293dfae, 0x73953eab, 0xab734d95, 0x53f59762, 0x6253c4f5, 0x3f416b2a, 0x2a3f5441,
    0xc141c08, 0x80c1014, 0x52f66395, 0x955231f6, 0x65afe946, 0x46658caf, 0x5ee27f9d, 0x9d5e21e2,
    0x28784830, 0x30286078, 0xa1f8cf37, 0x37a16ef8, 0xf111b0a, 0xa0f1411, 0xb5c4eb2f, 0x2fb55ec4,
    0x91b150e, 0xe091c1b, 0x365a7e24, 0x2436485a, 0x9bb6ad1b, 0x1b9b36b6, 0x3d4798df, 0xdf3da547,
    0x266aa7cd, 0xcd26816a, 0x69bbf54e, 0x4e699cbb, 0xcd4c337f, 0x7fcdfe4c, 0x9fba50ea, 0xea9fcfba,
    0x1b2d3f12, 0x121b242d, 0x9eb9a41d, 0x1d9e3ab9, 0x749cc458, 0x5874b09c, 0x2e724634, 0x342e6872,
    0x2d774136, 0x362d6c77, 0xb2cd11dc, 0xdcb2a3cd, 0xee299db4, 0xb4ee7329, 0xfb164d5b, 0x5bfbb616,
    0xf601a5a4, 0xa4f65301, 0x4dd7a176, 0x764decd7, 0x61a314b7, 0xb76175a3, 0xce49347d, 0x7dcefa49,
    0x7b8ddf52, 0x527ba48d, 0x3e429fdd, 0xdd3ea142, 0x7193cd5e, 0x5e71bc93, 0x97a2b113, 0x139726a2,
    0xf504a2a6, 0xa6f55704, 0x68b801b9, 0xb96869b8, 0x0, 0x0, 0x2c74b5c1, 0xc12c9974,
    0x60a0e040, 0x406080a0, 0x1f21c2e3, 0xe31fdd21, 0xc8433a79, 0x79c8f243, 0xed2c9ab6, 0xb6ed772c,
    0xbed90dd4, 0xd4beb3d9, 0x46ca478d, 0x8d4601ca, 0xd9701767, 0x67d9ce70, 0x4bddaf72, 0x724be4dd,
    0xde79ed94, 0x94de3379, 0xd467ff98, 0x98d42b67, 0xe82393b0, 0xb0e87b23, 0x4ade5b85, 0x854a11de,
    0x6bbd06bb, 0xbb6b6dbd, 0x2a7ebbc5, 0xc52a917e, 0xe5347b4f, 0x4fe59e34, 0x163ad7ed, 0xed16c13a,
    0xc554d286, 0x86c51754, 0xd762f89a, 0x9ad72f62, 0x55ff9966, 0x6655ccff, 0x94a7b611, 0x119422a7,
    0xcf4ac08a, 0x8acf0f4a, 0x1030d9e9, 0xe910c930, 0x60a0e04, 0x406080a, 0x819866fe, 0xfe81e798,
    0xf00baba0, 0xa0f05b0b, 0x44ccb478, 0x7844f0cc, 0xbad5f025, 0x25ba4ad5, 0xe33e754b, 0x4be3963e,
    0xf30eaca2, 0xa2f35f0e, 0xfe19445d, 0x5dfeba19, 0xc05bdb80, 0x80c01b5b, 0x8a858005, 0x58a0a85,
    0xadecd33f, 0x3fad7eec, 0xbcdffe21, 0x21bc42df, 0x48d8a870, 0x7048e0d8, 0x40cfdf1, 0xf104f90c,
    0xdf7a1963, 0x63dfc67a, 0xc1582f77, 0x77c1ee58, 0x759f30af, 0xaf75459f, 0x63a5e742, 0x426384a5,
    0x30507020, 0x20304050, 0x1a2ecbe5, 0xe51ad12e, 0xe12effd, 0xfd0ee112, 0x6db708bf, 0xbf6d65b7,
    0x4cd45581, 0x814c19d4, 0x143c2418, 0x1814303c, 0x355f7926, 0x26354c5f, 0x2f71b2c3, 0xc32f9d71,
    0xe13886be, 0xbee16738, 0xa2fdc835, 0x35a26afd, 0xcc4fc788, 0x88cc0b4f, 0x394b652e, 0x2e395c4b,
    0x57f96a93, 0x93573df9, 0xf20d5855, 0x55f2aa0d, 0x829d61fc, 0xfc82e39d, 0x47c9b37a, 0x7a47f4c9,
    0xacef27c8, 0xc8ac8bef, 0xe73288ba, 0xbae76f32, 0x2b7d4f32, 0x322b647d, 0x95a442e6, 0xe695d7a4,
    0xa0fb3bc0, 0xc0a09bfb, 0x98b3aa19, 0x199832b3, 0xd168f69e, 0x9ed12768, 0x7f8122a3, 0xa37f5d81,
    0x66aaee44, 0x446688aa, 0x7e82d654, 0x547ea882, 0xabe6dd3b, 0x3bab76e6, 0x839e950b, 0xb83169e,
    0xca45c98c, 0x8cca0345, 0x297bbcc7, 0xc729957b, 0xd36e056b, 0x6bd3d66e, 0x3c446c28, 0x283c5044,
    0x798b2ca7, 0xa779558b, 0xe23d81bc, 0xbce2633d, 0x1d273116, 0x161d2c27, 0x769a37ad, 0xad76419a,
    0x3b4d96db, 0xdb3bad4d, 0x56fa9e64, 0x6456c8fa, 0x4ed2a674, 0x744ee8d2, 0x1e223614, 0x141e2822,
    0xdb76e492, 0x92db3f76, 0xa1e120c, 0xc0a181e, 0x6cb4fc48, 0x486c90b4, 0xe4378fb8, 0xb8e46b37,
    0x5de7789f, 0x9f5d25e7, 0x6eb20fbd, 0xbd6e61b2, 0xef2a6943, 0x43ef862a, 0xa6f135c4, 0xc4a693f1,
    0xa8e3da39, 0x39a872e3, 0xa4f7c631, 0x31a462f7, 0x37598ad3, 0xd337bd59, 0x8b8674f2, 0xf28bff86,
    0x325683d5, 0xd532b156, 0x43c54e8b, 0x8b430dc5, 0x59eb856e, 0x6e59dceb, 0xb7c218da, 0xdab7afc2,
    0x8c8f8e01, 0x18c028f, 0x64ac1db1, 0xb16479ac, 0xd26df19c, 0x9cd2236d, 0xe03b7249, 0x49e0923b,
    0xb4c71fd8, 0xd8b4abc7, 0xfa15b9ac, 0xacfa4315, 0x709faf3, 0xf307fd09, 0x256fa0cf, 0xcf25856f,
    0xafea20ca, 0xcaaf8fea, 0x8e897df4, 0xf48ef389, 0xe9206747, 0x47e98e20, 0x18283810, 0x10182028,
    0xd5640b6f, 0x6fd5de64, 0x888373f0, 0xf088fb83, 0x6fb1fb4a, 0x4a6f94b1, 0x7296ca5c, 0x5c72b896,
    0x246c5438, 0x3824706c, 0xf1085f57, 0x57f1ae08, 0xc7522173, 0x73c7e652, 0x51f36497, 0x975135f3,
    0x2365aecb, 0xcb238d65, 0x7c8425a1, 0xa17c5984, 0x9cbf57e8, 0xe89ccbbf, 0x21635d3e, 0x3e217c63,
    0xdd7cea96, 0x96dd377c, 0xdc7f1e61, 0x61dcc27f, 0x86919c0d, 0xd861a91, 0x85949b0f, 0xf851e94,
    0x90ab4be0, 0xe090dbab, 0x42c6ba7c, 0x7c42f8c6, 0xc4572671, 0x71c4e257, 0xaae529cc, 0xccaa83e5,
    0xd873e390, 0x90d83b73, 0x50f0906, 0x6050c0f, 0x103f4f7, 0xf701f503, 0x12362a1c, 0x1c123836,
    0xa3fe3cc2, 0xc2a39ffe, 0x5fe18b6a, 0x6a5fd4e1, 0xf910beae, 0xaef94710, 0xd06b0269, 0x69d0d26b,
    0x91a8bf17, 0x17912ea8, 0x58e87199, 0x995829e8, 0x2769533a, 0x3a277469, 0xb9d0f727, 0x27b94ed0,
    0x384891d9, 0xd938a948, 0x1335deeb, 0xeb13cd35, 0xb3cee52b, 0x2bb356ce, 0x33557722, 0x22334455,
    0xbbd604d2, 0xd2bbbfd6, 0x709039a9, 0xa9704990, 0x89808707, 0x7890e80, 0xa7f2c133, 0x33a766f2,
    0xb6c1ec2d, 0x2db65ac1, 0x22665a3c, 0x3c227866, 0x92adb815, 0x15922aad, 0x2060a9c9, 0xc9208960,
    0x49db5c87, 0x874915db, 0xff1ab0aa, 0xaaff4f1a, 0x7888d850, 0x5078a088, 0x7a8e2ba5, 0xa57a518e,
    0x8f8a8903, 0x38f068a, 0xf8134a59, 0x59f8b213, 0x809b9209, 0x980129b, 0x1739231a, 0x1a173439,
    0xda751065, 0x65daca75, 0x315384d7, 0xd731b553, 0xc651d584, 0x84c61351, 0xb8d303d0, 0xd0b8bbd3,
    0xc35edc82, 0x82c31f5e, 0xb0cbe229, 0x29b052cb, 0x7799c35a, 0x5a77b499, 0x11332d1e, 0x1e113c33,
    0xcb463d7b, 0x7bcbf646, 0xfc1fb7a8, 0xa8fc4b1f, 0xd6610c6d, 0x6dd6da61, 0x3a4e622c, 0x2c3a584e,
];

fn rotate_column_down(v1: &mut u32, v2: &mut u32, amount_bytes: u32) {
    let temp = (*v1 << (8 * amount_bytes)) | (*v2 >> (8 * (4 - amount_bytes)));
    *v2 = (*v2 << (8 * amount_bytes)) | (*v1 >> (8 * (4 - amount_bytes)));
    *v1 = temp;
}

fn groestl_column(
    x: &[u32; 16], y: &mut [u32; 16], i: usize,
    c0: usize, c1: usize, c2: usize, c3: usize,
    c4: usize, c5: usize, c6: usize, c7: usize,
) {
    let mut tu = T[2 * (x[4 * c0] as usize)];
    let mut tl = T[2 * (x[4 * c0] as usize) + 1];
    let mut tv1 = T[2 * (x[4 * c1 + 1] as usize)];
    let mut tv2 = T[2 * (x[4 * c1 + 1] as usize) + 1];
    rotate_column_down(&mut tv1, &mut tv2, 1);
    tu ^= tv1;
    tl ^= tv2;
    tv1 = T[2 * (x[4 * c2 + 2] as usize)];
    tv2 = T[2 * (x[4 * c2 + 2] as usize) + 1];
    rotate_column_down(&mut tv1, &mut tv2, 2);
    tu ^= tv1;
    tl ^= tv2;
    tv1 = T[2 * (x[4 * c3 + 3] as usize)];
    tv2 = T[2 * (x[4 * c3 + 3] as usize) + 1];
    rotate_column_down(&mut tv1, &mut tv2, 3);
    tu ^= tv1;
    tl ^= tv2;
    tl ^= T[2 * (x[4 * c4] as usize)];
    tu ^= T[2 * (x[4 * c4] as usize) + 1];
    tv1 = T[2 * (x[4 * c5 + 1] as usize)];
    tv2 = T[2 * (x[4 * c5 + 1] as usize) + 1];
    rotate_column_down(&mut tv1, &mut tv2, 1);
    tl ^= tv1;
    tu ^= tv2;
    tv1 = T[2 * (x[4 * c6 + 2] as usize)];
    tv2 = T[2 * (x[4 * c6 + 2] as usize) + 1];
    rotate_column_down(&mut tv1, &mut tv2, 2);
    tl ^= tv1;
    tu ^= tv2;
    tv1 = T[2 * (x[4 * c7 + 3] as usize)];
    tv2 = T[2 * (x[4 * c7 + 3] as usize) + 1];
    rotate_column_down(&mut tv1, &mut tv2, 3);
    tl ^= tv1;
    tu ^= tv2;
    y[i] = tu;
    y[i + 1] = tl;
}

fn rnd512p(x: &mut [u8; 64], y: &mut [u32; 16], r: u32) {
    let x32 = unsafe { &mut *(x.as_mut_ptr() as *mut [u32; 16]) };
    x32[0] ^= 0x00000000 ^ r;
    x32[2] ^= 0x00000010 ^ r;
    x32[4] ^= 0x00000020 ^ r;
    x32[6] ^= 0x00000030 ^ r;
    x32[8] ^= 0x00000040 ^ r;
    x32[10] ^= 0x00000050 ^ r;
    x32[12] ^= 0x00000060 ^ r;
    x32[14] ^= 0x00000070 ^ r;
    groestl_column(x32, y, 0, 0, 2, 4, 6, 9, 11, 13, 15);
    groestl_column(x32, y, 2, 2, 4, 6, 8, 11, 13, 15, 1);
    groestl_column(x32, y, 4, 4, 6, 8, 10, 13, 15, 1, 3);
    groestl_column(x32, y, 6, 6, 8, 10, 12, 15, 1, 3, 5);
    groestl_column(x32, y, 8, 8, 10, 12, 14, 1, 3, 5, 7);
    groestl_column(x32, y, 10, 10, 12, 14, 0, 3, 5, 7, 9);
    groestl_column(x32, y, 12, 12, 14, 0, 2, 5, 7, 9, 11);
    groestl_column(x32, y, 14, 14, 0, 2, 4, 7, 9, 11, 13);
}

fn rnd512q(x: &mut [u8; 64], y: &mut [u32; 16], r: u32) {
    let x32 = unsafe { &mut *(x.as_mut_ptr() as *mut [u32; 16]) };
    x32[0] = !x32[0];
    x32[1] ^= 0xffffffff ^ r;
    x32[2] = !x32[2];
    x32[3] ^= 0xefffffff ^ r;
    x32[4] = !x32[4];
    x32[5] ^= 0xdfffffff ^ r;
    x32[6] = !x32[6];
    x32[7] ^= 0xcfffffff ^ r;
    x32[8] = !x32[8];
    x32[9] ^= 0xbfffffff ^ r;
    x32[10] = !x32[10];
    x32[11] ^= 0xafffffff ^ r;
    x32[12] = !x32[12];
    x32[13] ^= 0x9fffffff ^ r;
    x32[14] = !x32[14];
    x32[15] ^= 0x8fffffff ^ r;
    groestl_column(x32, y, 0, 2, 6, 10, 14, 1, 5, 9, 13);
    groestl_column(x32, y, 2, 4, 8, 12, 0, 3, 7, 11, 15);
    groestl_column(x32, y, 4, 6, 10, 14, 2, 5, 9, 13, 1);
    groestl_column(x32, y, 6, 8, 12, 0, 4, 7, 11, 15, 3);
    groestl_column(x32, y, 8, 10, 14, 2, 6, 9, 13, 1, 5);
    groestl_column(x32, y, 10, 12, 0, 4, 8, 11, 15, 3, 7);
    groestl_column(x32, y, 12, 14, 2, 6, 10, 13, 1, 5, 9);
    groestl_column(x32, y, 14, 0, 4, 8, 12, 15, 3, 7, 11);
}

fn groestl_transform(chaining: &mut [u32; 16], input: &[u8], msglen: usize) {
    let mut remaining = msglen;
    let mut ptr = input;
    while remaining >= 64 {
        let mut ptmp = [0u32; 16];
        let mut qtmp = [0u32; 16];
        let mut y = [0u32; 16];
        let mut z_arr = [0u32; 16];
        let mut z = [0u8; 64];

        for i in 0..16 {
            let val = u32::from_le_bytes(ptr[i*4..i*4+4].try_into().unwrap());
            z[i*4..i*4+4].copy_from_slice(&val.to_le_bytes());
            z_arr[i] = val;
            ptmp[i] = chaining[i] ^ val;
        }

        rnd512q(&mut z, &mut y, 0x00000000);
        // rnd512q on y -> z (need byte representation)
        let mut y_bytes = [0u8; 64];
        for i in 0..16 {
            y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
        }
        rnd512q(&mut y_bytes, &mut z_arr, 0x01000000);
        let mut z_bytes = [0u8; 64];
        for i in 0..16 {
            z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
        }
        rnd512q(&mut z_bytes, &mut y, 0x02000000);
        for i in 0..16 {
            y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
        }
        rnd512q(&mut y_bytes, &mut z_arr, 0x03000000);
        for i in 0..16 {
            z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
        }
        rnd512q(&mut z_bytes, &mut y, 0x04000000);
        for i in 0..16 {
            y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
        }
        rnd512q(&mut y_bytes, &mut z_arr, 0x05000000);
        for i in 0..16 {
            z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
        }
        rnd512q(&mut z_bytes, &mut y, 0x06000000);
        for i in 0..16 {
            y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
        }
        rnd512q(&mut y_bytes, &mut z_arr, 0x07000000);
        for i in 0..16 {
            z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
        }
        rnd512q(&mut z_bytes, &mut y, 0x08000000);
        for i in 0..16 {
            y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
        }
        rnd512q(&mut y_bytes, &mut qtmp, 0x09000000);

        let mut ptmp_bytes = [0u8; 64];
        for i in 0..16 {
            ptmp_bytes[i*4..i*4+4].copy_from_slice(&ptmp[i].to_le_bytes());
        }
        rnd512p(&mut ptmp_bytes, &mut y, 0x00000000);
        for i in 0..16 {
            y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
        }
        rnd512p(&mut y_bytes, &mut z_arr, 0x00000001);
        for i in 0..16 {
            z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
        }
        rnd512p(&mut z_bytes, &mut y, 0x00000002);
        for i in 0..16 {
            y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
        }
        rnd512p(&mut y_bytes, &mut z_arr, 0x00000003);
        for i in 0..16 {
            z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
        }
        rnd512p(&mut z_bytes, &mut y, 0x00000004);
        for i in 0..16 {
            y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
        }
        rnd512p(&mut y_bytes, &mut z_arr, 0x00000005);
        for i in 0..16 {
            z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
        }
        rnd512p(&mut z_bytes, &mut y, 0x00000006);
        for i in 0..16 {
            y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
        }
        rnd512p(&mut y_bytes, &mut z_arr, 0x00000007);
        for i in 0..16 {
            z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
        }
        rnd512p(&mut z_bytes, &mut y, 0x00000008);
        for i in 0..16 {
            y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
        }
        rnd512p(&mut y_bytes, &mut ptmp, 0x00000009);

        for i in 0..16 {
            chaining[i] ^= ptmp[i] ^ qtmp[i];
        }

        remaining -= 64;
        ptr = &ptr[64..];
    }
}

pub fn groestl_hash(state: &[u8; 200], output: &mut [u8; 32]) {
    let mut chaining = [0u32; 16];
    chaining[15] = 256u32.to_be();

    groestl_transform(&mut chaining, state, 200);

    let mut buf = [0u8; 64];
    buf[0..8].copy_from_slice(&state[192..200]);
    buf[8] = 0x80;
    buf[63] = 4;
    groestl_transform(&mut chaining, &buf, 64);

    let mut temp = [0u32; 16];
    temp.copy_from_slice(&chaining);
    let mut y = [0u32; 16];
    let mut z_arr = [0u32; 16];

    let mut temp_bytes = [0u8; 64];
    for i in 0..16 {
        temp_bytes[i*4..i*4+4].copy_from_slice(&temp[i].to_le_bytes());
    }
    rnd512p(&mut temp_bytes, &mut y, 0x00000000);
    let mut y_bytes = [0u8; 64];
    for i in 0..16 {
        y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
    }
    rnd512p(&mut y_bytes, &mut z_arr, 0x00000001);
    let mut z_bytes = [0u8; 64];
    for i in 0..16 {
        z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
    }
    rnd512p(&mut z_bytes, &mut y, 0x00000002);
    for i in 0..16 {
        y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
    }
    rnd512p(&mut y_bytes, &mut z_arr, 0x00000003);
    for i in 0..16 {
        z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
    }
    rnd512p(&mut z_bytes, &mut y, 0x00000004);
    for i in 0..16 {
        y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
    }
    rnd512p(&mut y_bytes, &mut z_arr, 0x00000005);
    for i in 0..16 {
        z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
    }
    rnd512p(&mut z_bytes, &mut y, 0x00000006);
    for i in 0..16 {
        y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
    }
    rnd512p(&mut y_bytes, &mut z_arr, 0x00000007);
    for i in 0..16 {
        z_bytes[i*4..i*4+4].copy_from_slice(&z_arr[i].to_le_bytes());
    }
    rnd512p(&mut z_bytes, &mut y, 0x00000008);
    for i in 0..16 {
        y_bytes[i*4..i*4+4].copy_from_slice(&y[i].to_le_bytes());
    }
    rnd512p(&mut y_bytes, &mut temp, 0x00000009);

    chaining[8] ^= temp[8];
    chaining[9] ^= temp[9];
    chaining[10] ^= temp[10];
    chaining[11] ^= temp[11];
    chaining[12] ^= temp[12];
    chaining[13] ^= temp[13];
    chaining[14] ^= temp[14];
    chaining[15] ^= temp[15];

    for i in 0..8 {
        output[i*4..i*4+4].copy_from_slice(&chaining[8 + i].to_le_bytes());
    }
}

// ============================================================================
// JH (optimized for 200-byte input)
// ============================================================================

const JH256_H0: [u8; 128] = [
    0xeb, 0x98, 0xa3, 0x41, 0x2c, 0x20, 0xd3, 0xeb, 0x92, 0xcd, 0xbe, 0x7b, 0x9c, 0xb2, 0x45, 0xc1,
    0x1c, 0x93, 0x51, 0x91, 0x60, 0xd4, 0xc7, 0xfa, 0x26, 0x0, 0x82, 0xd6, 0x7e, 0x50, 0x8a, 0x3,
    0xa4, 0x23, 0x9e, 0x26, 0x77, 0x26, 0xb9, 0x45, 0xe0, 0xfb, 0x1a, 0x48, 0xd4, 0x1a, 0x94, 0x77,
    0xcd, 0xb5, 0xab, 0x26, 0x2, 0x6b, 0x17, 0x7a, 0x56, 0xf0, 0x24, 0x42, 0xf, 0xff, 0x2f, 0xa8,
    0x71, 0xa3, 0x96, 0x89, 0x7f, 0x2e, 0x4d, 0x75, 0x1d, 0x14, 0x49, 0x8, 0xf7, 0x7d, 0xe2, 0x62,
    0x27, 0x76, 0x95, 0xf7, 0x76, 0x24, 0x8f, 0x94, 0x87, 0xd5, 0xb6, 0x57, 0x47, 0x80, 0x29, 0x6c,
    0x5c, 0x5e, 0x27, 0x2d, 0xac, 0x8e, 0xd, 0x6c, 0x51, 0x84, 0x50, 0xc6, 0x57, 0x5, 0x7a, 0xf,
    0x7b, 0xe4, 0xd3, 0x67, 0x70, 0x24, 0x12, 0xea, 0x89, 0xe3, 0xab, 0x13, 0xd3, 0x1c, 0xd7, 0x69,
];

const E8_CONST: [[u8; 32]; 42] = [
    [0x72, 0xd5, 0xde, 0xa2, 0xdf, 0x15, 0xf8, 0x67, 0x7b, 0x84, 0x15, 0xa, 0xb7, 0x23, 0x15, 0x57, 0x81, 0xab, 0xd6, 0x90, 0x4d, 0x5a, 0x87, 0xf6, 0x4e, 0x9f, 0x4f, 0xc5, 0xc3, 0xd1, 0x2b, 0x40],
    [0xea, 0x98, 0x3a, 0xe0, 0x5c, 0x45, 0xfa, 0x9c, 0x3, 0xc5, 0xd2, 0x99, 0x66, 0xb2, 0x99, 0x9a, 0x66, 0x2, 0x96, 0xb4, 0xf2, 0xbb, 0x53, 0x8a, 0xb5, 0x56, 0x14, 0x1a, 0x88, 0xdb, 0xa2, 0x31],
    [0x3, 0xa3, 0x5a, 0x5c, 0x9a, 0x19, 0xe, 0xdb, 0x40, 0x3f, 0xb2, 0xa, 0x87, 0xc1, 0x44, 0x10, 0x1c, 0x5, 0x19, 0x80, 0x84, 0x9e, 0x95, 0x1d, 0x6f, 0x33, 0xeb, 0xad, 0x5e, 0xe7, 0xcd, 0xdc],
    [0x10, 0xba, 0x13, 0x92, 0x2, 0xbf, 0x6b, 0x41, 0xdc, 0x78, 0x65, 0x15, 0xf7, 0xbb, 0x27, 0xd0, 0xa, 0x2c, 0x81, 0x39, 0x37, 0xaa, 0x78, 0x50, 0x3f, 0x1a, 0xbf, 0xd2, 0x41, 0x0, 0x91, 0xd3],
    [0x42, 0x2d, 0x5a, 0xd, 0xf6, 0xcc, 0x7e, 0x90, 0xdd, 0x62, 0x9f, 0x9c, 0x92, 0xc0, 0x97, 0xce, 0x18, 0x5c, 0xa7, 0xb, 0xc7, 0x2b, 0x44, 0xac, 0xd1, 0xdf, 0x65, 0xd6, 0x63, 0xc6, 0xfc, 0x23],
    [0x97, 0x6e, 0x6c, 0x3, 0x9e, 0xe0, 0xb8, 0x1a, 0x21, 0x5, 0x45, 0x7e, 0x44, 0x6c, 0xec, 0xa8, 0xee, 0xf1, 0x3, 0xbb, 0x5d, 0x8e, 0x61, 0xfa, 0xfd, 0x96, 0x97, 0xb2, 0x94, 0x83, 0x81, 0x97],
    [0x4a, 0x8e, 0x85, 0x37, 0xdb, 0x3, 0x30, 0x2f, 0x2a, 0x67, 0x8d, 0x2d, 0xfb, 0x9f, 0x6a, 0x95, 0x8a, 0xfe, 0x73, 0x81, 0xf8, 0xb8, 0x69, 0x6c, 0x8a, 0xc7, 0x72, 0x46, 0xc0, 0x7f, 0x42, 0x14],
    [0xc5, 0xf4, 0x15, 0x8f, 0xbd, 0xc7, 0x5e, 0xc4, 0x75, 0x44, 0x6f, 0xa7, 0x8f, 0x11, 0xbb, 0x80, 0x52, 0xde, 0x75, 0xb7, 0xae, 0xe4, 0x88, 0xbc, 0x82, 0xb8, 0x0, 0x1e, 0x98, 0xa6, 0xa3, 0xf4],
    [0x8e, 0xf4, 0x8f, 0x33, 0xa9, 0xa3, 0x63, 0x15, 0xaa, 0x5f, 0x56, 0x24, 0xd5, 0xb7, 0xf9, 0x89, 0xb6, 0xf1, 0xed, 0x20, 0x7c, 0x5a, 0xe0, 0xfd, 0x36, 0xca, 0xe9, 0x5a, 0x6, 0x42, 0x2c, 0x36],
    [0xce, 0x29, 0x35, 0x43, 0x4e, 0xfe, 0x98, 0x3d, 0x53, 0x3a, 0xf9, 0x74, 0x73, 0x9a, 0x4b, 0xa7, 0xd0, 0xf5, 0x1f, 0x59, 0x6f, 0x4e, 0x81, 0x86, 0xe, 0x9d, 0xad, 0x81, 0xaf, 0xd8, 0x5a, 0x9f],
    [0xa7, 0x5, 0x6, 0x67, 0xee, 0x34, 0x62, 0x6a, 0x8b, 0xb, 0x28, 0xbe, 0x6e, 0xb9, 0x17, 0x27, 0x47, 0x74, 0x7, 0x26, 0xc6, 0x80, 0x10, 0x3f, 0xe0, 0xa0, 0x7e, 0x6f, 0xc6, 0x7e, 0x48, 0x7b],
    [0xd, 0x55, 0xa, 0xa5, 0x4a, 0xf8, 0xa4, 0xc0, 0x91, 0xe3, 0xe7, 0x9f, 0x97, 0x8e, 0xf1, 0x9e, 0x86, 0x76, 0x72, 0x81, 0x50, 0x60, 0x8d, 0xd4, 0x7e, 0x9e, 0x5a, 0x41, 0xf3, 0xe5, 0xb0, 0x62],
    [0xfc, 0x9f, 0x1f, 0xec, 0x40, 0x54, 0x20, 0x7a, 0xe3, 0xe4, 0x1a, 0x0, 0xce, 0xf4, 0xc9, 0x84, 0x4f, 0xd7, 0x94, 0xf5, 0x9d, 0xfa, 0x95, 0xd8, 0x55, 0x2e, 0x7e, 0x11, 0x24, 0xc3, 0x54, 0xa5],
    [0x5b, 0xdf, 0x72, 0x28, 0xbd, 0xfe, 0x6e, 0x28, 0x78, 0xf5, 0x7f, 0xe2, 0xf, 0xa5, 0xc4, 0xb2, 0x5, 0x89, 0x7c, 0xef, 0xee, 0x49, 0xd3, 0x2e, 0x44, 0x7e, 0x93, 0x85, 0xeb, 0x28, 0x59, 0x7f],
    [0x70, 0x5f, 0x69, 0x37, 0xb3, 0x24, 0x31, 0x4a, 0x5e, 0x86, 0x28, 0xf1, 0x1d, 0xd6, 0xe4, 0x65, 0xc7, 0x1b, 0x77, 0x4, 0x51, 0xb9, 0x20, 0xe7, 0x74, 0xfe, 0x43, 0xe8, 0x23, 0xd4, 0x87, 0x8a],
    [0x7d, 0x29, 0xe8, 0xa3, 0x92, 0x76, 0x94, 0xf2, 0xdd, 0xcb, 0x7a, 0x9, 0x9b, 0x30, 0xd9, 0xc1, 0x1d, 0x1b, 0x30, 0xfb, 0x5b, 0xdc, 0x1b, 0xe0, 0xda, 0x24, 0x49, 0x4f, 0xf2, 0x9c, 0x82, 0xbf],
    [0xa4, 0xe7, 0xba, 0x31, 0xb4, 0x70, 0xbf, 0xff, 0xd, 0x32, 0x44, 0x5, 0xde, 0xf8, 0xbc, 0x48, 0x3b, 0xae, 0xfc, 0x32, 0x53, 0xbb, 0xd3, 0x39, 0x45, 0x9f, 0xc3, 0xc1, 0xe0, 0x29, 0x8b, 0xa0],
    [0xe5, 0xc9, 0x5, 0xfd, 0xf7, 0xae, 0x9, 0xf, 0x94, 0x70, 0x34, 0x12, 0x42, 0x90, 0xf1, 0x34, 0xa2, 0x71, 0xb7, 0x1, 0xe3, 0x44, 0xed, 0x95, 0xe9, 0x3b, 0x8e, 0x36, 0x4f, 0x2f, 0x98, 0x4a],
    [0x88, 0x40, 0x1d, 0x63, 0xa0, 0x6c, 0xf6, 0x15, 0x47, 0xc1, 0x44, 0x4b, 0x87, 0x52, 0xaf, 0xff, 0x7e, 0xbb, 0x4a, 0xf1, 0xe2, 0xa, 0xc6, 0x30, 0x46, 0x70, 0xb6, 0xc5, 0xcc, 0x6e, 0x8c, 0xe6],
    [0xa4, 0xd5, 0xa4, 0x56, 0xbd, 0x4f, 0xca, 0x0, 0xda, 0x9d, 0x84, 0x4b, 0xc8, 0x3e, 0x18, 0xae, 0x73, 0x57, 0xce, 0x45, 0x30, 0x64, 0xd1, 0xad, 0xe8, 0xa6, 0xce, 0x68, 0x14, 0x5c, 0x25, 0x67],
    [0xa3, 0xda, 0x8c, 0xf2, 0xcb, 0xe, 0xe1, 0x16, 0x33, 0xe9, 0x6, 0x58, 0x9a, 0x94, 0x99, 0x9a, 0x1f, 0x60, 0xb2, 0x20, 0xc2, 0x6f, 0x84, 0x7b, 0xd1, 0xce, 0xac, 0x7f, 0xa0, 0xd1, 0x85, 0x18],
    [0x32, 0x59, 0x5b, 0xa1, 0x8d, 0xdd, 0x19, 0xd3, 0x50, 0x9a, 0x1c, 0xc0, 0xaa, 0xa5, 0xb4, 0x46, 0x9f, 0x3d, 0x63, 0x67, 0xe4, 0x4, 0x6b, 0xba, 0xf6, 0xca, 0x19, 0xab, 0xb, 0x56, 0xee, 0x7e],
    [0x1f, 0xb1, 0x79, 0xea, 0xa9, 0x28, 0x21, 0x74, 0xe9, 0xbd, 0xf7, 0x35, 0x3b, 0x36, 0x51, 0xee, 0x1d, 0x57, 0xac, 0x5a, 0x75, 0x50, 0xd3, 0x76, 0x3a, 0x46, 0xc2, 0xfe, 0xa3, 0x7d, 0x70, 0x1],
    [0xf7, 0x35, 0xc1, 0xaf, 0x98, 0xa4, 0xd8, 0x42, 0x78, 0xed, 0xec, 0x20, 0x9e, 0x6b, 0x67, 0x79, 0x41, 0x83, 0x63, 0x15, 0xea, 0x3a, 0xdb, 0xa8, 0xfa, 0xc3, 0x3b, 0x4d, 0x32, 0x83, 0x2c, 0x83],
    [0xa7, 0x40, 0x3b, 0x1f, 0x1c, 0x27, 0x47, 0xf3, 0x59, 0x40, 0xf0, 0x34, 0xb7, 0x2d, 0x76, 0x9a, 0xe7, 0x3e, 0x4e, 0x6c, 0xd2, 0x21, 0x4f, 0xfd, 0xb8, 0xfd, 0x8d, 0x39, 0xdc, 0x57, 0x59, 0xef],
    [0x8d, 0x9b, 0xc, 0x49, 0x2b, 0x49, 0xeb, 0xda, 0x5b, 0xa2, 0xd7, 0x49, 0x68, 0xf3, 0x70, 0xd, 0x7d, 0x3b, 0xae, 0xd0, 0x7a, 0x8d, 0x55, 0x84, 0xf5, 0xa5, 0xe9, 0xf0, 0xe4, 0xf8, 0x8e, 0x65],
    [0xa0, 0xb8, 0xa2, 0xf4, 0x36, 0x10, 0x3b, 0x53, 0xc, 0xa8, 0x7, 0x9e, 0x75, 0x3e, 0xec, 0x5a, 0x91, 0x68, 0x94, 0x92, 0x56, 0xe8, 0x88, 0x4f, 0x5b, 0xb0, 0x5c, 0x55, 0xf8, 0xba, 0xbc, 0x4c],
    [0xe3, 0xbb, 0x3b, 0x99, 0xf3, 0x87, 0x94, 0x7b, 0x75, 0xda, 0xf4, 0xd6, 0x72, 0x6b, 0x1c, 0x5d, 0x64, 0xae, 0xac, 0x28, 0xdc, 0x34, 0xb3, 0x6d, 0x6c, 0x34, 0xa5, 0x50, 0xb8, 0x28, 0xdb, 0x71],
    [0xf8, 0x61, 0xe2, 0xf2, 0x10, 0x8d, 0x51, 0x2a, 0xe3, 0xdb, 0x64, 0x33, 0x59, 0xdd, 0x75, 0xfc, 0x1c, 0xac, 0xbc, 0xf1, 0x43, 0xce, 0x3f, 0xa2, 0x67, 0xbb, 0xd1, 0x3c, 0x2, 0xe8, 0x43, 0xb0],
    [0x33, 0xa, 0x5b, 0xca, 0x88, 0x29, 0xa1, 0x75, 0x7f, 0x34, 0x19, 0x4d, 0xb4, 0x16, 0x53, 0x5c, 0x92, 0x3b, 0x94, 0xc3, 0xe, 0x79, 0x4d, 0x1e, 0x79, 0x74, 0x75, 0xd7, 0xb6, 0xee, 0xaf, 0x3f],
    [0xea, 0xa8, 0xd4, 0xf7, 0xbe, 0x1a, 0x39, 0x21, 0x5c, 0xf4, 0x7e, 0x9, 0x4c, 0x23, 0x27, 0x51, 0x26, 0xa3, 0x24, 0x53, 0xba, 0x32, 0x3c, 0xd2, 0x44, 0xa3, 0x17, 0x4a, 0x6d, 0xa6, 0xd5, 0xad],
    [0xb5, 0x1d, 0x3e, 0xa6, 0xaf, 0xf2, 0xc9, 0x8, 0x83, 0x59, 0x3d, 0x98, 0x91, 0x6b, 0x3c, 0x56, 0x4c, 0xf8, 0x7c, 0xa1, 0x72, 0x86, 0x60, 0x4d, 0x46, 0xe2, 0x3e, 0xcc, 0x8, 0x6e, 0xc7, 0xf6],
    [0x2f, 0x98, 0x33, 0xb3, 0xb1, 0xbc, 0x76, 0x5e, 0x2b, 0xd6, 0x66, 0xa5, 0xef, 0xc4, 0xe6, 0x2a, 0x6, 0xf4, 0xb6, 0xe8, 0xbe, 0xc1, 0xd4, 0x36, 0x74, 0xee, 0x82, 0x15, 0xbc, 0xef, 0x21, 0x63],
    [0xfd, 0xc1, 0x4e, 0xd, 0xf4, 0x53, 0xc9, 0x69, 0xa7, 0x7d, 0x5a, 0xc4, 0x6, 0x58, 0x58, 0x26, 0x7e, 0xc1, 0x14, 0x16, 0x6, 0xe0, 0xfa, 0x16, 0x7e, 0x90, 0xaf, 0x3d, 0x28, 0x63, 0x9d, 0x3f],
    [0xd2, 0xc9, 0xf2, 0xe3, 0x0, 0x9b, 0xd2, 0xc, 0x5f, 0xaa, 0xce, 0x30, 0xb7, 0xd4, 0xc, 0x30, 0x74, 0x2a, 0x51, 0x16, 0xf2, 0xe0, 0x32, 0x98, 0xd, 0xeb, 0x30, 0xd8, 0xe3, 0xce, 0xf8, 0x9a],
    [0x4b, 0xc5, 0x9e, 0x7b, 0xb5, 0xf1, 0x79, 0x92, 0xff, 0x51, 0xe6, 0x6e, 0x4, 0x86, 0x68, 0xd3, 0x9b, 0x23, 0x4d, 0x57, 0xe6, 0x96, 0x67, 0x31, 0xcc, 0xe6, 0xa6, 0xf3, 0x17, 0xa, 0x75, 0x5],
    [0xb1, 0x76, 0x81, 0xd9, 0x13, 0x32, 0x6c, 0xce, 0x3c, 0x17, 0x52, 0x84, 0xf8, 0x5, 0xa2, 0x62, 0xf4, 0x2b, 0xcb, 0xb3, 0x78, 0x47, 0x15, 0x47, 0xff, 0x46, 0x54, 0x82, 0x23, 0x93, 0x6a, 0x48],
    [0x38, 0xdf, 0x58, 0x7, 0x4e, 0x5e, 0x65, 0x65, 0xf2, 0xfc, 0x7c, 0x89, 0xfc, 0x86, 0x50, 0x8e, 0x31, 0x70, 0x2e, 0x44, 0xd0, 0xb, 0xca, 0x86, 0xf0, 0x40, 0x9, 0xa2, 0x30, 0x78, 0x47, 0x4e],
    [0x65, 0xa0, 0xee, 0x39, 0xd1, 0xf7, 0x38, 0x83, 0xf7, 0x5e, 0xe9, 0x37, 0xe4, 0x2c, 0x3a, 0xbd, 0x21, 0x97, 0xb2, 0x26, 0x1, 0x13, 0xf8, 0x6f, 0xa3, 0x44, 0xed, 0xd1, 0xef, 0x9f, 0xde, 0xe7],
    [0x8b, 0xa0, 0xdf, 0x15, 0x76, 0x25, 0x92, 0xd9, 0x3c, 0x85, 0xf7, 0xf6, 0x12, 0xdc, 0x42, 0xbe, 0xd8, 0xa7, 0xec, 0x7c, 0xab, 0x27, 0xb0, 0x7e, 0x53, 0x8d, 0x7d, 0xda, 0xaa, 0x3e, 0xa8, 0xde],
    [0xaa, 0x25, 0xce, 0x93, 0xbd, 0x2, 0x69, 0xd8, 0x5a, 0xf6, 0x43, 0xfd, 0x1a, 0x73, 0x8, 0xf9, 0xc0, 0x5f, 0xef, 0xda, 0x17, 0x4a, 0x19, 0xa5, 0x97, 0x4d, 0x66, 0x33, 0x4c, 0xfd, 0x21, 0x6a],
    [0x35, 0xb4, 0x98, 0x31, 0xdb, 0x41, 0x15, 0x70, 0xea, 0x1e, 0xf, 0xbb, 0xed, 0xcd, 0x54, 0x9b, 0x9a, 0xd0, 0x63, 0xa1, 0x51, 0x97, 0x40, 0x72, 0xf6, 0x75, 0x9d, 0xbf, 0x91, 0x47, 0x6f, 0xe2],
];

fn f8(state: &mut [[u64; 2]; 8], buffer: &[u8; 64]) {
    for i in 0..8 {
        let lo = u64::from_le_bytes(buffer[i*8..i*8+8].try_into().unwrap());
        state[i >> 1][i & 1] ^= lo;
    }

    for roundnumber in (0..42).step_by(7) {
        // Sub-round 0: SS + L + SWAP1
        for i in 0..2 {
            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            let cc0 = u64::from_le_bytes(E8_CONST[roundnumber][i*8..i*8+8].try_into().unwrap());
            let cc1 = u64::from_le_bytes(E8_CONST[roundnumber][(i+2)*8..(i+2)*8+8].try_into().unwrap());

            m3 = !m3; m7 = !m7;
            m0 ^= (!m2) & cc0; m4 ^= (!m6) & cc1;
            let temp0 = cc0 ^ (m0 & m1); let temp1 = cc1 ^ (m4 & m5);
            m0 ^= m2 & m3; m4 ^= m6 & m7;
            m3 ^= (!m1) & m2; m7 ^= (!m5) & m6;
            m1 ^= m0 & m2; m5 ^= m4 & m6;
            m2 ^= m0 & (!m3); m6 ^= m4 & (!m7);
            m0 ^= m1 | m3; m4 ^= m5 | m7;
            m3 ^= m1 & m2; m7 ^= m5 & m6;
            m1 ^= temp0 & m0; m5 ^= temp1 & m4;
            m2 ^= temp0; m6 ^= temp1;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            m4 ^= m1; m5 ^= m2; m6 ^= m0 ^ m3; m7 ^= m0;
            m0 ^= m5; m1 ^= m6; m2 ^= m4 ^ m7; m3 ^= m4;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            for j in [1usize, 3, 5, 7] {
                let v = state[j][i];
                state[j][i] = ((v & 0x5555555555555555) << 1) | ((v & 0xaaaaaaaaaaaaaaaa) >> 1);
            }
        }

        // Sub-round 1: SS + L + SWAP2
        for i in 0..2 {
            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            let cc0 = u64::from_le_bytes(E8_CONST[roundnumber+1][i*8..i*8+8].try_into().unwrap());
            let cc1 = u64::from_le_bytes(E8_CONST[roundnumber+1][(i+2)*8..(i+2)*8+8].try_into().unwrap());

            m3 = !m3; m7 = !m7;
            m0 ^= (!m2) & cc0; m4 ^= (!m6) & cc1;
            let temp0 = cc0 ^ (m0 & m1); let temp1 = cc1 ^ (m4 & m5);
            m0 ^= m2 & m3; m4 ^= m6 & m7;
            m3 ^= (!m1) & m2; m7 ^= (!m5) & m6;
            m1 ^= m0 & m2; m5 ^= m4 & m6;
            m2 ^= m0 & (!m3); m6 ^= m4 & (!m7);
            m0 ^= m1 | m3; m4 ^= m5 | m7;
            m3 ^= m1 & m2; m7 ^= m5 & m6;
            m1 ^= temp0 & m0; m5 ^= temp1 & m4;
            m2 ^= temp0; m6 ^= temp1;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            m4 ^= m1; m5 ^= m2; m6 ^= m0 ^ m3; m7 ^= m0;
            m0 ^= m5; m1 ^= m6; m2 ^= m4 ^ m7; m3 ^= m4;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            for j in [1usize, 3, 5, 7] {
                let v = state[j][i];
                state[j][i] = ((v & 0x3333333333333333) << 2) | ((v & 0xcccccccccccccccc) >> 2);
            }
        }

        // Sub-round 2: SS + L + SWAP4
        for i in 0..2 {
            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            let cc0 = u64::from_le_bytes(E8_CONST[roundnumber+2][i*8..i*8+8].try_into().unwrap());
            let cc1 = u64::from_le_bytes(E8_CONST[roundnumber+2][(i+2)*8..(i+2)*8+8].try_into().unwrap());

            m3 = !m3; m7 = !m7;
            m0 ^= (!m2) & cc0; m4 ^= (!m6) & cc1;
            let temp0 = cc0 ^ (m0 & m1); let temp1 = cc1 ^ (m4 & m5);
            m0 ^= m2 & m3; m4 ^= m6 & m7;
            m3 ^= (!m1) & m2; m7 ^= (!m5) & m6;
            m1 ^= m0 & m2; m5 ^= m4 & m6;
            m2 ^= m0 & (!m3); m6 ^= m4 & (!m7);
            m0 ^= m1 | m3; m4 ^= m5 | m7;
            m3 ^= m1 & m2; m7 ^= m5 & m6;
            m1 ^= temp0 & m0; m5 ^= temp1 & m4;
            m2 ^= temp0; m6 ^= temp1;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            m4 ^= m1; m5 ^= m2; m6 ^= m0 ^ m3; m7 ^= m0;
            m0 ^= m5; m1 ^= m6; m2 ^= m4 ^ m7; m3 ^= m4;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            for j in [1usize, 3, 5, 7] {
                let v = state[j][i];
                state[j][i] = ((v & 0x0f0f0f0f0f0f0f0f) << 4) | ((v & 0xf0f0f0f0f0f0f0f0) >> 4);
            }
        }

        // Sub-round 3: SS + L + SWAP8
        for i in 0..2 {
            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            let cc0 = u64::from_le_bytes(E8_CONST[roundnumber+3][i*8..i*8+8].try_into().unwrap());
            let cc1 = u64::from_le_bytes(E8_CONST[roundnumber+3][(i+2)*8..(i+2)*8+8].try_into().unwrap());

            m3 = !m3; m7 = !m7;
            m0 ^= (!m2) & cc0; m4 ^= (!m6) & cc1;
            let temp0 = cc0 ^ (m0 & m1); let temp1 = cc1 ^ (m4 & m5);
            m0 ^= m2 & m3; m4 ^= m6 & m7;
            m3 ^= (!m1) & m2; m7 ^= (!m5) & m6;
            m1 ^= m0 & m2; m5 ^= m4 & m6;
            m2 ^= m0 & (!m3); m6 ^= m4 & (!m7);
            m0 ^= m1 | m3; m4 ^= m5 | m7;
            m3 ^= m1 & m2; m7 ^= m5 & m6;
            m1 ^= temp0 & m0; m5 ^= temp1 & m4;
            m2 ^= temp0; m6 ^= temp1;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            m4 ^= m1; m5 ^= m2; m6 ^= m0 ^ m3; m7 ^= m0;
            m0 ^= m5; m1 ^= m6; m2 ^= m4 ^ m7; m3 ^= m4;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            for j in [1usize, 3, 5, 7] {
                let v = state[j][i];
                state[j][i] = ((v & 0x00ff00ff00ff00ff) << 8) | ((v & 0xff00ff00ff00ff00) >> 8);
            }
        }

        // Sub-round 4: SS + L + SWAP16
        for i in 0..2 {
            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            let cc0 = u64::from_le_bytes(E8_CONST[roundnumber+4][i*8..i*8+8].try_into().unwrap());
            let cc1 = u64::from_le_bytes(E8_CONST[roundnumber+4][(i+2)*8..(i+2)*8+8].try_into().unwrap());

            m3 = !m3; m7 = !m7;
            m0 ^= (!m2) & cc0; m4 ^= (!m6) & cc1;
            let temp0 = cc0 ^ (m0 & m1); let temp1 = cc1 ^ (m4 & m5);
            m0 ^= m2 & m3; m4 ^= m6 & m7;
            m3 ^= (!m1) & m2; m7 ^= (!m5) & m6;
            m1 ^= m0 & m2; m5 ^= m4 & m6;
            m2 ^= m0 & (!m3); m6 ^= m4 & (!m7);
            m0 ^= m1 | m3; m4 ^= m5 | m7;
            m3 ^= m1 & m2; m7 ^= m5 & m6;
            m1 ^= temp0 & m0; m5 ^= temp1 & m4;
            m2 ^= temp0; m6 ^= temp1;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            m4 ^= m1; m5 ^= m2; m6 ^= m0 ^ m3; m7 ^= m0;
            m0 ^= m5; m1 ^= m6; m2 ^= m4 ^ m7; m3 ^= m4;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            for j in [1usize, 3, 5, 7] {
                let v = state[j][i];
                state[j][i] = ((v & 0x0000ffff0000ffff) << 16) | ((v & 0xffff0000ffff0000) >> 16);
            }
        }

        // Sub-round 5: SS + L + SWAP32
        for i in 0..2 {
            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            let cc0 = u64::from_le_bytes(E8_CONST[roundnumber+5][i*8..i*8+8].try_into().unwrap());
            let cc1 = u64::from_le_bytes(E8_CONST[roundnumber+5][(i+2)*8..(i+2)*8+8].try_into().unwrap());

            m3 = !m3; m7 = !m7;
            m0 ^= (!m2) & cc0; m4 ^= (!m6) & cc1;
            let temp0 = cc0 ^ (m0 & m1); let temp1 = cc1 ^ (m4 & m5);
            m0 ^= m2 & m3; m4 ^= m6 & m7;
            m3 ^= (!m1) & m2; m7 ^= (!m5) & m6;
            m1 ^= m0 & m2; m5 ^= m4 & m6;
            m2 ^= m0 & (!m3); m6 ^= m4 & (!m7);
            m0 ^= m1 | m3; m4 ^= m5 | m7;
            m3 ^= m1 & m2; m7 ^= m5 & m6;
            m1 ^= temp0 & m0; m5 ^= temp1 & m4;
            m2 ^= temp0; m6 ^= temp1;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            m4 ^= m1; m5 ^= m2; m6 ^= m0 ^ m3; m7 ^= m0;
            m0 ^= m5; m1 ^= m6; m2 ^= m4 ^ m7; m3 ^= m4;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            for j in [1usize, 3, 5, 7] {
                let v = state[j][i];
                state[j][i] = (v << 32) | (v >> 32);
            }
        }

        // Sub-round 6: SS + L + no swap
        for i in 0..2 {
            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            let cc0 = u64::from_le_bytes(E8_CONST[roundnumber+6][i*8..i*8+8].try_into().unwrap());
            let cc1 = u64::from_le_bytes(E8_CONST[roundnumber+6][(i+2)*8..(i+2)*8+8].try_into().unwrap());

            m3 = !m3; m7 = !m7;
            m0 ^= (!m2) & cc0; m4 ^= (!m6) & cc1;
            let temp0 = cc0 ^ (m0 & m1); let temp1 = cc1 ^ (m4 & m5);
            m0 ^= m2 & m3; m4 ^= m6 & m7;
            m3 ^= (!m1) & m2; m7 ^= (!m5) & m6;
            m1 ^= m0 & m2; m5 ^= m4 & m6;
            m2 ^= m0 & (!m3); m6 ^= m4 & (!m7);
            m0 ^= m1 | m3; m4 ^= m5 | m7;
            m3 ^= m1 & m2; m7 ^= m5 & m6;
            m1 ^= temp0 & m0; m5 ^= temp1 & m4;
            m2 ^= temp0; m6 ^= temp1;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;

            let (mut m0, mut m1, mut m2, mut m3, mut m4, mut m5, mut m6, mut m7) = (
                state[0][i], state[2][i], state[4][i], state[6][i],
                state[1][i], state[3][i], state[5][i], state[7][i],
            );
            m4 ^= m1; m5 ^= m2; m6 ^= m0 ^ m3; m7 ^= m0;
            m0 ^= m5; m1 ^= m6; m2 ^= m4 ^ m7; m3 ^= m4;
            state[0][i] = m0; state[2][i] = m1; state[4][i] = m2; state[6][i] = m3;
            state[1][i] = m4; state[3][i] = m5; state[5][i] = m6; state[7][i] = m7;
        }
    }

    // Swap even/odd pairs for odd-indexed rows
    for i in (1..8).step_by(2) {
        let tmp = state[i][0];
        state[i][0] = state[i][1];
        state[i][1] = tmp;
    }

    // Final XOR with buffer
    for i in 0..8 {
        let buf_val = u64::from_le_bytes(buffer[i*8..i*8+8].try_into().unwrap());
        state[(i + 4) & 7][i >> 3] ^= buf_val;
    }
}

pub fn jh_hash(state: &[u8; 200], output: &mut [u8; 32]) {
    let mut jh_state: [[u64; 2]; 8] = [[0; 2]; 8];
    for i in 0..8 {
        for j in 0..2 {
            let offset = i * 16 + j * 8;
            jh_state[i][j] = u64::from_le_bytes(JH256_H0[offset..offset+8].try_into().unwrap());
        }
    }

    f8(&mut jh_state, &state[0..64].try_into().unwrap());
    f8(&mut jh_state, &state[64..128].try_into().unwrap());
    f8(&mut jh_state, &state[128..192].try_into().unwrap());

    let mut buf = [0u8; 64];
    buf[0..8].copy_from_slice(&state[192..200]);
    buf[8] = 128;
    f8(&mut jh_state, &buf);

    let mut buf2 = [0u8; 64];
    buf2[62] = 6;
    buf2[63] = 64;
    f8(&mut jh_state, &buf2);

    // Output 32 bytes: jh_state[6] and jh_state[7] each hold 2×u64 = 16 bytes
    output[0..8].copy_from_slice(&jh_state[6][0].to_le_bytes());
    output[8..16].copy_from_slice(&jh_state[6][1].to_le_bytes());
    output[16..24].copy_from_slice(&jh_state[7][0].to_le_bytes());
    output[24..32].copy_from_slice(&jh_state[7][1].to_le_bytes());
}

// ============================================================================
// Skein-512 (optimized for 200-byte input)
// ============================================================================

const SKEIN_512_IV_256: [u64; 8] = [
    0xCCD044A12FDB3E13, 0xE83590301A79A9EB,
    0x55AEA0614F816E6F, 0x2A2767A4AE9B94DB,
    0xEC06025E74DD7683, 0xE7A436CDC4746251,
    0xC36FBAF9393AD185, 0x3EEDBA1833EDFC13,
];

const R_512: [[u32; 4]; 8] = [
    [46, 36, 19, 37],
    [33, 27, 14, 42],
    [17, 49, 36, 39],
    [44, 9, 54, 56],
    [39, 30, 34, 24],
    [13, 50, 10, 17],
    [25, 29, 39, 43],
    [8, 35, 56, 22],
];

fn skein_512_process_block(x: &mut [u64; 8], t: &mut [u64; 2], blk: &[u8], blk_cnt: usize, byte_cnt_add: usize) {
    let mut ts = [t[0], t[1], 0u64];
    let mut kw = [0u64; 12]; // ks = kw[3..], ts = kw[0..]

    kw[0] = ts[0];
    kw[1] = ts[1];

    for _ in 0..blk_cnt {
        ts[0] = ts[0].wrapping_add(byte_cnt_add as u64);
        kw[3] = x[0];
        kw[4] = x[1];
        kw[5] = x[2];
        kw[6] = x[3];
        kw[7] = x[4];
        kw[8] = x[5];
        kw[9] = x[6];
        kw[10] = x[7];
        kw[11] = kw[3] ^ kw[4] ^ kw[5] ^ kw[6] ^ kw[7] ^ kw[8] ^ kw[9] ^ kw[10] ^ 2004413935125273122u64;
        kw[2] = ts[0] ^ ts[1];

        let mut w = [0u64; 8];
        for n in (0..64).step_by(8) {
            let bytes: [u8; 8] = blk[n..n+8].try_into().unwrap();
            w[n/8] = u64::from_le_bytes(bytes);
        }

        let mut x0 = w[0].wrapping_add(kw[3]);
        let mut x1 = w[1].wrapping_add(kw[4]);
        let mut x2 = w[2].wrapping_add(kw[5]);
        let mut x3 = w[3].wrapping_add(kw[6]);
        let mut x4 = w[4].wrapping_add(kw[7]);
        let mut x5 = w[5].wrapping_add(kw[8]).wrapping_add(ts[0]);
        let mut x6 = w[6].wrapping_add(kw[9]).wrapping_add(ts[1]);
        let mut x7 = w[7].wrapping_add(kw[10]);

        // 72 rounds (9 * 8)
        for round in 0..9 {
            // Round 0-3
            x0 = x0.wrapping_add(x1); x1 = x1.rotate_left(R_512[0][0]) ^ x0;
            x2 = x2.wrapping_add(x3); x3 = x3.rotate_left(R_512[0][1]) ^ x2;
            x4 = x4.wrapping_add(x5); x5 = x5.rotate_left(R_512[0][2]) ^ x4;
            x6 = x6.wrapping_add(x7); x7 = x7.rotate_left(R_512[0][3]) ^ x6;

            x2 = x2.wrapping_add(x1); x1 = x1.rotate_left(R_512[1][0]) ^ x2;
            x4 = x4.wrapping_add(x7); x7 = x7.rotate_left(R_512[1][1]) ^ x4;
            x6 = x6.wrapping_add(x5); x5 = x5.rotate_left(R_512[1][2]) ^ x6;
            x0 = x0.wrapping_add(x3); x3 = x3.rotate_left(R_512[1][3]) ^ x0;

            x4 = x4.wrapping_add(x1); x1 = x1.rotate_left(R_512[2][0]) ^ x4;
            x6 = x6.wrapping_add(x3); x3 = x3.rotate_left(R_512[2][1]) ^ x6;
            x0 = x0.wrapping_add(x5); x5 = x5.rotate_left(R_512[2][2]) ^ x0;
            x2 = x2.wrapping_add(x7); x7 = x7.rotate_left(R_512[2][3]) ^ x2;

            x6 = x6.wrapping_add(x1); x1 = x1.rotate_left(R_512[3][0]) ^ x6;
            x0 = x0.wrapping_add(x7); x7 = x7.rotate_left(R_512[3][1]) ^ x0;
            x2 = x2.wrapping_add(x5); x5 = x5.rotate_left(R_512[3][2]) ^ x2;
            x4 = x4.wrapping_add(x3); x3 = x3.rotate_left(R_512[3][3]) ^ x4;

            // Inject key
            let r = (round * 2) as usize;
            x0 = x0.wrapping_add(kw[(r + 1) % 9]);
            x1 = x1.wrapping_add(kw[(r + 2) % 9]);
            x2 = x2.wrapping_add(kw[(r + 3) % 9]);
            x3 = x3.wrapping_add(kw[(r + 4) % 9]);
            x4 = x4.wrapping_add(kw[(r + 5) % 9]);
            x5 = x5.wrapping_add(kw[(r + 6) % 9]).wrapping_add(ts[(r + 1) % 3]);
            x6 = x6.wrapping_add(kw[(r + 7) % 9]).wrapping_add(ts[(r + 2) % 3]);
            x7 = x7.wrapping_add(kw[(r + 8) % 9]).wrapping_add(r as u64 + 1);

            // Round 4-7
            x0 = x0.wrapping_add(x1); x1 = x1.rotate_left(R_512[4][0]) ^ x0;
            x2 = x2.wrapping_add(x3); x3 = x3.rotate_left(R_512[4][1]) ^ x2;
            x4 = x4.wrapping_add(x5); x5 = x5.rotate_left(R_512[4][2]) ^ x4;
            x6 = x6.wrapping_add(x7); x7 = x7.rotate_left(R_512[4][3]) ^ x6;

            x2 = x2.wrapping_add(x1); x1 = x1.rotate_left(R_512[5][0]) ^ x2;
            x4 = x4.wrapping_add(x7); x7 = x7.rotate_left(R_512[5][1]) ^ x4;
            x6 = x6.wrapping_add(x5); x5 = x5.rotate_left(R_512[5][2]) ^ x6;
            x0 = x0.wrapping_add(x3); x3 = x3.rotate_left(R_512[5][3]) ^ x0;

            x4 = x4.wrapping_add(x1); x1 = x1.rotate_left(R_512[6][0]) ^ x4;
            x6 = x6.wrapping_add(x3); x3 = x3.rotate_left(R_512[6][1]) ^ x6;
            x0 = x0.wrapping_add(x5); x5 = x5.rotate_left(R_512[6][2]) ^ x0;
            x2 = x2.wrapping_add(x7); x7 = x7.rotate_left(R_512[6][3]) ^ x2;

            x6 = x6.wrapping_add(x1); x1 = x1.rotate_left(R_512[7][0]) ^ x6;
            x0 = x0.wrapping_add(x7); x7 = x7.rotate_left(R_512[7][1]) ^ x0;
            x2 = x2.wrapping_add(x5); x5 = x5.rotate_left(R_512[7][2]) ^ x2;
            x4 = x4.wrapping_add(x3); x3 = x3.rotate_left(R_512[7][3]) ^ x4;

            // Inject key
            let r = (round * 2 + 1) as usize;
            x0 = x0.wrapping_add(kw[(r + 1) % 9]);
            x1 = x1.wrapping_add(kw[(r + 2) % 9]);
            x2 = x2.wrapping_add(kw[(r + 3) % 9]);
            x3 = x3.wrapping_add(kw[(r + 4) % 9]);
            x4 = x4.wrapping_add(kw[(r + 5) % 9]);
            x5 = x5.wrapping_add(kw[(r + 6) % 9]).wrapping_add(ts[(r + 1) % 3]);
            x6 = x6.wrapping_add(kw[(r + 7) % 9]).wrapping_add(ts[(r + 2) % 3]);
            x7 = x7.wrapping_add(kw[(r + 8) % 9]).wrapping_add(r as u64 + 1);
        }

        x[0] = x0 ^ w[0];
        x[1] = x1 ^ w[1];
        x[2] = x2 ^ w[2];
        x[3] = x3 ^ w[3];
        x[4] = x4 ^ w[4];
        x[5] = x5 ^ w[5];
        x[6] = x6 ^ w[6];
        x[7] = x7 ^ w[7];

        ts[1] &= !4611686018427387904u64;
    }

    t[0] = ts[0];
    t[1] = ts[1];
}

pub fn skein_hash(state: &[u8; 200], output: &mut [u8; 32]) {
    let mut x = SKEIN_512_IV_256;
    let mut t = [0u64, 8070450532247928832u64];

    skein_512_process_block(&mut x, &mut t, state, 3, 64);

    let mut buf = [0u8; 64];
    buf[0..8].copy_from_slice(&state[192..200]);
    t[1] |= 9223372036854775808u64;
    skein_512_process_block(&mut x, &mut t, &buf, 1, 8);

    let buf2 = [0u8; 64];
    t[0] = 0;
    t[1] = 18374686479671623680u64;
    skein_512_process_block(&mut x, &mut t, &buf2, 1, 8);

    for i in 0..4 {
        output[i*8..i*8+8].copy_from_slice(&x[i].to_le_bytes());
    }
}

/// Original Cryptonight v0 hash (no FP32, no xor_shift, 0x80000 iterations).
/// Used for blocks before the Conceal fork.
pub fn cryptonight_v0_hash(ctx: &mut CnContext, input: &[u8], output: &mut [u8; 32]) {
    // Step 1: Keccak
    keccak_sponge(input, &mut ctx.hash_state, 200);
    println!("[DEBUG v0] After Keccak: {:02x?}", &ctx.hash_state[..32]);

    // Step 2: Explode (no xor_shift for v0)
    cn_explode_scratchpad_v0(&ctx.hash_state.clone(), &mut ctx.long_state);
    println!("[DEBUG v0] After explode (lpad first 32): {:02x?}", &ctx.long_state[..32]);

    // Step 3: Inner loop — v0 (no FP32)
    let h = &ctx.hash_state[0..64];
    let h0 = u64::from_le_bytes(h[0..8].try_into().unwrap());
    let h1 = u64::from_le_bytes(h[8..16].try_into().unwrap());
    let h2 = u64::from_le_bytes(h[16..24].try_into().unwrap());
    let h3 = u64::from_le_bytes(h[24..32].try_into().unwrap());
    let h4 = u64::from_le_bytes(h[32..40].try_into().unwrap());
    let h5 = u64::from_le_bytes(h[40..48].try_into().unwrap());
    let h6 = u64::from_le_bytes(h[48..56].try_into().unwrap());
    let h7 = u64::from_le_bytes(h[56..64].try_into().unwrap());

    let mut al0 = h0 ^ h4;
    let mut ah0 = h1 ^ h5;
    let mut bx0 = {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&(h2 ^ h6).to_le_bytes());
        buf[8..16].copy_from_slice(&(h3 ^ h7).to_le_bytes());
        buf
    };
    let mut idx0 = h0 ^ h4;
    let l0 = &mut ctx.long_state;

    for _ in 0..0x80000u32 {
        let idx = (idx0 & MASK as u64) as usize;
        let mut cx: [u8; 16] = l0[idx..idx + 16].try_into().unwrap();

        // AES encrypt (no FP32 for v0)
        let mut key = [0u8; 16];
        key[0..8].copy_from_slice(&al0.to_le_bytes());
        key[8..16].copy_from_slice(&ah0.to_le_bytes());
        aes_round(&mut cx, &key);

        // Store bx0 ^ cx
        for i in 0..16 { l0[idx + i] = bx0[i] ^ cx[i]; }

        idx0 = u64::from_le_bytes(cx[0..8].try_into().unwrap());
        bx0 = cx;

        let idx2 = (idx0 & MASK as u64) as usize;
        let cl = u64::from_le_bytes(l0[idx2..idx2 + 8].try_into().unwrap());
        let ch = u64::from_le_bytes(l0[idx2 + 8..idx2 + 16].try_into().unwrap());

        let product = (idx0 as u128).wrapping_mul(cl as u128);
        let hi = (product >> 64) as u64;
        let lo = product as u64;

        al0 = al0.wrapping_add(hi);
        ah0 = ah0.wrapping_add(lo);

        l0[idx2..idx2 + 8].copy_from_slice(&al0.to_le_bytes());
        l0[idx2 + 8..idx2 + 16].copy_from_slice(&ah0.to_le_bytes());

        ah0 ^= ch;
        al0 ^= cl;
        idx0 = al0;
    }

    // Step 4: Implode (no xor_shift for v0)
    cn_implode_scratchpad_v0(&ctx.long_state.clone(), &mut ctx.hash_state);

    // Step 5: Final Keccak
    keccak_permute_200(&mut ctx.hash_state);
    println!("[DEBUG v0] Before final hash: {:02x?}", &ctx.hash_state[..32]);

    // Step 6: Final hash selection
    match ctx.hash_state[0] & 3 {
        0 => blake256_hash(&ctx.hash_state, output),
        1 => groestl_hash(&ctx.hash_state, output),
        2 => jh_hash(&ctx.hash_state, output),
        _ => skein_hash(&ctx.hash_state, output),
    }
}
fn cn_explode_scratchpad_v0(input: &[u8; 200], output: &mut [u8]) {
    let mut keys = [[0u8; 16]; 10];
    aes_genkey(input[0..32].try_into().unwrap(), &mut keys);

    let mut x = [[0u8; 16]; 8];
    for i in 0..8 {
        x[i].copy_from_slice(&input[64 + i * 16..64 + (i + 1) * 16]);
    }

    let blocks = MEMORY / 16;
    for i in (0..blocks).step_by(8) {
        for k in 0..10 {
            for xi in x.iter_mut() { aes_round(xi, &keys[k]); }
        }
        for j in 0..8 {
            let offset = (i + j) * 16;
            if offset + 16 <= output.len() {
                output[offset..offset + 16].copy_from_slice(&x[j]);
            }
        }
    }
}

fn cn_implode_scratchpad_v0(input: &[u8], output: &mut [u8; 200]) {
    let mut keys = [[0u8; 16]; 10];
    aes_genkey((&output[32..64]).try_into().unwrap(), &mut keys);

    let mut x = [[0u8; 16]; 8];
    for i in 0..8 {
        x[i].copy_from_slice(&output[64 + i * 16..64 + (i + 1) * 16]);
    }

    let blocks = MEMORY / 16;
    for i in (0..blocks).step_by(8) {
        for j in 0..8 {
            let offset = (i + j) * 16;
            for b in 0..16 { x[j][b] ^= input[offset + b]; }
        }
        for k in 0..10 {
            for xi in x.iter_mut() { aes_round(xi, &keys[k]); }
        }
    }

    for i in 0..8 {
        output[64 + i * 16..64 + (i + 1) * 16].copy_from_slice(&x[i]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_conceal_known_hash() {
        // Test against a known Conceal block hash
        // TODO: Add known test vector
    }
}

#[test]
fn test_original_cryptonight_known_vector() {
    let input = hex::decode("6465206f6d6e69627573206475626974616e64756d").unwrap();
    let expected = hex::decode("2f8e3df40bd11f9ac90c743ca8e32bb391da4fb98612aa3b6cdc639ee00b31f5").unwrap();
    
    let mut ctx = CnContext::new();
    let mut output = [0u8; 32];
    cryptonight_v0_hash(&mut ctx, &input, &mut output);

    assert_eq!(output[..], expected[..], 
        "Hash mismatch:\n  got:      {}\n  expected: {}",
        hex::encode(output), hex::encode(expected.as_slice()));
}

#[test]
fn test_keccak_sponge_empty() {
    // Keccak-256 of empty string
    let mut output = [0u8; 200];
    keccak_sponge(b"", &mut output, 32);
    let expected = hex::decode("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470").unwrap();
    assert_eq!(&output[..32], &expected[..], 
        "Keccak-256 of empty string mismatch:\n  got:      {}\n  expected: {}",
        hex::encode(&output[..32]), hex::encode(&expected));
}