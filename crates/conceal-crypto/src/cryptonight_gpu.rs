//! Pure Rust implementation of Cryptonight-GPU (cn_v3_hash_t) for Conceal Network.
//!
//! This is cn_slow_hash<2MB, 0xC000, 2> — used for blocks with majorVersion >= 8.
//! Fundamentally different from the CRYPTONIGHT_CONCEAL variant.
//!
//! Key differences from the v7 Conceal variant:
//! - ITER = 0xC000 (49,152) instead of 0x40000
//! - Scratchpad expanded via Keccak (generate_512), not AES
//! - Inner loop operates on 4 indices with complex FP32 math (sub_round/round_compute)
//! - Implode uses AES with xor_shift
//! - Final output is direct memcpy from hash state, no Blake/Groestl/JH/Skein

use std::alloc::{alloc, Layout};

// ─── Keccak-f[1600] ─────────────────────────────────────────────────────────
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

fn keccakf(st: &mut [u64; 25]) {
    let mut bc = [0u64; 5];
    for round in 0..24 {
        // Theta
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }

        // Rho Pi
        let mut t = st[1];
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

fn keccak_sponge(input: &[u8], output: &mut [u8], mdlen: usize) {
    let rsiz = if mdlen == 200 { 136 } else { 200 - 2 * mdlen };
    let rsizw = rsiz / 8;
    
    let mut st = [0u64; 25];
    let mut in_ptr = input;
    let mut inlen = input.len();
    
    while inlen >= rsiz {
        for i in 0..rsizw {
            st[i] ^= u64::from_le_bytes(in_ptr[i*8..(i+1)*8].try_into().unwrap());
        }
        keccakf(&mut st);
        inlen -= rsiz;
        in_ptr = &in_ptr[rsiz..];
    }
    
    let mut temp = [0u8; 200];
    temp[..inlen].copy_from_slice(in_ptr);
    temp[inlen] = 1;
    temp[rsiz - 1] |= 0x80;
    
    for i in 0..rsizw {
        st[i] ^= u64::from_le_bytes(temp[i*8..(i+1)*8].try_into().unwrap());
    }
    
    keccakf(&mut st);
    
    for i in 0..mdlen {
        output[i] = (st[i / 8] >> ((i % 8) * 8)) as u8;
    }
}

// ─── Constants ───────────────────────────────────────────────────────────────

pub const MEMORY: usize = 2 * 1024 * 1024;
const MASK: usize = ((MEMORY - 1) >> 6) << 6;
const ITER: usize = 0xC000; // 49,152

// ─── Context ─────────────────────────────────────────────────────────────────

pub struct CnGpuContext {
    pub long_state: Vec<u8>,
    pub hash_state: [u8; 200],
}

impl CnGpuContext {
    pub fn new() -> Self {
        let layout = Layout::from_size_align(MEMORY, 2097152)
            .expect("Failed to create layout for Cryptonight-GPU scratchpad");
        let long_state = unsafe {
            let ptr = alloc(layout);
            if ptr.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            Vec::from_raw_parts(ptr, MEMORY, MEMORY)
        };
        Self { long_state, hash_state: [0u8; 200] }
    }
}

// ─── AES Helpers ─────────────────────────────────────────────────────────────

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

// AES lookup tables
const SAES_TABLE: [[u32; 256]; 4] = {
    let mut table = [[0u32; 256]; 4];
    let mut i = 0;
    while i < 256 {
        let p = SBOX[i];
        let f2 = ((p << 1) ^ (((p >> 7) & 1) * 0x1b)) as u32;
        let f3 = (f2 ^ p as u32) as u32;
        table[0][i] = (f2) | (p as u32) << 8 | (p as u32) << 16 | (f3) << 24;
        table[1][i] = (f3) | (f2) << 8 | (p as u32) << 16 | (p as u32) << 24;
        table[2][i] = (p as u32) | (f3) << 8 | (f2) << 16 | (p as u32) << 24;
        table[3][i] = (p as u32) | (p as u32) << 8 | (f3) << 16 | (f2) << 24;
        i += 1;
    }
    table
};

fn sub_word(key: u32) -> u32 {
    (SBOX[(key >> 24) as usize] as u32) << 24
        | (SBOX[((key >> 16) & 0xff) as usize] as u32) << 16
        | (SBOX[((key >> 8) & 0xff) as usize] as u32) << 8
        | (SBOX[(key & 0xff) as usize] as u32)
}

fn rotr(value: u32, amount: u32) -> u32 {
    (value >> amount) | (value << ((32 - amount) & 31))
}

fn sl_xor(x: &mut [u32; 4]) {
    x[1] ^= x[0];
    x[2] ^= x[1];
    x[3] ^= x[2];
}

fn soft_aes_genkey_sub(rcon: u8, xout0: &mut [u32; 4], xout2: &mut [u32; 4]) {
    sl_xor(xout0);
    xout0[0] ^= rotr(sub_word(xout2[3]), 8) ^ rcon as u32;
    xout0[1] ^= rotr(sub_word(xout2[3]), 8) ^ rcon as u32;
    xout0[2] ^= rotr(sub_word(xout2[3]), 8) ^ rcon as u32;
    xout0[3] ^= rotr(sub_word(xout2[3]), 8) ^ rcon as u32;
    sl_xor(xout2);
    let sw = sub_word(xout0[3]);
    xout2[0] ^= sw;
    xout2[1] ^= sw;
    xout2[2] ^= sw;
    xout2[3] ^= sw;
}

fn aes_genkey(memory: &[u8; 32], keys: &mut [[u32; 4]; 10]) {
    let mut xout0 = [0u32; 4];
    let mut xout2 = [0u32; 4];
    for i in 0..4 {
        xout0[i] = u32::from_le_bytes(memory[i*4..(i+1)*4].try_into().unwrap());
        xout2[i] = u32::from_le_bytes(memory[16 + i*4..16 + (i+1)*4].try_into().unwrap());
    }
    keys[0] = xout0;
    keys[1] = xout2;

    soft_aes_genkey_sub(0x01, &mut xout0, &mut xout2);
    keys[2] = xout0; keys[3] = xout2;
    soft_aes_genkey_sub(0x02, &mut xout0, &mut xout2);
    keys[4] = xout0; keys[5] = xout2;
    soft_aes_genkey_sub(0x04, &mut xout0, &mut xout2);
    keys[6] = xout0; keys[7] = xout2;
    soft_aes_genkey_sub(0x08, &mut xout0, &mut xout2);
    keys[8] = xout0; keys[9] = xout2;
}

fn aes_round(val: &mut [u32; 4], key: &[u32; 4]) {
    let x0 = val[0]; let x1 = val[1]; let x2 = val[2]; let x3 = val[3];
    val[0] = SAES_TABLE[0][(x0 & 0xff) as usize]
        ^ SAES_TABLE[1][((x1 >> 8) & 0xff) as usize]
        ^ SAES_TABLE[2][((x2 >> 16) & 0xff) as usize]
        ^ SAES_TABLE[3][(x3 >> 24) as usize]
        ^ key[0];
    val[1] = SAES_TABLE[0][(x1 & 0xff) as usize]
        ^ SAES_TABLE[1][((x2 >> 8) & 0xff) as usize]
        ^ SAES_TABLE[2][((x3 >> 16) & 0xff) as usize]
        ^ SAES_TABLE[3][(x0 >> 24) as usize]
        ^ key[1];
    val[2] = SAES_TABLE[0][(x2 & 0xff) as usize]
        ^ SAES_TABLE[1][((x3 >> 8) & 0xff) as usize]
        ^ SAES_TABLE[2][((x0 >> 16) & 0xff) as usize]
        ^ SAES_TABLE[3][(x1 >> 24) as usize]
        ^ key[2];
    val[3] = SAES_TABLE[0][(x3 & 0xff) as usize]
        ^ SAES_TABLE[1][((x0 >> 8) & 0xff) as usize]
        ^ SAES_TABLE[2][((x1 >> 16) & 0xff) as usize]
        ^ SAES_TABLE[3][(x2 >> 24) as usize]
        ^ key[3];
}

fn xor_shift(x: &mut [[u32; 4]; 8]) {
    let tmp = x[0];
    for i in 0..7 {
        for j in 0..4 { x[i][j] ^= x[i+1][j]; }
    }
    for j in 0..4 { x[7][j] ^= tmp[j]; }
}

fn load_128(buf: &[u8]) -> [u32; 4] {
    [u32::from_le_bytes(buf[0..4].try_into().unwrap()),
     u32::from_le_bytes(buf[4..8].try_into().unwrap()),
     u32::from_le_bytes(buf[8..12].try_into().unwrap()),
     u32::from_le_bytes(buf[12..16].try_into().unwrap())]
}

fn store_128(val: &[u32; 4], buf: &mut [u8]) {
    buf[0..4].copy_from_slice(&val[0].to_le_bytes());
    buf[4..8].copy_from_slice(&val[1].to_le_bytes());
    buf[8..12].copy_from_slice(&val[2].to_le_bytes());
    buf[12..16].copy_from_slice(&val[3].to_le_bytes());
}

// ─── Scratchpad expansion via Keccak (generate_512) ────────────────────────

fn generate_512(idx: u64, hash_state: &[u64; 25], output: &mut [u8; 512]) {
    let mut hash = *hash_state;
    hash[0] ^= idx;
    keccakf(&mut hash);

    let mut out_bytes = [0u8; 200];
    for i in 0..25 {
        out_bytes[i*8..(i+1)*8].copy_from_slice(&hash[i].to_le_bytes());
    }
    output[0..160].copy_from_slice(&out_bytes[0..160]);

    keccakf(&mut hash);
    for i in 0..25 {
        out_bytes[i*8..(i+1)*8].copy_from_slice(&hash[i].to_le_bytes());
    }
    output[160..336].copy_from_slice(&out_bytes[0..176]);

    keccakf(&mut hash);
    for i in 0..25 {
        out_bytes[i*8..(i+1)*8].copy_from_slice(&hash[i].to_le_bytes());
    }
    output[336..512].copy_from_slice(&out_bytes[0..176]);
}

fn explode_scratchpad_3(hash_state: &[u64; 25], long_state: &mut [u8]) {
    let blocks = MEMORY / 512;
    for i in 0..blocks {
        let mut block = [0u8; 512];
        generate_512(i as u64, hash_state, &mut block);
        long_state[i * 512..(i + 1) * 512].copy_from_slice(&block);
    }
}

// ─── Implode scratchpad (hardware/software hybrid with xor_shift) ───────────

fn implode_scratchpad_hard(long_state: &[u8], hash_state: &mut [u8; 200]) {
    let mut keys = [[0u32; 4]; 10];
    aes_genkey(hash_state[32..64].try_into().unwrap(), &mut keys);

    let mut x: [[u32; 4]; 8] = Default::default();
    for i in 0..8 {
        x[i] = load_128(&hash_state[64 + i*16..64 + (i+1)*16]);
    }

    let num_blocks = MEMORY / 128;
    for i in 0..num_blocks {
        for j in 0..8 {
            let val = load_128(&long_state[i*128 + j*16..i*128 + (j+1)*16]);
            for k in 0..4 { x[j][k] ^= val[k]; }
        }
        for key in &keys {
            for xi in x.iter_mut() { aes_round(xi, key); }
        }
        xor_shift(&mut x);
    }

    for i in 0..num_blocks {
        for j in 0..8 {
            let val = load_128(&long_state[i*128 + j*16..i*128 + (j+1)*16]);
            for k in 0..4 { x[j][k] ^= val[k]; }
        }
        for key in &keys {
            for xi in x.iter_mut() { aes_round(xi, key); }
        }
        xor_shift(&mut x);
    }

    for _ in 0..16 {
        for key in &keys {
            for xi in x.iter_mut() { aes_round(xi, key); }
        }
        xor_shift(&mut x);
    }

    for i in 0..8 {
        store_128(&x[i], &mut hash_state[64 + i*16..64 + (i+1)*16]);
    }
}

// ─── Inner Hash 3 (the GPU FP32 loop) ──────────────────────────────────────

fn fma_break(x: f32) -> f32 {
    f32::from_bits((x.to_bits() & 0xFEFFFFFF) | 0x00800000)
}

fn sub_round(n0: f32, n1: f32, n2: f32, n3: f32, rnd_c: f32, n: &mut f32, d: &mut f32, c: &mut f32) {
    let ln1 = n1 + *c;
    let mut nn = n0 * *c;
    nn = ln1 * (nn * nn);
    nn = fma_break(nn);
    *n += nn;

    let ln3 = n3 - *c;
    let mut dd = n2 * *c;
    dd = ln3 * (dd * dd);
    dd = fma_break(dd);
    *d += dd;

    *c += rnd_c;
    *c += 0.734375f32;
    let r = nn + dd;
    let r = f32::from_bits((r.to_bits() & 0x807FFFFF) | 0x40000000);
    *c += r;
}

fn round_compute(n0: f32, n1: f32, n2: f32, n3: f32, rnd_c: f32, c: &mut f32, r: &mut f32) {
    let mut n = 0.0f32;
    let mut d = 0.0f32;

    sub_round(n0, n1, n2, n3, rnd_c, &mut n, &mut d, c);
    sub_round(n1, n2, n3, n0, rnd_c, &mut n, &mut d, c);
    sub_round(n2, n3, n0, n1, rnd_c, &mut n, &mut d, c);
    sub_round(n3, n0, n1, n2, rnd_c, &mut n, &mut d, c);
    sub_round(n3, n2, n1, n0, rnd_c, &mut n, &mut d, c);
    sub_round(n2, n1, n0, n3, rnd_c, &mut n, &mut d, c);
    sub_round(n1, n0, n3, n2, rnd_c, &mut n, &mut d, c);
    sub_round(n0, n3, n2, n1, rnd_c, &mut n, &mut d, c);

    d = f32::from_bits((d.to_bits() & 0xFF7FFFFF) | 0x40000000);
    *r += n / d;
}

fn single_compute(
    add: bool,
    n0: f32, n1: f32, n2: f32, n3: f32, cnt: f32, rnd_c: f32, sum: &mut f32,
) -> i32 {
    let mut c = cnt;
    let mut r = 0.0f32;

    round_compute(n0, n1, n2, n3, rnd_c, &mut c, &mut r);
    round_compute(n0, n1, n2, n3, rnd_c, &mut c, &mut r);
    round_compute(n0, n1, n2, n3, rnd_c, &mut c, &mut r);
    round_compute(n0, n1, n2, n3, rnd_c, &mut c, &mut r);

    r = f32::from_bits((r.to_bits() & 0x807FFFFF) | 0x40000000);

    if add { *sum += r; } else { *sum = r; }

    (r * 536870880.0f32) as i32
}

fn single_compute_wrap(
    rot: usize, add: bool,
    n0: f32, n1: f32, n2: f32, n3: f32, cnt: f32, rnd_c: f32,
    sum: &mut f32, out: &mut i32,
) {
    let mut r = single_compute(add, n0, n1, n2, n3, cnt, rnd_c, sum);
    if rot != 0 {
      r = (((r as u32) << (16 - rot)) | ((r as u32) >> rot)) as i32;
    }
    *out ^= r as i32;
}

fn inner_hash_3(long_state: &mut [u8], hash_state: &[u8; 200]) {
    let s = (hash_state[0] as u32) >> 8;
    let mut idx0 = (s as usize & MASK) as usize;
    let mut idx1 = (s as usize & MASK) + 16;
    let mut idx2 = (s as usize & MASK) + 32;
    let mut idx3 = (s as usize & MASK) + 48;
    let mut sum0 = 0.0f32;

    for _ in 0..ITER {
        let v0 = [
            i32::from_le_bytes(long_state[idx0..idx0+4].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx0+4..idx0+8].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx0+8..idx0+12].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx0+12..idx0+16].try_into().unwrap()),
        ];
        let v1 = [
            i32::from_le_bytes(long_state[idx1..idx1+4].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx1+4..idx1+8].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx1+8..idx1+12].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx1+12..idx1+16].try_into().unwrap()),
        ];
        let v2 = [
            i32::from_le_bytes(long_state[idx2..idx2+4].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx2+4..idx2+8].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx2+8..idx2+12].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx2+12..idx2+16].try_into().unwrap()),
        ];
        let v3 = [
            i32::from_le_bytes(long_state[idx3..idx3+4].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx3+4..idx3+8].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx3+8..idx3+12].try_into().unwrap()),
            i32::from_le_bytes(long_state[idx3+12..idx3+16].try_into().unwrap()),
        ];

        let n0 = [v0[0] as f32, v0[1] as f32, v0[2] as f32, v0[3] as f32];
        let n1 = [v1[0] as f32, v1[1] as f32, v1[2] as f32, v1[3] as f32];
        let n2 = [v2[0] as f32, v2[1] as f32, v2[2] as f32, v2[3] as f32];
        let n3 = [v3[0] as f32, v3[1] as f32, v3[2] as f32, v3[3] as f32];

        let rc = sum0;
        let mut suma: f32;
        let mut sumb: f32;
        let mut sum1: f32;
        let mut sum2: f32;
        let mut sum3: f32;

        let mut out: i32 = 0;
        let mut out2: i32;

        // idx0
        suma = 0.0; sumb = 0.0; out = 0;
        single_compute_wrap(0, false, n0[0], n0[1], n0[2], n0[3], 1.3437500, rc, &mut suma, &mut out);
        single_compute_wrap(1, true,  n0[0], n0[2], n0[3], n0[1], 1.2812500, rc, &mut suma, &mut out);
        single_compute_wrap(2, false, n0[0], n0[3], n0[1], n0[2], 1.3593750, rc, &mut sumb, &mut out);
        single_compute_wrap(3, true,  n0[0], n0[3], n0[2], n0[1], 1.3671875, rc, &mut sumb, &mut out);
        sum0 = suma + sumb;
        let new0 = (v0[0] ^ out).to_le_bytes();
        long_state[idx0..idx0+4].copy_from_slice(&new0);
        let new1 = (v0[1] ^ out).to_le_bytes();
        long_state[idx0+4..idx0+8].copy_from_slice(&new1);
        let new2 = (v0[2] ^ out).to_le_bytes();
        long_state[idx0+8..idx0+12].copy_from_slice(&new2);
        let new3 = (v0[3] ^ out).to_le_bytes();
        long_state[idx0+12..idx0+16].copy_from_slice(&new3);
        out2 = out;

        // idx1
        suma = 0.0; sumb = 0.0; out = 0;
        single_compute_wrap(0, false, n1[0], n1[1], n1[2], n1[3], 1.4296875, rc, &mut suma, &mut out);
        single_compute_wrap(1, true,  n1[0], n1[2], n1[3], n1[1], 1.3984375, rc, &mut suma, &mut out);
        single_compute_wrap(2, false, n1[0], n1[3], n1[1], n1[2], 1.3828125, rc, &mut sumb, &mut out);
        single_compute_wrap(3, true,  n1[0], n1[3], n1[2], n1[1], 1.3046875, rc, &mut sumb, &mut out);
        sum1 = suma + sumb;
        long_state[idx1..idx1+16].copy_from_slice(
            &((v1[0] ^ out).to_le_bytes()).iter()
                .chain(&(v1[1] ^ out).to_le_bytes())
                .chain(&(v1[2] ^ out).to_le_bytes())
                .chain(&(v1[3] ^ out).to_le_bytes())
                .copied().collect::<Vec<u8>>()
        );
        out2 ^= out;

        // idx2
        suma = 0.0; sumb = 0.0; out = 0;
        single_compute_wrap(0, false, n2[0], n2[1], n2[2], n2[3], 1.4140625, rc, &mut suma, &mut out);
        single_compute_wrap(1, true,  n2[0], n2[2], n2[3], n2[1], 1.2734375, rc, &mut suma, &mut out);
        single_compute_wrap(2, false, n2[0], n2[3], n2[1], n2[2], 1.2578125, rc, &mut sumb, &mut out);
        single_compute_wrap(3, true,  n2[0], n2[3], n2[2], n2[1], 1.2890625, rc, &mut sumb, &mut out);
        sum2 = suma + sumb;
        long_state[idx2..idx2+16].copy_from_slice(
            &((v2[0] ^ out).to_le_bytes()).iter()
                .chain(&(v2[1] ^ out).to_le_bytes())
                .chain(&(v2[2] ^ out).to_le_bytes())
                .chain(&(v2[3] ^ out).to_le_bytes())
                .copied().collect::<Vec<u8>>()
        );
        out2 ^= out;

        // idx3
        suma = 0.0; sumb = 0.0; out = 0;
        single_compute_wrap(0, false, n3[0], n3[1], n3[2], n3[3], 1.3203125, rc, &mut suma, &mut out);
        single_compute_wrap(1, true,  n3[0], n3[2], n3[3], n3[1], 1.3515625, rc, &mut suma, &mut out);
        single_compute_wrap(2, false, n3[0], n3[3], n3[1], n3[2], 1.3359375, rc, &mut sumb, &mut out);
        single_compute_wrap(3, true,  n3[0], n3[3], n3[2], n3[1], 1.4609375, rc, &mut sumb, &mut out);
        sum3 = suma + sumb;
        long_state[idx3..idx3+16].copy_from_slice(
            &((v3[0] ^ out).to_le_bytes()).iter()
                .chain(&(v3[1] ^ out).to_le_bytes())
                .chain(&(v3[2] ^ out).to_le_bytes())
                .chain(&(v3[3] ^ out).to_le_bytes())
                .copied().collect::<Vec<u8>>()
        );
        out2 ^= out;

        sum0 += sum1;
        sum2 += sum3;
        sum0 += sum2;

        sum0 = f32::from_bits(sum0.to_bits() & 0x7fffffff);
        let n = (sum0 * 16777216.0f32) as i32;
        let mut v0 = n ^ out2;
        let v1 = v0.swap_bytes();
        v0 ^= v1;
        let v1 = (v0 & 0xffff) | ((v0 & 0xffff) << 16);
        v0 ^= v1;
        sum0 /= 64.0f32;

        let new_idx = (v0 as u32 as usize) & MASK;
        idx0 = new_idx;
        idx1 = new_idx + 16;
        idx2 = new_idx + 32;
        idx3 = new_idx + 48;
    }
}

// ─── Main Hash Function ─────────────────────────────────────────────────────

pub fn cryptonight_gpu_hash(ctx: &mut CnGpuContext, input: &[u8], output: &mut [u8; 32]) {
    // Step 1: Keccak sponge
    keccak_sponge(input, &mut ctx.hash_state, 200);

    // Step 2: Explode scratchpad via Keccak
    let mut lanes = [0u64; 25];
    for i in 0..25 {
        lanes[i] = u64::from_le_bytes(ctx.hash_state[i*8..(i+1)*8].try_into().unwrap());
    }
    explode_scratchpad_3(&lanes, &mut ctx.long_state);

    // Step 3: Inner hash
    let hash_state_copy = ctx.hash_state;
    inner_hash_3(&mut ctx.long_state, &hash_state_copy);

    // Step 4: Implode
    implode_scratchpad_hard(&ctx.long_state.clone(), &mut ctx.hash_state);

    // Step 5: Final Keccak
    let mut lanes = [0u64; 25];
    for i in 0..25 {
        lanes[i] = u64::from_le_bytes(ctx.hash_state[i*8..(i+1)*8].try_into().unwrap());
    }
    keccakf(&mut lanes);
    for i in 0..25 {
        ctx.hash_state[i*8..(i+1)*8].copy_from_slice(&lanes[i].to_le_bytes());
    }

    // Step 6: Direct memcpy (no hash selection)
    output.copy_from_slice(&ctx.hash_state[0..32]);
}