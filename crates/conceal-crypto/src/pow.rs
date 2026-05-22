use sha3::{Digest, Keccak256};
use crate::cryptonight_conceal::{self, CnContext, CONCEAL_FORK_HEIGHT};
use crate::cryptonight_gpu::{self, CnGpuContext};

pub fn cn_fast_hash_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

pub fn cn_conceal_slow_hash_v0(ctx: &mut CnContext, data: &[u8]) -> [u8; 32] {
    let mut output = [0u8; 32];
    cryptonight_conceal::cryptonight_conceal_hash(ctx, data, &mut output);
    output
}

pub fn verify_pow(
    cn_ctx: &mut CnContext,
    gpu_ctx: &mut CnGpuContext,
    block_blob: &[u8],
    difficulty: u64,
    height: u64,
    major_version: u8,
) -> bool {
    if difficulty == 0 {
        return true;
    }
    if height < CONCEAL_FORK_HEIGHT {
        return true;
    }

    let mut hash = [0u8; 32];
    if major_version >= 8 {
        cryptonight_gpu::cryptonight_gpu_hash(gpu_ctx, block_blob, &mut hash);
    } else {
        cryptonight_conceal::cryptonight_conceal_hash(cn_ctx, block_blob, &mut hash);
    }

    let val = u64::from_be_bytes([
        hash[0], hash[1], hash[2], hash[3],
        hash[4], hash[5], hash[6], hash[7],
    ]);
    let target = u64::MAX.checked_div(difficulty).unwrap_or(0);
    val <= target
}