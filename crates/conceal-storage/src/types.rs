use conceal_core::hash::Hash;

/// Block header persisted to storage (POD - plain old data)
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct BlockHeaderPOD {
    pub major_version: u8,
    pub minor_version: u8,
    pub timestamp: u64,
    pub prev_hash: Hash,
    pub nonce: u32,
    pub height: u32,
    pub cumulative_difficulty: u64,
    pub block_hash: Hash,
}

/// Reference to an output in a block
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct OutputRef {
    pub block_height: u32,
    pub tx_index: u32,
    pub output_index: u16,
}

/// Full wallet output information
#[derive(Debug, Clone)]
pub struct WalletOutputInfo {
    pub block_height: u32,
    pub tx_hash: Hash,
    pub amount: u64,
    pub output_index: u16,
    pub output_key: [u8; 32],
    pub tx_public_key: [u8; 32],
}

/// Key image owner tracking
#[derive(Debug, Clone)]
pub struct KeyImageOwner {
    pub tx_pub_key: [u8; 32],
    pub spent_height: u32,
}

/// Tracks when a tx public key was first and last seen
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct TxPubKeySeen {
    pub first_seen: u32,
    pub last_seen: u32,
}

/// Checkpoint entry
#[derive(Debug, Clone)]
pub struct CheckpointEntry {
    pub height: u32,
    pub hash: Hash,
}