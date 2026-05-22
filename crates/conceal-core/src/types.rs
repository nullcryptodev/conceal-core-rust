use crate::hash::Hash;

/// Core sync data exchanged during handshake
#[derive(Debug, Clone)]
pub struct CoreSyncData {
    pub current_height: u32,
    pub top_id: Hash,
}

/// Basic node information
#[derive(Debug, Clone)]
pub struct BasicNodeData {
    pub network_id: [u8; 16],
    pub version: u8,
    pub peer_id: u64,
    pub local_time: u64,
    pub my_port: u32,
}

/// A peer list entry
#[derive(Debug, Clone)]
pub struct PeerlistEntry {
    pub adr: u64,
    pub id: u64,
    pub last_seen: u64,
}

/// Block header (simplified)
#[derive(Debug, Clone)]
pub struct BlockHeader {
    pub major_version: u8,
    pub minor_version: u8,
    pub timestamp: u64,
    pub prev_hash: Hash,
    pub nonce: u32,
}

/// A complete block entry for sync
#[derive(Debug, Clone)]
pub struct BlockCompleteEntry {
    pub block: Vec<u8>,          // Serialized block
    pub txs: Vec<Vec<u8>>,       // Serialized transactions
}

/// Chain response entry
#[derive(Debug, Clone)]
pub struct ChainEntry {
    pub start_height: u32,
    pub total_height: u32,
    pub block_ids: Vec<Hash>,
}