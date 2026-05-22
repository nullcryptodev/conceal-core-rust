use sha3::{Digest, Keccak256};

/// 32-byte hash type used throughout Cryptonote
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub const NULL: Hash = Hash([0u8; 32]);

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Hash(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, hex::FromHexError> {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(hex_str, &mut bytes)?;
        Ok(Hash(bytes))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl std::fmt::Display for Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

/// cn_fast_hash - Keccak-256 (the primary hashing function in Cryptonote)
pub fn cn_fast_hash(data: &[u8]) -> Hash {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    Hash(hash)
}

/// Merkle tree hash - used for block transaction hashes
pub fn tree_hash(hashes: &[Hash]) -> Hash {
    if hashes.is_empty() {
        return Hash::NULL;
    }
    
    let mut layer: Vec<Hash> = hashes.to_vec();
    
    while layer.len() > 1 {
        let mut next_layer = Vec::with_capacity((layer.len() + 1) / 2);
        
        for chunk in layer.chunks(2) {
            if chunk.len() == 2 {
                let mut data = Vec::with_capacity(64);
                data.extend_from_slice(chunk[0].as_bytes());
                data.extend_from_slice(chunk[1].as_bytes());
                next_layer.push(cn_fast_hash(&data));
            } else {
                next_layer.push(chunk[0]);
            }
        }
        
        layer = next_layer;
    }
    
    layer[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cn_fast_hash() {
        let hash = cn_fast_hash(b"test");
        assert_eq!(hash.to_hex().len(), 64);
    }

    #[test]
    fn test_null_hash() {
        assert_eq!(Hash::NULL.to_hex(), "0000000000000000000000000000000000000000000000000000000000000000");
    }
}