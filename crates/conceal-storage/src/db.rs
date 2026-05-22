use libmdbx::{Database, DatabaseOptions, NoWriteMap, TableFlags, WriteFlags, Mode, ReadWriteOptions};
use crate::error::StorageError;
use std::path::Path;
use conceal_core::hash::Hash as CryptonoteHash;

pub struct BlockchainStorage {
    db: Database<NoWriteMap>,
    cached_top_height: u32,
}

impl BlockchainStorage {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let db = Database::open_with_options(
            path,
            DatabaseOptions {
                max_tables: Some(16),
                mode: Mode::ReadWrite(ReadWriteOptions {
                    max_size: Some(64 * 1024 * 1024 * 1024), // 64GB
                    ..Default::default()
                }),
                ..Default::default()
            }
        )
        .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let txn = db.begin_rw_txn()
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        txn.create_table(Some("heights"), TableFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        txn.create_table(Some("block_heights"), TableFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        txn.create_table(Some("meta"), TableFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        txn.create_table(Some("block_entries"), TableFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        txn.create_table(Some("block_headers"), TableFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        txn.create_table(Some("checkpoints"), TableFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        txn.create_table(Some("transactions"), TableFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        txn.create_table(Some("spent_key_images"), TableFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        txn.commit()
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let cached_top_height = BlockchainStorage::read_top_height(&db)?;
        
        Ok(BlockchainStorage { db, cached_top_height })
    }
    
    fn read_top_height(db: &Database<NoWriteMap>) -> Result<u32, StorageError> {
        let txn = db.begin_ro_txn()
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let meta_table = txn.open_table(Some("meta"))
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let bytes: Vec<u8> = match txn.get(&meta_table, b"top_height") {
            Ok(Some(data)) => data,
            Ok(None) => return Ok(0),
            Err(e) => return Err(StorageError::Mdbx(format!("{:?}", e))),
        };
        
        if bytes.len() >= 4 {
            let height = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            Ok(height)
        } else {
            Ok(0)
        }
    }
    
    pub fn top_height(&self) -> u32 {
        self.cached_top_height
    }
    
    pub fn get_block_hash(&self, height: u32) -> Result<Option<CryptonoteHash>, StorageError> {
        let txn = self.db.begin_ro_txn()
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let heights_table = txn.open_table(Some("heights"))
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        match txn.get::<Vec<u8>>(&heights_table, &height.to_le_bytes()) {
            Ok(Some(bytes)) if bytes.len() == 32 => {
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&bytes);
                Ok(Some(CryptonoteHash(hash)))
            }
            Ok(Some(_)) => Ok(None),
            Ok(None) => Ok(None),
            Err(e) => Err(StorageError::Mdbx(format!("{:?}", e))),
        }
    }
    
    pub fn block_exists(&self, hash: &CryptonoteHash) -> Result<bool, StorageError> {
        let txn = self.db.begin_ro_txn()
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let block_heights_table = txn.open_table(Some("block_heights"))
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        match txn.get::<Vec<u8>>(&block_heights_table, hash.as_bytes()) {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(e) => Err(StorageError::Mdbx(format!("{:?}", e))),
        }
    }
    
    pub fn get_block_height(&self, hash: &CryptonoteHash) -> Result<Option<u32>, StorageError> {
        let txn = self.db.begin_ro_txn()
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let block_heights_table = txn.open_table(Some("block_heights"))
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        match txn.get::<Vec<u8>>(&block_heights_table, hash.as_bytes()) {
            Ok(Some(bytes)) if bytes.len() >= 4 => {
                let height = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                Ok(Some(height))
            }
            Ok(Some(_)) => Ok(None),
            Ok(None) => Ok(None),
            Err(e) => Err(StorageError::Mdbx(format!("{:?}", e))),
        }
    }
    
    pub fn push_complete_block(
        &mut self,
        height: u32,
        hash: &CryptonoteHash,
        serialized_entry: &[u8],
        header: &crate::types::BlockHeaderPOD,
    ) -> Result<(), StorageError> {
        let txn = self.db.begin_rw_txn()
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let heights_table = txn.open_table(Some("heights"))
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        let block_heights_table = txn.open_table(Some("block_heights"))
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        let block_entries_table = txn.open_table(Some("block_entries"))
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        let block_headers_table = txn.open_table(Some("block_headers"))
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        let meta_table = txn.open_table(Some("meta"))
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        txn.put(&heights_table, &height.to_le_bytes(), hash.as_bytes(), WriteFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        txn.put(&block_heights_table, hash.as_bytes(), &height.to_le_bytes(), WriteFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let height_key = format!("be_{:08}", height);
        txn.put(&block_entries_table, height_key.as_bytes(), serialized_entry, WriteFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let hdr_bytes = header_to_bytes(header);
        let hdr_key = format!("hdr_{:08}", height);
        txn.put(&block_headers_table, hdr_key.as_bytes(), &hdr_bytes, WriteFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        txn.put(&meta_table, b"top_height", &height.to_le_bytes(), WriteFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        txn.commit()
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        if height > self.cached_top_height {
            self.cached_top_height = height;
        }
        
        Ok(())
    }
    
    pub fn set_initialized(&self) -> Result<(), StorageError> {
        let txn = self.db.begin_rw_txn()
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let meta_table = txn.open_table(Some("meta"))
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        txn.put(&meta_table, b"initialized", &[1u8], WriteFlags::empty())
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        txn.commit()
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        Ok(())
    }
    
    pub fn is_initialized(&self) -> Result<bool, StorageError> {
        let txn = self.db.begin_ro_txn()
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        let meta_table = txn.open_table(Some("meta"))
            .map_err(|e| StorageError::Mdbx(format!("{:?}", e)))?;
        
        match txn.get::<Vec<u8>>(&meta_table, b"initialized") {
            Ok(Some(_)) => Ok(true),
            Ok(None) => Ok(false),
            Err(e) => Err(StorageError::Mdbx(format!("{:?}", e))),
        }
    }
}

fn header_to_bytes(hdr: &crate::types::BlockHeaderPOD) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&hdr.major_version.to_le_bytes());
    buf.extend_from_slice(&hdr.minor_version.to_le_bytes());
    buf.extend_from_slice(&hdr.timestamp.to_le_bytes());
    buf.extend_from_slice(hdr.prev_hash.as_bytes());
    buf.extend_from_slice(&hdr.nonce.to_le_bytes());
    buf.extend_from_slice(&hdr.height.to_le_bytes());
    buf.extend_from_slice(&hdr.cumulative_difficulty.to_le_bytes());
    buf.extend_from_slice(hdr.block_hash.as_bytes());
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use conceal_core::hash::Hash as CryptonoteHash;

    #[test]
    fn test_open_and_store_block() {
        let dir = tempdir().unwrap();
        let mut storage = BlockchainStorage::open(dir.path()).unwrap();
        
        assert_eq!(storage.top_height(), 0);
        assert!(!storage.is_initialized().unwrap());
        
        storage.set_initialized().unwrap();
        assert!(storage.is_initialized().unwrap());
        
        let hash = CryptonoteHash([0xAA; 32]);
        let header = crate::types::BlockHeaderPOD {
            major_version: 1,
            minor_version: 0,
            timestamp: 1234567890,
            prev_hash: CryptonoteHash([0x00; 32]),
            nonce: 0,
            height: 1,
            cumulative_difficulty: 1000,
            block_hash: hash,
        };
        
        storage.push_complete_block(1, &hash, b"dummy_block_data", &header).unwrap();
        assert_eq!(storage.top_height(), 1);
        assert!(storage.block_exists(&hash).unwrap());
        
        let retrieved_hash = storage.get_block_hash(1).unwrap();
        assert_eq!(retrieved_hash, Some(hash));
        
        let retrieved_height = storage.get_block_height(&hash).unwrap();
        assert_eq!(retrieved_height, Some(1));
    }
}