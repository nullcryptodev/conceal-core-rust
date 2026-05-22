#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("MDBX error: {0}")]
    Mdbx(String),
    
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    
    #[error("Serialization error: {0}")]
    Serialization(String),
    
    #[error("Database not initialized")]
    NotInitialized,
    
    #[error("Block not found: {0}")]
    BlockNotFound(String),
}