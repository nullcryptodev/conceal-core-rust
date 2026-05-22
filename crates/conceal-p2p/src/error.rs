use std::io;

#[derive(Debug, thiserror::Error)]
pub enum P2pError {
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    
    #[error("Incomplete header")]
    IncompleteHeader,
    
    #[error("Invalid Levin signature")]
    InvalidSignature,
    
    #[error("Unexpected command ID: {0}")]
    UnexpectedCommand(u32),
    
    #[error("Handshake failed: {0}")]
    HandshakeFailed(String),
}