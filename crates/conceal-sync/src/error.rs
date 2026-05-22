#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    
    #[error("P2P error: {0}")]
    P2p(#[from] conceal_p2p::error::P2pError),
    
    #[error("Protocol error: {0}")]
    Protocol(String),
}