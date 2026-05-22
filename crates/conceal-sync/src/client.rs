use crate::Peer;
use crate::error::SyncError;

/// Sync client - manages block synchronization with peers
pub struct SyncClient {
    peers: Vec<Peer>,
}

impl SyncClient {
    pub fn new() -> Self {
        SyncClient { peers: Vec::new() }
    }
    
    /// Add a peer by connecting to a seed node
    pub async fn add_seed(&mut self, host: &str, port: u16) -> Result<(), SyncError> {
        let peer = Peer::connect(host, port).await?;
        println!("Connected to {}:{}, remote height: {}", 
            host, port, peer.remote_height);
        self.peers.push(peer);
        Ok(())
    }
    
    /// Listen for messages from all peers
    pub async fn listen(&mut self) -> Result<(), SyncError> {
        if self.peers.is_empty() {
            return Err(SyncError::Protocol("No peers connected".into()));
        }
        
        // For now, just listen on the first peer
        let peer = &mut self.peers[0];
        
        loop {
            match peer.read_message().await {
                Ok((command, payload)) => {
                    println!("Received command {} ({} bytes)", command, payload.len());
                    
                    match command {
                        2001 => println!("  NOTIFY_NEW_BLOCK"),
                        2002 => println!("  NOTIFY_NEW_TRANSACTIONS"),
                        2004 => println!("  NOTIFY_NEW_LITE_BLOCK"),
                        2006 => println!("  NOTIFY_REQUEST_CHAIN"),
                        2008 => println!("  NOTIFY_REQUEST_GET_OBJECTS"),
                        _ => println!("  Unknown command"),
                    }
                }
                Err(e) => {
                    println!("Read error: {}", e);
                    break;
                }
            }
        }
        
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_sync_client_connect() {
        let mut client = SyncClient::new();
        match client.add_seed("seed1.conceal.network", 15000).await {
            Ok(()) => println!("Successfully connected to seed!"),
            Err(e) => println!("Failed: {}", e),
        }
    }

        #[tokio::test]
    async fn test_request_chain() {
        use conceal_p2p::handshake::{build_request_chain, NOTIFY_REQUEST_CHAIN_ID, CONCEAL_GENESIS_HASH};
        
        let mut client = SyncClient::new();
        client.add_seed("seed1.conceal.network", 15000).await.unwrap();
        
        let peer = &mut client.peers[0];
        
        // First, read any pending messages (like NOTIFY_REQUEST_GET_OBJECTS)
        println!("Checking for pending messages...");
        match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            peer.read_message()
        ).await {
            Ok(Ok((cmd, payload))) => {
                println!("Got pending command: {} ({} bytes)", cmd, payload.len());
                if !payload.is_empty() {
                    println!("Payload: {:02x?}", &payload[..std::cmp::min(64, payload.len())]);
                }
            }
            _ => println!("No pending messages"),
        }
        
        // Now request chain
        let request = build_request_chain(&[CONCEAL_GENESIS_HASH]);
        peer.send_message(NOTIFY_REQUEST_CHAIN_ID, &request, false).await.unwrap();
        println!("Sent NOTIFY_REQUEST_CHAIN");
        
        // Read response
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            peer.read_message()
        ).await {
            Ok(Ok((command, payload))) => {
                println!("Response command: {}", command);
                println!("Payload size: {} bytes", payload.len());
                println!("First 200 bytes: {:02x?}", &payload[..std::cmp::min(200, payload.len())]);
            }
            Ok(Err(e)) => println!("Error: {}", e),
            Err(_) => println!("Timeout"),
        }
    }
}