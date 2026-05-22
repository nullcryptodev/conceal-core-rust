pub mod client;
pub mod error;

use conceal_p2p::handshake::{PeerInfo, CONCEAL_NETWORK_ID};
use conceal_p2p::levin::{LevinHeader, read_header, read_payload};
use tokio::net::TcpStream;
use tokio::io::AsyncWriteExt;
use bytes::BytesMut;

/// A connected peer that can sync blocks
pub struct Peer {
    stream: TcpStream,
    pub peer_info: PeerInfo,
    pub remote_height: u32,
    pub remote_top_id: [u8; 32],
}

impl Peer {
    /// Connect to a Conceal seed node and complete handshake
        pub async fn connect(host: &str, port: u16) -> Result<Self, error::SyncError> {
        let stream = TcpStream::connect(format!("{}:{}", host, port)).await?;
        
        let peer_info = PeerInfo {
            version: 1,
            network_id: CONCEAL_NETWORK_ID,
            peer_id: rand::random(),
            my_port: 0,
            local_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        };
        
        let mut stream = stream;
        let remote_info = conceal_p2p::handshake::connect_to_peer(&mut stream, &peer_info).await?;
        
        Ok(Peer {
            stream,
            peer_info,
            remote_height: remote_info.current_height,
            remote_top_id: remote_info.top_id,
        })
    }
    
    /// Wait for the next message from this peer
    pub async fn read_message(&mut self) -> Result<(u32, BytesMut), error::SyncError> {
        let header = read_header(&mut self.stream).await?;
        let payload = read_payload(&mut self.stream, header.size).await?;
        Ok((header.command, payload))
    }
    
    /// Send a message to this peer
    pub async fn send_message(&mut self, command: u32, payload: &[u8], is_notification: bool) -> Result<(), error::SyncError> {
        let header = if is_notification {
            LevinHeader::new_notification(command, payload.len() as u64)
        } else {
            LevinHeader::new_request(command, payload.len() as u64)
        };
        
        let mut header_buf = BytesMut::with_capacity(33);
        header.encode(&mut header_buf);
        
        self.stream.write_all(&header_buf).await?;
        self.stream.write_all(payload).await?;
        self.stream.flush().await?;
        
        Ok(())
    }
}