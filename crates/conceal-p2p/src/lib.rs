pub mod levin;
pub mod handshake;
pub mod error;

use error::P2pError;
use tokio::net::TcpStream;

/// Connect to a Conceal peer and complete the P2P handshake
pub async fn connect(host: &str, port: u16) -> Result<TcpStream, P2pError> {
    let addr = format!("{}:{}", host, port);
    let stream = TcpStream::connect(&addr).await?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpStream;
    use tokio::io::AsyncWriteExt;
    use bytes::BytesMut;
    use crate::levin::LevinHeader;
    use crate::handshake::{COMMAND_HANDSHAKE_ID, PeerInfo, build_handshake_payload};

    #[tokio::test]
    async fn test_connect_to_seed() {
        let result = TcpStream::connect("seed1.conceal.network:15000").await;
        match result {
            Ok(_) => println!("Connected!"),
            Err(e) => println!("Connection failed: {}", e),
        }
    }

    #[tokio::test]
    async fn test_empty_handshake() {
        use tokio::io::AsyncReadExt;
        
        let mut stream = TcpStream::connect("seed1.conceal.network:15000").await.unwrap();
        
        let header = LevinHeader::new_request(COMMAND_HANDSHAKE_ID, 0);
        let mut header_buf = BytesMut::with_capacity(33);
        header.encode(&mut header_buf);
        
        stream.write_all(&header_buf).await.unwrap();
        stream.flush().await.unwrap();
        
        let mut raw_response = vec![0u8; 4096];
        match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read(&mut raw_response)
        ).await {
            Ok(Ok(n)) if n > 0 => {
                println!("Got {} bytes with empty payload!", n);
                println!("Raw: {:02x?}", &raw_response[..std::cmp::min(n, 128)]);
            }
            Ok(Ok(_)) => println!("Closed"),
            Ok(Err(e)) => println!("Error: {}", e),
            Err(_) => println!("Timeout"),
        }
    }

    #[tokio::test]
    async fn test_raw_connection() {
        use tokio::io::AsyncReadExt;
        
        let mut stream = TcpStream::connect("seed1.conceal.network:15000").await.unwrap();
        println!("Connected to seed1:15000");
        
        let mut buf = vec![0u8; 1024];
        match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read(&mut buf)
        ).await {
            Ok(Ok(n)) if n > 0 => {
                println!("Peer sent {} bytes without us sending anything!", n);
                println!("Data: {:02x?}", &buf[..n]);
            }
            Ok(Ok(_)) => println!("Connection closed without data"),
            Ok(Err(e)) => println!("Read error: {}", e),
            Err(_) => println!("Timeout - peer didn't initiate"),
        }
    }

    #[tokio::test]
    async fn test_handshake_with_genesis() {
        use tokio::io::AsyncReadExt;
        
        let mut stream = TcpStream::connect("seed1.conceal.network:15000").await.unwrap();
        
        let peer_info = PeerInfo {
            version: 1,
            network_id: crate::handshake::CONCEAL_NETWORK_ID,
            peer_id: rand::random(),
            my_port: 15000,
            local_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        };
        
        let genesis_hash: [u8; 32] = [
            0xb9, 0xdc, 0x43, 0x2e, 0x56, 0xe3, 0x7b, 0x52,
            0x77, 0x19, 0x70, 0xce, 0x01, 0x4d, 0xd2, 0x3f,
            0xda, 0x51, 0x7c, 0xfd, 0x4f, 0xc5, 0xa9, 0xb2,
            0x96, 0xf1, 0x95, 0x4b, 0x7d, 0x45, 0x05, 0xde,
        ];
        
        let payload = crate::handshake::build_handshake_payload_with_sync(
            &peer_info,
            1,
            &genesis_hash,
        );
        
        println!("Payload size: {} bytes", payload.len());
        
        let header = LevinHeader::new_request(COMMAND_HANDSHAKE_ID, payload.len() as u64);
        let mut header_buf = BytesMut::with_capacity(33);
        header.encode(&mut header_buf);
        
        stream.write_all(&header_buf).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        
        let mut raw_response = vec![0u8; 4096];
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            stream.read(&mut raw_response)
        ).await {
            Ok(Ok(n)) if n > 0 => {
                println!("\n*** Received {} bytes! ***", n);
                if n >= 33 {
                    let mut buf = BytesMut::from(&raw_response[..33]);
                    match crate::levin::LevinHeader::decode(&mut buf) {
                        Ok(hdr) => println!("Levin response header: {:?}", hdr),
                        Err(e) => println!("Not a valid Levin header: {}", e),
                    }
                }
            }
            Ok(Ok(_)) => println!("Connection closed by peer"),
            Ok(Err(e)) => println!("Read error: {}", e),
            Err(_) => println!("Timeout"),
        }
    }

    #[tokio::test]
    async fn test_all_seeds() {
        use tokio::io::AsyncReadExt;
        
        let seeds = [
            "seed1.conceal.network",
            "seed2.conceal.network",
            "seed3.conceal.network",
            "seed4.conceal.network",
            "seed5.conceal.network",
            "seed6.conceal.network",
        ];
        
        let peer_info = PeerInfo {
            version: 1,
            network_id: crate::handshake::CONCEAL_NETWORK_ID,
            peer_id: rand::random(),
            my_port: 15000,
            local_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        };
        
        let payload = build_handshake_payload(&peer_info);
        let header = LevinHeader::new_request(COMMAND_HANDSHAKE_ID, payload.len() as u64);
        let mut header_buf = BytesMut::with_capacity(33);
        header.encode(&mut header_buf);
        
        for seed in seeds {
            print!("Trying {}:15000 ... ", seed);
            match TcpStream::connect(format!("{}:15000", seed)).await {
                Ok(mut stream) => {
                    stream.write_all(&header_buf).await.unwrap();
                    stream.write_all(&payload).await.unwrap();
                    stream.flush().await.unwrap();
                    
                    let mut buf = vec![0u8; 4096];
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        stream.read(&mut buf)
                    ).await {
                        Ok(Ok(n)) if n > 0 => println!("GOT {} BYTES!", n),
                        Ok(Ok(_)) => println!("closed"),
                        Ok(Err(e)) => println!("error: {}", e),
                        Err(_) => println!("timeout"),
                    }
                }
                Err(e) => println!("connect failed: {}", e),
            }
        }
    }

    #[tokio::test]
    async fn test_testnet_seed() {
        use tokio::io::AsyncReadExt;
        
        let mut stream = match TcpStream::connect("161.97.145.65:15500").await {
            Ok(s) => s,
            Err(e) => {
                println!("Connect failed: {}", e);
                return;
            }
        };
        println!("Connected to testnet seed!");
        
        let payload = build_handshake_payload(&PeerInfo {
            version: 1,
            network_id: crate::handshake::CONCEAL_NETWORK_ID,
            peer_id: rand::random(),
            my_port: 0,
            local_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        });
        
        let header = LevinHeader::new_request(COMMAND_HANDSHAKE_ID, payload.len() as u64);
        let mut header_buf = BytesMut::with_capacity(33);
        header.encode(&mut header_buf);
        
        stream.write_all(&header_buf).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        
        let mut raw_response = vec![0u8; 4096];
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            stream.read(&mut raw_response)
        ).await {
            Ok(Ok(n)) if n > 0 => println!("Testnet: Got {} bytes!", n),
            Ok(Ok(_)) => println!("Testnet: Closed"),
            Ok(Err(e)) => println!("Testnet: Error: {}", e),
            Err(_) => println!("Testnet: Timeout"),
        }
    }

    #[tokio::test]
    async fn test_full_handshake() {
        use tokio::io::AsyncReadExt;
        
        let mut stream = TcpStream::connect("seed1.conceal.network:15000").await.unwrap();
        
        let peer_info = PeerInfo {
            version: 1,
            network_id: crate::handshake::CONCEAL_NETWORK_ID,
            peer_id: rand::random(),
            my_port: 15000,
            local_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        };
        
        let genesis_hash: [u8; 32] = [
            0xb9, 0xdc, 0x43, 0x2e, 0x56, 0xe3, 0x7b, 0x52,
            0x77, 0x19, 0x70, 0xce, 0x01, 0x4d, 0xd2, 0x3f,
            0xda, 0x51, 0x7c, 0xfd, 0x4f, 0xc5, 0xa9, 0xb2,
            0x96, 0xf1, 0x95, 0x4b, 0x7d, 0x45, 0x05, 0xde,
        ];
        
        let payload = crate::handshake::build_handshake_payload_with_sync(
            &peer_info,
            0,
            &genesis_hash,
        );
        
        let header = LevinHeader::new_request(COMMAND_HANDSHAKE_ID, payload.len() as u64);
        let mut header_buf = BytesMut::with_capacity(33);
        header.encode(&mut header_buf);
        
        stream.write_all(&header_buf).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        
        println!("Handshake sent, waiting for response...");
        
        let mut raw_response = vec![0u8; 4096];
        match tokio::time::timeout(
            std::time::Duration::from_secs(15),
            stream.read(&mut raw_response)
        ).await {
            Ok(Ok(n)) if n > 0 => {
                println!("Got handshake response: {} bytes", n);
                println!("Raw: {:02x?}", &raw_response[..std::cmp::min(n, 256)]);
            }
            Ok(Ok(_)) => println!("Connection closed"),
            Ok(Err(e)) => println!("Error: {}", e),
            Err(_) => println!("Timeout waiting for handshake response"),
        }
    }

    #[tokio::test]
    async fn test_full_connection() {
        use tokio::io::AsyncReadExt;
        use crate::levin::{read_header, read_payload};
        
        let mut stream = TcpStream::connect("seed1.conceal.network:15000").await.unwrap();
        println!("Connected to seed1:15000");
        
        let peer_info = PeerInfo {
            version: 1,
            network_id: crate::handshake::CONCEAL_NETWORK_ID,
            peer_id: rand::random(),
            my_port: 15000,
            local_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        };
        
        println!("Starting handshake...");
        match crate::handshake::connect_to_peer(&mut stream, &peer_info).await {
            Ok(_remote_info) => {
                println!("*** FULL CONNECTION ESTABLISHED! ***");
                println!("Listening for peer messages...\n");
                
                let mut total_messages = 0;
                loop {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(30),
                        read_header(&mut stream)
                    ).await {
                        Ok(Ok(header)) => {
                            total_messages += 1;
                            let payload = match read_payload(&mut stream, header.size).await {
                                Ok(p) => p,
                                Err(e) => {
                                    println!("Failed to read payload: {}", e);
                                    break;
                                }
                            };
                            
                            let cmd_name = match header.command {
                                2007 => "NOTIFY_RESPONSE_CHAIN_ENTRY",
                                2008 => "NOTIFY_REQUEST_GET_OBJECTS",
                                2009 => "NOTIFY_RESPONSE_GET_OBJECTS",
                                1002 => "COMMAND_TIMEDSYNC",
                                2001 => "NOTIFY_NEW_BLOCK",
                                2002 => "NOTIFY_NEW_TRANSACTIONS",
                                2004 => "NOTIFY_NEW_LITE_BLOCK",
                                _ => "UNKNOWN",
                            };
                            
                            println!("#{} Command: {} ({})", total_messages, cmd_name, header.command);
                            println!("  Size: {} bytes, Flags: {}, Return code: {}",
                                header.size, header.flags, header.return_code);
                            
                            if false {
                                let _ = &payload; // silence unused warning
                            }
                            if !payload.is_empty() {
                                println!("  First 64 bytes: {:02x?}", &payload[..std::cmp::min(64, payload.len())]);
                            }
                            println!();
                        }
                        Ok(Err(e)) => {
                            println!("Header read error: {}", e);
                            break;
                        }
                        Err(_) => {
                            println!("No messages for 30 seconds - connection idle but alive");
                            break;
                        }
                    }
                }
                println!("\nTotal messages received: {}", total_messages);
            }
            Err(e) => println!("Connection failed: {}", e),
        }
    }
}