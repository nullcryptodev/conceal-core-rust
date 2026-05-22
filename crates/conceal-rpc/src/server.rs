use tokio::net::TcpListener;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use std::sync::Arc;
use tokio::sync::Mutex;
use conceal_storage::BlockchainStorage;

pub struct RpcServer {
    storage: Arc<Mutex<BlockchainStorage>>,
}

impl RpcServer {
    pub fn new(storage: Arc<Mutex<BlockchainStorage>>) -> Self {
        RpcServer { storage }
    }

    pub async fn start(&self, addr: &str) -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind(addr).await?;
        println!("[RPC] Listening on {}", addr);

        loop {
            let (mut socket, remote) = listener.accept().await?;
            println!("[RPC] Connection from {}", remote);
            let storage = self.storage.clone();

            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                match socket.read(&mut buf).await {
                    Ok(n) if n > 0 => {
                        let request = String::from_utf8_lossy(&buf[..n]);
                        let response = handle_request(&request, &storage).await;
                        socket.write_all(response.as_bytes()).await.ok();
                    }
                    _ => {}
                }
            });
        }
    }
}

async fn handle_request(request: &str, storage: &Arc<Mutex<BlockchainStorage>>) -> String {
    // Parse HTTP request
    let lines: Vec<&str> = request.lines().collect();
    if lines.is_empty() {
        return "HTTP/1.1 400 Bad Request\r\n\r\n".to_string();
    }

    let first_line: Vec<&str> = lines[0].split_whitespace().collect();
    if first_line.len() < 2 {
        return "HTTP/1.1 400 Bad Request\r\n\r\n".to_string();
    }

    let method = first_line[0];
    let path = first_line[1];

    // Extract body for POST requests
    let body = if method == "POST" {
        request.split("\r\n\r\n").nth(1).unwrap_or("")
    } else {
        ""
    };

    match (method, path) {
        ("GET", "/getinfo") => {
            crate::handlers::get_info(storage).await
        }
        ("GET", "/getheight") => {
            crate::handlers::get_height(storage).await
        }
        ("POST", "/json_rpc") => {
            crate::handlers::json_rpc(body, storage).await
        }
        ("GET", "/getpeers") | ("GET", "/peers") => {
            crate::handlers::get_peers(storage).await
        }
        ("POST", "/submitblock") => {
            crate::handlers::submit_block(body, storage).await
        }
        ("POST", "/gettransactions") => {
            crate::handlers::get_transactions(body, storage).await
        }
        _ => {
            let response = serde_json::json!({
                "error": {
                    "code": -32601,
                    "message": "Method not found"
                },
                "id": "0",
                "jsonrpc": "2.0"
            });
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\n\r\n{}", response)
        }
    }
}