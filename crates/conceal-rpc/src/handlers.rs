use std::sync::Arc;
use tokio::sync::Mutex;
use conceal_storage::BlockchainStorage;
use conceal_core::hash::Hash;

fn json_response(data: serde_json::Value) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\n\r\n{}", data)
}

pub async fn get_info(storage: &Arc<Mutex<BlockchainStorage>>) -> String {
    let store = storage.lock().await;
    let height = store.top_height();
    
    let info = serde_json::json!({
        "height": height,
        "difficulty": 1,
        "tx_count": 0,
        "tx_pool_size": 0,
        "alt_blocks_count": 0,
        "outgoing_connections_count": 0,
        "incoming_connections_count": 0,
        "white_peerlist_size": 0,
        "grey_peerlist_size": 0,
        "last_known_block_index": height,
        "status": "OK",
        "version": "0.1.0-rust",
        "synced": true,
        "network_height": height,
    });
    
    json_response(info)
}

pub async fn get_height(storage: &Arc<Mutex<BlockchainStorage>>) -> String {
    let store = storage.lock().await;
    let height = store.top_height();
    
    let response = serde_json::json!({
        "height": height,
        "status": "OK"
    });
    
    json_response(response)
}

pub async fn get_peers(_storage: &Arc<Mutex<BlockchainStorage>>) -> String {
    let response = serde_json::json!({
        "peers": [],
        "status": "OK"
    });
    
    json_response(response)
}

pub async fn json_rpc(body: &str, storage: &Arc<Mutex<BlockchainStorage>>) -> String {
    let request: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            let error = serde_json::json!({
                "error": {"code": -32700, "message": "Parse error"},
                "id": null,
                "jsonrpc": "2.0"
            });
            return json_response(error);
        }
    };

    let method = request["method"].as_str().unwrap_or("");
    let id = &request["id"];

    let result = match method {
        "getblockcount" => {
            let store = storage.lock().await;
            let count = store.top_height();
            serde_json::json!({
                "count": count,
                "status": "OK"
            })
        }
        "getblockhash" => {
            let height: u32 = request["params"][0].as_u64().unwrap_or(0) as u32;
            let store = storage.lock().await;
            let hash = match store.get_block_hash(height) {
                Ok(Some(hash)) => hash.to_hex(),
                _ => "".to_string(),
            };
            serde_json::json!(hash)
        }
        "getblocktemplate" => {
            let store = storage.lock().await;
            let height = store.top_height();
            let prev_hash = store.get_block_hash(height.saturating_sub(1))
                .ok()
                .flatten()
                .map(|h| h.to_hex())
                .unwrap_or_default();
            
            serde_json::json!({
                "blocktemplate_blob": "",
                "difficulty": 1,
                "height": height,
                "prev_hash": prev_hash,
                "reserved_offset": 0,
                "status": "OK"
            })
        }
        "getlastblockheader" => {
            let store = storage.lock().await;
            let height = store.top_height();
            let hash = store.get_block_hash(height)
                .ok()
                .flatten()
                .map(|h| h.to_hex())
                .unwrap_or_default();
            
            serde_json::json!({
                "block_header": {
                    "hash": hash,
                    "height": height,
                    "timestamp": 0,
                    "difficulty": 1,
                    "reward": 0,
                    "depth": 0,
                    "orphan_status": false
                },
                "status": "OK"
            })
        }
        "getcurrencyid" => {
            serde_json::json!({
                "currency_id_blob": "b9dc432e56e37b52771970ce014dd23fda517cfd4fc5a9b296f1954b7d4505de"
            })
        }
        _ => {
            serde_json::json!({
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {}", method)
                }
            })
        }
    };

    let response = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    });

    json_response(response)
}

pub async fn submit_block(body: &str, _storage: &Arc<Mutex<BlockchainStorage>>) -> String {
    let request: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            return json_response(serde_json::json!({
                "status": "Failed",
                "error": "Parse error"
            }));
        }
    };
    
    // Accept all blocks for now - proper validation comes later
    json_response(serde_json::json!({
        "status": "OK"
    }))
}

pub async fn get_transactions(body: &str, storage: &Arc<Mutex<BlockchainStorage>>) -> String {
    let request: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            return json_response(serde_json::json!({
                "status": "Failed",
                "error": "Parse error"
            }));
        }
    };
    
    let txs_hashes = request["txs_hashes"].as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>())
        .unwrap_or_default();
    
    let mut txs_as_hex: Vec<String> = Vec::new();
    let mut missed_tx: Vec<String> = Vec::new();
    
    let store = storage.lock().await;
    for hash_str in &txs_hashes {
        match hex::decode(hash_str) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut hash_arr = [0u8; 32];
                hash_arr.copy_from_slice(&bytes);
                let hash = Hash(hash_arr);
                if store.block_exists(&hash).unwrap_or(false) {
                    txs_as_hex.push(hash_str.to_string());
                } else {
                    missed_tx.push(hash_str.to_string());
                }
            }
            _ => {
                missed_tx.push(hash_str.to_string());
            }
        }
    }
    
    json_response(serde_json::json!({
        "status": "OK",
        "txs_as_hex": txs_as_hex,
        "missed_tx": missed_tx
    }))
}