use conceal_p2p::handshake::{PeerInfo, CONCEAL_NETWORK_ID};
use conceal_p2p::levin::{LevinHeader, read_header, read_payload};
use conceal_core::hash::Hash;
use conceal_core::block::{Block, BlockCompleteEntry, parse_blocks_from_response, write_varint, Transaction};
use conceal_crypto::cryptonight_gpu::{CnGpuContext, cryptonight_gpu_hash};
use conceal_crypto::cryptonight_conceal::{CnContext, cryptonight_conceal_hash};

use bytes::BufMut;
use bytes::BytesMut;
use tokio::net::TcpStream;
use tokio::io::AsyncWriteExt;

const BLOCK_HASH: &str = "6c6f4be3a53ac05662457be38a5f05e5e89f9f92285bb6a14d38587977ec14c6";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Fetching block {} from seed...", BLOCK_HASH);

    let mut stream = TcpStream::connect("seed1.conceal.network:15000").await?;

    // Handshake
    let peer_info = PeerInfo {
        version: 1,
        network_id: CONCEAL_NETWORK_ID,
        peer_id: rand::random(),
        my_port: 0,
        local_time: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
    };
    let payload = conceal_p2p::handshake::build_handshake_payload(&peer_info);
    let hdr = LevinHeader::new_request(1001, payload.len() as u64);
    let mut buf = BytesMut::with_capacity(33);
    hdr.encode(&mut buf);
    stream.write_all(&buf).await?;
    stream.write_all(&payload).await?;
    stream.flush().await?;

    let resp_hdr = read_header(&mut stream).await?;
    let _ = read_payload(&mut stream, resp_hdr.size).await?;
    println!("[OK] Handshake");

    // Request block
    let hash_bytes: [u8; 32] = hex::decode(BLOCK_HASH)?.try_into().unwrap();
    let req = build_request(&hash_bytes);
    let hdr = LevinHeader::new_request(2003, req.len() as u64);
    let mut buf = BytesMut::with_capacity(33);
    hdr.encode(&mut buf);
    stream.write_all(&buf).await?;
    stream.write_all(&req).await?;
    stream.flush().await?;

    let resp_hdr = read_header(&mut stream).await?;
    let resp = read_payload(&mut stream, resp_hdr.size).await?;
    println!("[OK] Got {} bytes response", resp.len());

    // Parse
    let entries = parse_blocks_from_response(&resp[..]);
    println!("[OK] {} entries parsed", entries.len());

    if let Some(entry) = entries.first() {
        println!("Block blob: {} bytes", entry.block.len());
        println!("Block hex: {}", hex::encode(&entry.block));

        if let Some(block) = Block::from_bytes(&entry.block) {
            println!("\n=== BLOCK PARSED ===");
            println!("Version: {}.{}", block.major_version, block.minor_version);
            println!("Height: {}", block.height());
            println!("Nonce: {}", block.nonce);
            println!("Timestamp: {}", block.timestamp);
            println!("Prev hash: {}", block.prev_hash);

            let blob = build_blob(&block);
            println!("\nHashing blob ({} bytes): {}", blob.len(), hex::encode(&blob));

            // Test both algorithms
            let mut cn_ctx = CnContext::new();
            let mut gpu_ctx = CnGpuContext::new();
            
            let mut hash_v7 = [0u8; 32];
            let mut hash_v8 = [0u8; 32];
            
            cryptonight_conceal_hash(&mut cn_ctx, &blob, &mut hash_v7);
            cryptonight_gpu_hash(&mut gpu_ctx, &blob, &mut hash_v8);
            
            let val_v7 = u64::from_be_bytes(hash_v7[..8].try_into().unwrap());
            let val_v8 = u64::from_be_bytes(hash_v8[..8].try_into().unwrap());
            
            println!("\n=== RESULTS ===");
            println!("v7 hash:  {}", hex::encode(hash_v7));
            println!("v7 u64:   {}", val_v7);
            println!("v8 hash:  {}", hex::encode(hash_v8));
            println!("v8 u64:   {}", val_v8);
            
            // Expected difficulty 69,600,000
            let diff = 69_600_000u64;
            let target = u64::MAX / diff;
            println!("\nTarget for diff {}: {}", diff, target);
            println!("v7 passes: {}", val_v7 <= target);
            println!("v8 passes: {}", val_v8 <= target);
        } else {
            println!("[FAIL] Could not parse block");
        }
    } else {
        println!("[FAIL] No entries in response");
        println!("Response hex: {}", hex::encode(&resp[..]));
    }

    Ok(())
}

fn build_request(hash: &[u8; 32]) -> BytesMut {
    let mut inner = BytesMut::new();
    inner.put_u8(6);
    inner.put_slice(b"blocks");
    inner.put_u8(10);
    inner.put_u8((32u8) << 2); // 32 bytes
    inner.put_slice(hash);
    inner.put_u8(3);
    inner.put_slice(b"txs");
    inner.put_u8(10);
    inner.put_u8(0);
    let mut buf = BytesMut::new();
    buf.put_u32_le(0x01011101);
    buf.put_u32_le(0x01020101);
    buf.put_u8(1);
    buf.put_u8(2 << 2);
    buf.put_slice(&inner);
    buf
}

fn build_blob(block: &Block) -> Vec<u8> {
    let mut blob = Vec::new();
    write_varint(&mut blob, block.major_version as u64);
    write_varint(&mut blob, block.minor_version as u64);
    write_varint(&mut blob, block.timestamp);
    blob.extend_from_slice(block.prev_hash.as_bytes());
    blob.extend_from_slice(&block.nonce.to_le_bytes());
    let mut tx_ids = vec![block.base_transaction.prefix_hash()];
    tx_ids.extend_from_slice(&block.transaction_hashes);
    let merkle_root = conceal_core::hash::tree_hash(&tx_ids);
    blob.extend_from_slice(merkle_root.as_bytes());
    write_varint(&mut blob, (block.transaction_hashes.len() + 1) as u64);
    blob
}