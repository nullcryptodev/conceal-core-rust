use bytes::{BytesMut, BufMut};
use tokio::net::TcpStream;
use tokio::io::AsyncWriteExt;
use crate::levin::{LevinHeader, read_header, read_payload};
use crate::error::P2pError;

pub const COMMAND_HANDSHAKE_ID: u32 = 1001;
pub const COMMAND_TIMEDSYNC_ID: u32 = 1002;
pub const NOTIFY_REQUEST_CHAIN_ID: u32 = 2006;
pub const NOTIFY_RESPONSE_CHAIN_ENTRY_ID: u32 = 2007;

pub const CONCEAL_NETWORK_ID: [u8; 16] = [
    0xFF, 0x00, 0xA1, 0xB2, 0xC7, 0x5F, 0x82, 0x77,
    0xF5, 0x12, 0xA3, 0x36, 0xE7, 0xE3, 0xDD, 0x12,
];

/// Conceal genesis block hash
pub const CONCEAL_GENESIS_HASH: [u8; 32] = [
    0xb9, 0xdc, 0x43, 0x2e, 0x56, 0xe3, 0x7b, 0x52,
    0x77, 0x19, 0x70, 0xce, 0x01, 0x4d, 0xd2, 0x3f,
    0xda, 0x51, 0x7c, 0xfd, 0x4f, 0xc5, 0xa9, 0xb2,
    0x96, 0xf1, 0x95, 0x4b, 0x7d, 0x45, 0x05, 0xde,
];

#[derive(Debug)]
pub struct PeerInfo {
    pub version: u8,
    pub network_id: [u8; 16],
    pub peer_id: u64,
    pub my_port: u32,
    pub local_time: u64,
}

/// Information received from a peer during handshake
#[derive(Debug, Clone)]
pub struct RemotePeerInfo {
    pub version: u8,
    pub peer_id: u64,
    pub local_time: u64,
    pub my_port: u32,
    pub current_height: u32,
    pub top_id: [u8; 32],
}

// KVBinary serialization constants
const PORTABLE_STORAGE_SIGNATUREA: u32 = 0x01011101;
const PORTABLE_STORAGE_SIGNATUREB: u32 = 0x01020101;
const PORTABLE_STORAGE_FORMAT_VER: u8 = 1;

const BIN_KV_SERIALIZE_TYPE_UINT8: u8 = 8;
const BIN_KV_SERIALIZE_TYPE_UINT32: u8 = 6;
const BIN_KV_SERIALIZE_TYPE_UINT64: u8 = 5;
const BIN_KV_SERIALIZE_TYPE_STRING: u8 = 10;
const BIN_KV_SERIALIZE_TYPE_OBJECT: u8 = 12;

fn write_element_prefix(buf: &mut BytesMut, type_marker: u8, name: &[u8]) {
    buf.put_u8(name.len() as u8);
    buf.put_slice(name);
    buf.put_u8(type_marker);
}

fn write_array_size(buf: &mut BytesMut, size: usize) {
    if size <= 63 {
        buf.put_u8((size as u8) << 2 | 0);
    } else if size <= 16383 {
        buf.put_u16_le((size as u16) << 2 | 1);
    } else if size <= 1073741823 {
        buf.put_u32_le((size as u32) << 2 | 2);
    } else {
        buf.put_u64_le((size as u64) << 2 | 3);
    }
}

pub fn build_handshake_payload(info: &PeerInfo) -> BytesMut {
    build_handshake_payload_with_sync(info, 0, &[0u8; 32])
}

pub fn build_handshake_payload_with_sync(info: &PeerInfo, current_height: u32, top_id: &[u8; 32]) -> BytesMut {
    let mut buf = BytesMut::with_capacity(512);
    let mut inner = BytesMut::new();
    
    // node_data (5 fields)
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_OBJECT, b"node_data");
    write_array_size(&mut inner, 5);
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_STRING, b"network_id");
    write_array_size(&mut inner, 16);
    inner.put_slice(&info.network_id);
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_UINT8, b"version");
    inner.put_u8(info.version);
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_UINT64, b"peer_id");
    inner.put_u64_le(info.peer_id);
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_UINT64, b"local_time");
    inner.put_u64_le(info.local_time);
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_UINT32, b"my_port");
    inner.put_u32_le(info.my_port);
    
    // payload_data (2 fields)
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_OBJECT, b"payload_data");
    write_array_size(&mut inner, 2);
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_UINT32, b"current_height");
    inner.put_u32_le(current_height);
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_STRING, b"top_id");
    write_array_size(&mut inner, 32);
    inner.put_slice(top_id);
    
    // Outer format
    buf.put_u32_le(PORTABLE_STORAGE_SIGNATUREA);
    buf.put_u32_le(PORTABLE_STORAGE_SIGNATUREB);
    buf.put_u8(PORTABLE_STORAGE_FORMAT_VER);
    write_array_size(&mut buf, 2);
    buf.put_slice(&inner);
    
    buf
}

pub fn build_timedsync_payload(current_height: u32, top_id: &[u8; 32]) -> BytesMut {
    let mut buf = BytesMut::with_capacity(256);
    let mut inner = BytesMut::new();
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_OBJECT, b"payload_data");
    write_array_size(&mut inner, 2);
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_UINT32, b"current_height");
    inner.put_u32_le(current_height);
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_STRING, b"top_id");
    write_array_size(&mut inner, 32);
    inner.put_slice(top_id);
    
    buf.put_u32_le(PORTABLE_STORAGE_SIGNATUREA);
    buf.put_u32_le(PORTABLE_STORAGE_SIGNATUREB);
    buf.put_u8(PORTABLE_STORAGE_FORMAT_VER);
    write_array_size(&mut buf, 1);
    buf.put_slice(&inner);
    
    buf
}

pub fn build_chain_response(genesis_hash: &[u8; 32]) -> BytesMut {
    let mut buf = BytesMut::with_capacity(256);
    let mut inner = BytesMut::new();
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_STRING, b"m_block_ids");
    write_array_size(&mut inner, 32);
    inner.put_slice(genesis_hash);
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_UINT32, b"start_height");
    inner.put_u32_le(0);
    
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_UINT32, b"total_height");
    inner.put_u32_le(1);
    
    buf.put_u32_le(PORTABLE_STORAGE_SIGNATUREA);
    buf.put_u32_le(PORTABLE_STORAGE_SIGNATUREB);
    buf.put_u8(PORTABLE_STORAGE_FORMAT_VER);
    write_array_size(&mut buf, 3);
    buf.put_slice(&inner);
    
    buf
}

pub async fn connect_to_peer(stream: &mut TcpStream, peer_info: &PeerInfo) -> Result<RemotePeerInfo, P2pError> {
    // Step 1: Send handshake
    let handshake_payload = build_handshake_payload(peer_info);
    let handshake_header = LevinHeader::new_request(
        COMMAND_HANDSHAKE_ID,
        handshake_payload.len() as u64
    );
    
    let mut header_buf = BytesMut::with_capacity(LevinHeader::HEADER_SIZE);
    handshake_header.encode(&mut header_buf);
    
    stream.write_all(&header_buf).await?;
    stream.write_all(&handshake_payload).await?;
    stream.flush().await?;
    
    // Step 2: Read handshake response and extract remote info
    let response_header = read_header(stream).await?;
    if response_header.command != COMMAND_HANDSHAKE_ID {
        return Err(P2pError::UnexpectedCommand(response_header.command));
    }
    
    let response_payload = read_payload(stream, response_header.size).await?;
    let remote_info = parse_remote_info(&response_payload)?;
    
    // Step 3: Handle next command from peer
    let next_header = read_header(stream).await?;
    
    if next_header.command == NOTIFY_REQUEST_CHAIN_ID {
        let _request_payload = read_payload(stream, next_header.size).await?;
        
        let chain_response = build_chain_response(&CONCEAL_GENESIS_HASH);
        let response_header = LevinHeader::new_notification(
            NOTIFY_RESPONSE_CHAIN_ENTRY_ID,
            chain_response.len() as u64
        );
        
        let mut resp_buf = BytesMut::with_capacity(LevinHeader::HEADER_SIZE);
        response_header.encode(&mut resp_buf);
        
        stream.write_all(&resp_buf).await?;
        stream.write_all(&chain_response).await?;
        stream.flush().await?;
    } else if next_header.command == COMMAND_TIMEDSYNC_ID {
        let _sync_payload = read_payload(stream, next_header.size).await?;
        
        let sync_payload = build_timedsync_payload(0, &[0u8; 32]);
        let sync_response = LevinHeader::new_notification(
            COMMAND_TIMEDSYNC_ID,
            sync_payload.len() as u64
        );
        
        let mut sync_buf = BytesMut::with_capacity(LevinHeader::HEADER_SIZE);
        sync_response.encode(&mut sync_buf);
        
        stream.write_all(&sync_buf).await?;
        stream.write_all(&sync_payload).await?;
        stream.flush().await?;
    }
    
    Ok(remote_info)
}


/// Parse handshake response payload to extract remote peer info
pub fn parse_remote_info(payload: &BytesMut) -> Result<RemotePeerInfo, P2pError> {
    let data = &payload[..];
    
    let mut remote = RemotePeerInfo {
        version: 0,
        peer_id: 0,
        local_time: 0,
        my_port: 0,
        current_height: 0,
        top_id: [0u8; 32],
    };
    
    remote.current_height = extract_u32_field(data, b"current_height").unwrap_or(0);
    
    if let Some(top_id_pos) = find_field(data, b"top_id") {
        let type_pos = top_id_pos + 7;
        if type_pos < data.len() && data[type_pos] == BIN_KV_SERIALIZE_TYPE_STRING {
            let size_pos = type_pos + 1;
            if size_pos < data.len() {
                let size_marker = data[size_pos] & 0x03;
                let size_offset = 1 + match size_marker {
                    1 => 1, 2 => 3, 3 => 7, _ => 0
                };
                let hash_start = size_pos + size_offset;
                if hash_start + 32 <= data.len() {
                    remote.top_id.copy_from_slice(&data[hash_start..hash_start+32]);
                }
            }
        }
    }
    
    remote.peer_id = extract_u64_field(data, b"peer_id").unwrap_or(0);
    remote.version = extract_u8_field(data, b"version").unwrap_or(0);
    
    Ok(remote)
}

fn find_field(data: &[u8], name: &[u8]) -> Option<usize> {
    data.windows(name.len()).position(|w| w == name)
}

fn extract_u32_field(data: &[u8], name: &[u8]) -> Option<u32> {
    let pos = find_field(data, name)?;
    let val_pos = pos + name.len() + 1; // +1 for type byte
    if val_pos + 4 <= data.len() {
        Some(u32::from_le_bytes(data[val_pos..val_pos+4].try_into().ok()?))
    } else {
        None
    }
}

fn extract_u64_field(data: &[u8], name: &[u8]) -> Option<u64> {
    let pos = find_field(data, name)?;
    let val_pos = pos + name.len() + 1;
    if val_pos + 8 <= data.len() {
        Some(u64::from_le_bytes(data[val_pos..val_pos+8].try_into().ok()?))
    } else {
        None
    }
}

fn extract_u8_field(data: &[u8], name: &[u8]) -> Option<u8> {
    let pos = find_field(data, name)?;
    let val_pos = pos + name.len() + 1;
    if val_pos < data.len() {
        Some(data[val_pos])
    } else {
        None
    }
}

/// Build NOTIFY_REQUEST_CHAIN payload
/// Requests block IDs from the peer starting from our sparse chain
pub fn build_request_chain(block_ids: &[[u8; 32]]) -> BytesMut {
    let mut buf = BytesMut::with_capacity(1024);
    let mut inner = BytesMut::new();
    
    // block_ids is an array of hashes
    write_element_prefix(&mut inner, BIN_KV_SERIALIZE_TYPE_STRING, b"block_ids");
    let total_size: usize = block_ids.iter().map(|_| 32).sum();
    write_array_size(&mut inner, total_size);
    for id in block_ids {
        inner.put_slice(id);
    }
    
    buf.put_u32_le(PORTABLE_STORAGE_SIGNATUREA);
    buf.put_u32_le(PORTABLE_STORAGE_SIGNATUREB);
    buf.put_u8(PORTABLE_STORAGE_FORMAT_VER);
    write_array_size(&mut buf, 1);
    buf.put_slice(&inner);
    
    buf
}