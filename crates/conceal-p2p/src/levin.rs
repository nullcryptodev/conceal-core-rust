use bytes::{Buf, BufMut, BytesMut};
use crate::error::P2pError;

/// Exact binary layout matching C++ bucket_head2 (33 bytes, packed)
#[derive(Debug)]
pub struct LevinHeader {
    pub signature: u64,
    pub size: u64,
    pub expect_response: bool,
    pub command: u32,
    pub return_code: i32,
    pub flags: u32,
    pub protocol_version: u32,
}

impl LevinHeader {
    pub const SIGNATURE: u64 = 0x0101010101012101;
    pub const HEADER_SIZE: usize = 33;
    pub const PACKET_REQUEST: u32 = 0x00000001;
    pub const PACKET_RESPONSE: u32 = 0x00000002;
    pub const PROTOCOL_VERSION: u32 = 1;

    pub fn new_request(command: u32, size: u64) -> Self {
        LevinHeader {
            signature: Self::SIGNATURE,
            size,
            expect_response: true,
            command,
            return_code: 0,
            flags: Self::PACKET_REQUEST,
            protocol_version: Self::PROTOCOL_VERSION,
        }
    }

    pub fn new_notification(command: u32, size: u64) -> Self {
        LevinHeader {
            signature: Self::SIGNATURE,
            size,
            expect_response: false,
            command,
            return_code: 0,
            flags: Self::PACKET_REQUEST,
            protocol_version: Self::PROTOCOL_VERSION,
        }
    }

    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u64_le(self.signature);
        buf.put_u64_le(self.size);
        buf.put_u8(self.expect_response as u8);
        buf.put_u32_le(self.command);
        buf.put_i32_le(self.return_code);
        buf.put_u32_le(self.flags);
        buf.put_u32_le(self.protocol_version);
    }

    pub fn decode(buf: &mut BytesMut) -> Result<Self, P2pError> {
        if buf.len() < Self::HEADER_SIZE {
            return Err(P2pError::IncompleteHeader);
        }

        let signature = buf.get_u64_le();
        if signature != Self::SIGNATURE {
            return Err(P2pError::InvalidSignature);
        }

        let size = buf.get_u64_le();
        let expect_response = buf.get_u8() != 0;
        let command = buf.get_u32_le();
        let return_code = buf.get_i32_le();
        let flags = buf.get_u32_le();
        let protocol_version = buf.get_u32_le();

        Ok(LevinHeader {
            signature,
            size,
            expect_response,
            command,
            return_code,
            flags,
            protocol_version,
        })
    }
}

pub async fn read_header(stream: &mut tokio::net::TcpStream) -> Result<LevinHeader, P2pError> {
    use tokio::io::AsyncReadExt;
    
    let mut header_buf = vec![0u8; LevinHeader::HEADER_SIZE];
    stream.read_exact(&mut header_buf).await?;
    
    let mut buf = BytesMut::from(&header_buf[..]);
    LevinHeader::decode(&mut buf)
}

pub async fn read_payload(stream: &mut tokio::net::TcpStream, size: u64) -> Result<BytesMut, P2pError> {
    use tokio::io::AsyncReadExt;
    
    let mut payload = vec![0u8; size as usize];
    stream.read_exact(&mut payload).await?;
    
    Ok(BytesMut::from(&payload[..]))
}