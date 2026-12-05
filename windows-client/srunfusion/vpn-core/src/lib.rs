#![deny(unsafe_code)]

use std::fmt;

pub mod api;
pub mod config;
pub mod l3;
#[cfg(any(windows, target_os = "macos"))]
#[allow(unsafe_code)]
pub mod legacy_tls;
pub mod multiplex;
pub mod server;
pub mod tcp_probe;
#[cfg(any(windows, target_os = "macos"))]
pub mod tunnel;
pub mod user_tcp;
#[allow(unsafe_code)]
pub mod net;
pub mod wire;
pub mod policy;
mod dns;
pub mod pac;
#[cfg(any(windows, target_os = "macos"))]
pub mod runtime;
pub use server::run_server_probe;

pub const REQUEST_SIZE: usize = 64;
pub const REPLY_SIZE: usize = 36;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestType {
    ControlReconnect = 0,
    ControlConnect = 1,
    ControlClose = 2,
    ControlHeartbeat = 3,
    TcpWriteRetry = 5,
    TcpReadRetry = 6,
    TcpReadConnect = 7,
    TcpWriteConnect = 8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    Length {
        what: &'static str,
        expected: usize,
        actual: usize,
    },
    Hex,
    Range(&'static str),
    Address,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ProtocolError {}

fn exact<const N: usize>(what: &'static str, input: &[u8]) -> Result<[u8; N], ProtocolError> {
    input.try_into().map_err(|_| ProtocolError::Length {
        what,
        expected: N,
        actual: input.len(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub kind: u32,
    pub context32: [u8; 32],
    pub session16: [u8; 16],
    pub reserved8: [u8; 8],
    pub lan_ip: u32,
}

impl Request {
    pub fn encode(&self) -> [u8; REQUEST_SIZE] {
        let mut out = [0u8; REQUEST_SIZE];
        out[0..4].copy_from_slice(&self.kind.to_le_bytes());
        out[4..36].copy_from_slice(&self.context32);
        out[36..52].copy_from_slice(&self.session16);
        out[52..60].copy_from_slice(&self.reserved8);
        out[60..64].copy_from_slice(&self.lan_ip.to_le_bytes());
        out
    }

    pub fn decode(input: &[u8]) -> Result<Self, ProtocolError> {
        let input = exact::<REQUEST_SIZE>("request", input)?;
        Ok(Self {
            kind: u32::from_le_bytes(input[0..4].try_into().unwrap()),
            context32: input[4..36].try_into().unwrap(),
            session16: input[36..52].try_into().unwrap(),
            reserved8: input[52..60].try_into().unwrap(),
            lan_ip: u32::from_le_bytes(input[60..64].try_into().unwrap()),
        })
    }
}

pub fn context_from_sslctx(hex: &str) -> Result<[u8; 32], ProtocolError> {
    if hex.len() != 128 {
        return Err(ProtocolError::Length {
            what: "sslctx",
            expected: 128,
            actual: hex.len(),
        });
    }
    let mut decoded = [0u8; 64];
    for (i, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16).ok_or(ProtocolError::Hex)?;
        let lo = (pair[1] as char).to_digit(16).ok_or(ProtocolError::Hex)?;
        decoded[i] = ((hi << 4) | lo) as u8;
    }
    Ok(decoded[..32].try_into().unwrap())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlReply {
    pub code: u32,
    pub lan_ip: [u8; 4],
    pub encryption_code: u32,
    pub virtual_ip: [u8; 4],
    pub udp_port: u16,
    pub reserved2: [u8; 2],
    pub compression_code: u32,
    pub opaque12: [u8; 12],
}

impl ControlReply {
    pub fn decode(input: &[u8]) -> Result<Self, ProtocolError> {
        let input = exact::<REPLY_SIZE>("control reply", input)?;
        Ok(Self {
            code: u32::from_le_bytes(input[0..4].try_into().unwrap()),
            virtual_ip: input[4..8].try_into().unwrap(),
            encryption_code: u32::from_le_bytes(input[8..12].try_into().unwrap()),
            lan_ip: input[12..16].try_into().unwrap(),
            udp_port: u16::from_le_bytes(input[16..18].try_into().unwrap()),
            reserved2: input[18..20].try_into().unwrap(),
            compression_code: u32::from_le_bytes(input[20..24].try_into().unwrap()),
            opaque12: input[24..36].try_into().unwrap(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerMessage {
    pub code: u32,
    pub body32: [u8; 32],
}

impl ServerMessage {
    pub fn decode(input: &[u8]) -> Result<Self, ProtocolError> {
        let input = exact::<REPLY_SIZE>("server message", input)?;
        Ok(Self {
            code: u32::from_le_bytes(input[0..4].try_into().unwrap()),
            body32: input[4..36].try_into().unwrap(),
        })
    }
}

pub fn ipv4_string(bytes: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", bytes[0], bytes[1], bytes[2], bytes[3])
}

pub fn sample_request() -> Request {
    Request {
        kind: RequestType::TcpReadConnect as u32,
        context32: [0x11; 32],
        session16: *b"ABCDEFGHIJKLMNOP",
        reserved8: [0; 8],
        lan_ip: u32::from_be_bytes([192, 0, 2, 9]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip() {
        let input = sample_request();
        let encoded = input.encode();
        assert_eq!(encoded.len(), REQUEST_SIZE);
        assert_eq!(&encoded[60..64], &[9, 2, 0, 192]);
        assert_eq!(Request::decode(&encoded).unwrap(), input);
    }

    #[test]
    fn context_uses_first_decoded_32_bytes() {
        let value = context_from_sslctx(&(0..64u8).map(|x| format!("{x:02x}")).collect::<String>())
            .unwrap();
        assert_eq!(value, (0..32u8).collect::<Vec<_>>().as_slice());
    }

    #[test]
    fn response_mixed_endianness() {
        let mut data = [0u8; 36];
        data[0..4].copy_from_slice(&0u32.to_le_bytes());
        data[4..8].copy_from_slice(&[192, 0, 2, 1]);
        data[8..12].copy_from_slice(&2u32.to_le_bytes());
        data[12..16].copy_from_slice(&[198, 51, 100, 7]);
        data[16..18].copy_from_slice(&7931u16.to_le_bytes());
        data[20..24].copy_from_slice(&3u32.to_le_bytes());
        let reply = ControlReply::decode(&data).unwrap();
        assert_eq!(reply.udp_port, 7931);
        assert_eq!(ipv4_string(reply.virtual_ip), "192.0.2.1");
        assert_eq!(ipv4_string(reply.lan_ip), "198.51.100.7");
    }

    #[test]
    fn rejects_wrong_lengths_and_hex() {
        assert!(Request::decode(&[0; 63]).is_err());
        assert!(ControlReply::decode(&[0; 37]).is_err());
        assert!(context_from_sslctx(&"z".repeat(128)).is_err());
    }
}
