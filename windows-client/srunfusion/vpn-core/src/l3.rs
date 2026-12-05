use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Packet {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub protocol: u8,
    pub header_len: usize,
    pub total_len: usize,
    pub audited_heartbeat: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ipv4PacketError {
    TooShort,
    WrongVersion,
    InvalidHeaderLength,
    LengthMismatch { declared: usize, actual: usize },
}

pub fn decode_ipv4_packet(raw: &[u8]) -> Result<Ipv4Packet, Ipv4PacketError> {
    if raw.len() < 20 {
        return Err(Ipv4PacketError::TooShort);
    }
    if raw[0] >> 4 != 4 {
        return Err(Ipv4PacketError::WrongVersion);
    }
    let header_len = usize::from(raw[0] & 0x0f) * 4;
    if !(20..=raw.len()).contains(&header_len) {
        return Err(Ipv4PacketError::InvalidHeaderLength);
    }
    let total_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if total_len != raw.len() {
        return Err(Ipv4PacketError::LengthMismatch {
            declared: total_len,
            actual: raw.len(),
        });
    }
    Ok(Ipv4Packet {
        source: Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]),
        destination: Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]),
        protocol: raw[9],
        header_len,
        total_len,
        audited_heartbeat: total_len == 76
            && raw[9] == 1
            && raw
                .get(24..26)
                .is_some_and(|id| id == [0x11, 0x22] || id == [0x22, 0x11]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_raw_ipv4_without_outer_prefix() {
        let packet = [
            0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 192, 0, 2, 1,
            198, 51, 100, 2, 0x04, 0xd2, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00,
        ];
        let decoded = decode_ipv4_packet(&packet).unwrap();
        assert_eq!(decoded.source, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(decoded.destination, Ipv4Addr::new(198, 51, 100, 2));
        assert_eq!(decoded.protocol, 17);
        assert!(!decoded.audited_heartbeat);
    }

    #[test]
    fn rejects_length_and_heartbeat_counterexamples() {
        let mut packet = vec![
            0x45, 0x00, 0x00, 0x4c, 0xaa, 0xbb, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 192, 0, 2, 1,
            198, 51, 100, 2,
        ];
        packet.resize(76, 0);
        packet[24..26].copy_from_slice(&[0x22, 0x11]);
        assert!(decode_ipv4_packet(&packet).unwrap().audited_heartbeat);
        packet[24] = 0x11;
        packet[25] = 0x23;
        assert!(!decode_ipv4_packet(&packet).unwrap().audited_heartbeat);
        packet.truncate(75);
        assert!(matches!(
            decode_ipv4_packet(&packet),
            Err(Ipv4PacketError::LengthMismatch { .. })
        ));
    }
}
