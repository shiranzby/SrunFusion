//! Bounded HTTP/80 probe over two already established raw IPv4 L3 streams.
//! This module opens no sockets and changes no system network state.

use rsa::rand_core::{OsRng, RngCore};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::time::{Duration, Instant};

const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_HEADERS: usize = 16 * 1024;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// Implementations must apply the supplied remaining timeout to blocking reads.
pub trait TimedRead: Read {
    fn read_timeout(&mut self, remaining: Duration) -> io::Result<()>;
}

/// Implementations must apply the supplied remaining timeout to blocking writes.
pub trait TimedWrite: Write {
    fn write_timeout(&mut self, remaining: Duration) -> io::Result<()>;
}

impl TimedRead for native_tls::TlsStream<TcpStream> {
    fn read_timeout(&mut self, remaining: Duration) -> io::Result<()> {
        self.get_ref().set_read_timeout(Some(remaining))
    }
}

impl TimedWrite for native_tls::TlsStream<TcpStream> {
    fn write_timeout(&mut self, remaining: Duration) -> io::Result<()> {
        self.get_ref().set_write_timeout(Some(remaining))
    }
}

#[derive(Debug)]
pub enum ProbeError {
    Io(io::ErrorKind),
    Timeout,
    Invalid(&'static str),
    RemoteReset,
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ProbeError {}

impl From<io::Error> for ProbeError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            kind => Self::Io(kind),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpProbeReport {
    pub status_code: u16,
    /// Total HTTP bytes, including the header; response content is not returned.
    pub response_bytes: usize,
}

fn remaining(deadline: Instant) -> Result<Duration, ProbeError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(ProbeError::Timeout)
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !((sum & 0xffff) + (sum >> 16)) as u16
}

fn tcp_checksum(source: Ipv4Addr, destination: Ipv4Addr, tcp: &[u8]) -> u16 {
    let mut bytes = Vec::with_capacity(tcp.len() + 12);
    bytes.extend_from_slice(&source.octets());
    bytes.extend_from_slice(&destination.octets());
    bytes.extend_from_slice(&[0, 6]);
    bytes.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    bytes.extend_from_slice(tcp);
    checksum(&bytes)
}

#[derive(Clone, Copy)]
struct Flow {
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    local_port: u16,
    peer_port: u16,
}

fn packet(flow: Flow, sequence: u32, acknowledgment: u32, flags: u8, body: &[u8]) -> Vec<u8> {
    let total_len = 40 + body.len();
    let mut raw = vec![0u8; total_len];
    raw[0] = 0x45;
    raw[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    raw[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    raw[8] = 64;
    raw[9] = 6;
    raw[12..16].copy_from_slice(&flow.local_ip.octets());
    raw[16..20].copy_from_slice(&flow.peer_ip.octets());
    raw[20..22].copy_from_slice(&flow.local_port.to_be_bytes());
    raw[22..24].copy_from_slice(&flow.peer_port.to_be_bytes());
    raw[24..28].copy_from_slice(&sequence.to_be_bytes());
    raw[28..32].copy_from_slice(&acknowledgment.to_be_bytes());
    raw[32] = 5 << 4;
    raw[33] = flags;
    raw[34..36].copy_from_slice(&65535u16.to_be_bytes());
    raw[40..].copy_from_slice(body);
    let tcp_sum = tcp_checksum(flow.local_ip, flow.peer_ip, &raw[20..]);
    raw[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
    let ip_sum = checksum(&raw[..20]);
    raw[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    raw
}

struct Packet<'a> {
    sequence: u32,
    acknowledgment: u32,
    flags: u8,
    body: &'a [u8],
}

fn parse_packet<'a>(raw: &'a [u8], flow: Flow) -> Result<Packet<'a>, ProbeError> {
    if raw.len() < 40 || raw[0] >> 4 != 4 {
        return Err(ProbeError::Invalid("IPv4 packet"));
    }
    let ihl = usize::from(raw[0] & 15) * 4;
    if ihl < 20 || ihl + 20 > raw.len() || checksum(&raw[..ihl]) != 0 {
        return Err(ProbeError::Invalid("IPv4 header or checksum"));
    }
    if usize::from(u16::from_be_bytes([raw[2], raw[3]])) != raw.len()
        || u16::from_be_bytes([raw[6], raw[7]]) & 0x3fff != 0
        || raw[9] != 6
    {
        return Err(ProbeError::Invalid(
            "IPv4 length, fragmentation or protocol",
        ));
    }
    let source = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
    let destination = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);
    let tcp = &raw[ihl..];
    let tcp_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_len < 20 || tcp_len > tcp.len() || tcp_checksum(source, destination, tcp) != 0 {
        return Err(ProbeError::Invalid("TCP header or checksum"));
    }
    if source != flow.peer_ip
        || destination != flow.local_ip
        || u16::from_be_bytes([tcp[0], tcp[1]]) != flow.peer_port
        || u16::from_be_bytes([tcp[2], tcp[3]]) != flow.local_port
    {
        return Err(ProbeError::Invalid("TCP peer tuple"));
    }
    Ok(Packet {
        sequence: u32::from_be_bytes(tcp[4..8].try_into().unwrap()),
        acknowledgment: u32::from_be_bytes(tcp[8..12].try_into().unwrap()),
        flags: tcp[13],
        body: &tcp[tcp_len..],
    })
}

fn send<W: TimedWrite>(stream: &mut W, raw: &[u8], deadline: Instant) -> Result<(), ProbeError> {
    let mut written = 0;
    while written < raw.len() {
        stream.write_timeout(remaining(deadline)?)?;
        match stream.write(&raw[written..]) {
            Ok(0) => return Err(ProbeError::Io(io::ErrorKind::WriteZero)),
            Ok(count) => written += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
        remaining(deadline)?;
    }
    Ok(())
}

fn read_exact<R: TimedRead>(
    stream: &mut R,
    raw: &mut [u8],
    deadline: Instant,
) -> Result<(), ProbeError> {
    let mut filled = 0;
    while filled < raw.len() {
        stream.read_timeout(remaining(deadline)?)?;
        match stream.read(&mut raw[filled..]) {
            Ok(0) => return Err(ProbeError::Io(io::ErrorKind::UnexpectedEof)),
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
        remaining(deadline)?;
    }
    Ok(())
}

fn read_packet<R: TimedRead>(stream: &mut R, deadline: Instant) -> Result<Vec<u8>, ProbeError> {
    let mut raw = vec![0u8; 20];
    read_exact(stream, &mut raw, deadline)?;
    if raw[0] >> 4 != 4 || raw[0] & 15 < 5 {
        return Err(ProbeError::Invalid("IPv4 stream header"));
    }
    let size = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if size < usize::from(raw[0] & 15) * 4 + 20 {
        return Err(ProbeError::Invalid("IPv4 stream length"));
    }
    raw.resize(size, 0);
    read_exact(stream, &mut raw[20..], deadline)?;
    Ok(raw)
}

fn header_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .map(|n| n + 4)
}

#[derive(Clone, Copy)]
enum Framing {
    Length(usize),
    Chunked(usize),
    Close,
}

fn parse_http_header(bytes: &[u8]) -> Result<Option<(u16, Framing)>, ProbeError> {
    let Some(end) = header_end(bytes) else {
        return if bytes.len() > MAX_HEADERS {
            Err(ProbeError::Invalid("HTTP headers exceed limit"))
        } else {
            Ok(None)
        };
    };
    if end > MAX_HEADERS {
        return Err(ProbeError::Invalid("HTTP headers exceed limit"));
    }
    let header = std::str::from_utf8(&bytes[..end])
        .map_err(|_| ProbeError::Invalid("HTTP headers are not ASCII"))?;
    let mut lines = header.split("\r\n");
    let mut status = lines.next().unwrap_or_default().split_whitespace();
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(ProbeError::Invalid("HTTP version"));
    }
    let code = status.next().unwrap_or_default();
    let code = if code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()) {
        code.parse::<u16>().unwrap_or_default()
    } else {
        0
    };
    if !(200..=599).contains(&code) {
        return Err(ProbeError::Invalid("HTTP status"));
    }
    let mut length = None;
    let mut chunked = false;
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or(ProbeError::Invalid("HTTP header syntax"))?;
        if name.eq_ignore_ascii_case("content-length") {
            let value = value
                .trim()
                .parse::<usize>()
                .map_err(|_| ProbeError::Invalid("HTTP Content-Length"))?;
            if length.is_some_and(|prior| prior != value) || value > MAX_RESPONSE_BYTES - end {
                return Err(ProbeError::Invalid("HTTP Content-Length conflict or limit"));
            }
            length = Some(value);
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err(ProbeError::Invalid("unsupported HTTP transfer encoding"));
            }
            chunked = true;
        }
    }
    if chunked && length.is_some() {
        return Err(ProbeError::Invalid("ambiguous HTTP framing"));
    }
    let framing = if chunked {
        Framing::Chunked(end)
    } else if let Some(length) = length {
        Framing::Length(length + end)
    } else {
        Framing::Close
    };
    Ok(Some((code, framing)))
}

fn complete_chunks(mut bytes: &[u8]) -> Result<bool, ProbeError> {
    loop {
        let Some(end) = bytes.windows(2).position(|part| part == b"\r\n") else {
            return Ok(false);
        };
        if end > 1024 {
            return Err(ProbeError::Invalid("HTTP chunk header exceeds limit"));
        }
        let size = bytes[..end]
            .split(|byte| *byte == b';')
            .next()
            .unwrap_or_default();
        if size.is_empty() || size.len() > 8 || !size.iter().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(ProbeError::Invalid("HTTP chunk size"));
        }
        let size = usize::from_str_radix(std::str::from_utf8(size).unwrap(), 16)
            .map_err(|_| ProbeError::Invalid("HTTP chunk size"))?;
        if size > MAX_RESPONSE_BYTES {
            return Err(ProbeError::Invalid("HTTP chunk exceeds limit"));
        }
        bytes = &bytes[end + 2..];
        if size == 0 {
            return Ok(bytes.starts_with(b"\r\n") || header_end(bytes).is_some());
        }
        if bytes.len() < size + 2 {
            return Ok(false);
        }
        if &bytes[size..size + 2] != b"\r\n" {
            return Err(ProbeError::Invalid("HTTP chunk terminator"));
        }
        bytes = &bytes[size + 2..];
    }
}

/// Fetch one HTTP/80 response through already connected L3 read/write channels.
///
/// Every operation uses the remaining portion of a single ten-second deadline.
/// Callers must supply streams whose timeout methods actually bound blocking I/O;
/// arbitrary unbounded `Read`/`Write` implementations are intentionally excluded.
/// This minimal probe accepts in-order TCP, validates checksums and exact peer
/// tuples, and returns only a status and byte count. It does not follow redirects.
pub fn receive_http<R: TimedRead, W: TimedWrite>(
    read_stream: &mut R,
    write_stream: &mut W,
    virtual_ip: Ipv4Addr,
    target_ip: Ipv4Addr,
    host: &str,
    path: &str,
) -> Result<HttpProbeReport, ProbeError> {
    if host.is_empty()
        || !host.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || !path.starts_with('/')
        || !path.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(ProbeError::Invalid("HTTP host or path"));
    }
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: l3-probe/1\r\n\r\n"
    );
    if request.len() > 1400 {
        return Err(ProbeError::Invalid("HTTP request exceeds one packet"));
    }
    let flow = Flow {
        local_ip: virtual_ip,
        peer_ip: target_ip,
        local_port: 49152 + (OsRng.next_u32() % 16384) as u16,
        peer_port: 80,
    };
    let deadline = Instant::now() + TOTAL_TIMEOUT;
    exchange(
        read_stream,
        write_stream,
        flow,
        OsRng.next_u32(),
        request.as_bytes(),
        deadline,
    )
}

fn exchange<R: TimedRead, W: TimedWrite>(
    read_stream: &mut R,
    write_stream: &mut W,
    flow: Flow,
    initial_sequence: u32,
    request: &[u8],
    deadline: Instant,
) -> Result<HttpProbeReport, ProbeError> {
    send(
        write_stream,
        &packet(flow, initial_sequence, 0, SYN, &[]),
        deadline,
    )?;
    let raw = read_packet(read_stream, deadline)?;
    let reply = parse_packet(&raw, flow)?;
    if reply.flags & RST != 0 {
        return Err(ProbeError::RemoteReset);
    }
    let mut next_client = initial_sequence.wrapping_add(1);
    if reply.flags & (SYN | ACK | FIN) != SYN | ACK
        || reply.acknowledgment != next_client
        || !reply.body.is_empty()
    {
        return Err(ProbeError::Invalid("TCP SYN/ACK"));
    }
    let mut next_server = reply.sequence.wrapping_add(1);
    send(
        write_stream,
        &packet(flow, next_client, next_server, ACK, request),
        deadline,
    )?;
    next_client = next_client.wrapping_add(request.len() as u32);
    let mut response = Vec::new();
    let mut parsed_header = None;
    loop {
        let raw = read_packet(read_stream, deadline)?;
        let reply = parse_packet(&raw, flow)?;
        if reply.flags & RST != 0 {
            return Err(ProbeError::RemoteReset);
        }
        if reply.flags & (ACK | SYN) != ACK || reply.acknowledgment != next_client {
            return Err(ProbeError::Invalid("TCP response acknowledgment"));
        }
        if reply.sequence != next_server {
            return Err(ProbeError::Invalid("TCP response sequence"));
        }
        let closed = reply.flags & FIN != 0;
        if response.len() + reply.body.len() > MAX_RESPONSE_BYTES {
            return Err(ProbeError::Invalid("HTTP response exceeds byte limit"));
        }
        response.extend_from_slice(reply.body);
        next_server = next_server.wrapping_add(reply.body.len() as u32 + u32::from(closed));
        if !reply.body.is_empty() || closed {
            send(
                write_stream,
                &packet(flow, next_client, next_server, ACK, &[]),
                deadline,
            )?;
        }
        if parsed_header.is_none() {
            parsed_header = parse_http_header(&response)?;
        }
        if let Some((status_code, framing)) = parsed_header {
            let complete = match framing {
                Framing::Length(expected) => response.len() >= expected,
                Framing::Chunked(end) => complete_chunks(&response[end..])?,
                Framing::Close => closed,
            };
            if closed && !complete {
                return Err(ProbeError::Invalid("HTTP response truncated"));
            }
            if complete {
                send(
                    write_stream,
                    &packet(flow, next_client, next_server, FIN | ACK, &[]),
                    deadline,
                )?;
                return Ok(HttpProbeReport {
                    status_code,
                    response_bytes: response.len(),
                });
            }
        } else if closed {
            return Err(ProbeError::Invalid("HTTP headers incomplete"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    #[derive(Default)]
    struct Peer {
        inbound: VecDeque<u8>,
        pending_write: Vec<u8>,
        packets: usize,
        flow: Option<Flow>,
        next_client: u32,
        final_ack: u32,
        response: Vec<u8>,
        reset: bool,
    }

    struct FakeRead(Rc<RefCell<Peer>>);
    struct FakeWrite(Rc<RefCell<Peer>>);

    impl Read for FakeRead {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let mut peer = self.0.borrow_mut();
            let length = out.len().min(7).min(peer.inbound.len());
            for byte in &mut out[..length] {
                *byte = peer.inbound.pop_front().unwrap();
            }
            Ok(length)
        }
    }

    impl TimedRead for FakeRead {
        fn read_timeout(&mut self, remaining: Duration) -> io::Result<()> {
            assert!(!remaining.is_zero() && remaining <= TOTAL_TIMEOUT);
            Ok(())
        }
    }

    impl Write for FakeWrite {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let length = bytes.len().min(9);
            let mut peer = self.0.borrow_mut();
            peer.pending_write.extend_from_slice(&bytes[..length]);
            if peer.pending_write.len() >= 4 {
                let size = usize::from(u16::from_be_bytes([
                    peer.pending_write[2],
                    peer.pending_write[3],
                ]));
                if peer.pending_write.len() == size {
                    let raw = std::mem::take(&mut peer.pending_write);
                    let flow = Flow {
                        local_ip: Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]),
                        peer_ip: Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]),
                        local_port: u16::from_be_bytes([raw[22], raw[23]]),
                        peer_port: u16::from_be_bytes([raw[20], raw[21]]),
                    };
                    let request = parse_packet(&raw, flow).unwrap();
                    peer.packets += 1;
                    peer.flow = Some(flow);
                    if request.flags == SYN {
                        peer.next_client = request.sequence.wrapping_add(1);
                        let ack = peer.next_client;
                        peer.inbound
                            .extend(packet(flow, u32::MAX - 4, ack, SYN | ACK, &[]));
                    } else if !request.body.is_empty() {
                        assert_eq!(request.sequence, peer.next_client);
                        assert_eq!(request.acknowledgment, u32::MAX - 3);
                        assert!(request.body.starts_with(b"GET / HTTP/1.1\r\n"));
                        peer.next_client = request.sequence.wrapping_add(request.body.len() as u32);
                        let ack = peer.next_client;
                        if peer.reset {
                            peer.inbound
                                .extend(packet(flow, u32::MAX - 3, ack, RST | ACK, &[]));
                        } else {
                            let body = peer.response.clone();
                            let split = body.len().min(13);
                            peer.inbound.extend(packet(
                                flow,
                                u32::MAX - 3,
                                ack,
                                ACK,
                                &body[..split],
                            ));
                            let end_sequence = (u32::MAX - 3).wrapping_add(split as u32);
                            peer.inbound.extend(packet(
                                flow,
                                end_sequence,
                                ack,
                                ACK | FIN,
                                &body[split..],
                            ));
                            peer.final_ack = (u32::MAX - 3).wrapping_add(body.len() as u32 + 1);
                        }
                    } else if request.flags & FIN != 0 {
                        assert_eq!(request.acknowledgment, peer.final_ack);
                    }
                }
            }
            Ok(length)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl TimedWrite for FakeWrite {
        fn write_timeout(&mut self, remaining: Duration) -> io::Result<()> {
            assert!(!remaining.is_zero() && remaining <= TOTAL_TIMEOUT);
            Ok(())
        }
    }

    fn fake_peer(response: &[u8], reset: bool) -> (FakeRead, FakeWrite, Rc<RefCell<Peer>>) {
        let peer = Rc::new(RefCell::new(Peer {
            response: response.to_vec(),
            reset,
            ..Peer::default()
        }));
        (FakeRead(peer.clone()), FakeWrite(peer.clone()), peer)
    }

    #[test]
    fn complete_http_exchange_survives_split_io_and_sequence_wrap() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let (mut read, mut write, peer) = fake_peer(response, false);
        let result = receive_http(
            &mut read,
            &mut write,
            Ipv4Addr::new(198, 51, 100, 8),
            Ipv4Addr::new(192, 0, 2, 7),
            "internal.example",
            "/",
        )
        .unwrap();
        assert_eq!(
            result,
            HttpProbeReport {
                status_code: 200,
                response_bytes: response.len()
            }
        );
        assert_eq!(peer.borrow().packets, 5);
        assert!(peer.borrow().inbound.is_empty());
    }

    #[test]
    fn rejects_reset_and_truncated_http_response() {
        for (response, reset) in [
            (&b""[..], true),
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort"[..],
                false,
            ),
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nshort\r\n"[..],
                false,
            ),
        ] {
            let (mut read, mut write, _) = fake_peer(response, reset);
            assert!(receive_http(
                &mut read,
                &mut write,
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(192, 0, 2, 7),
                "internal.example",
                "/"
            )
            .is_err());
        }
    }

    #[test]
    fn complete_chunked_http_validates_last_chunk() {
        let response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let (mut read, mut write, _) = fake_peer(response, false);
        let report = receive_http(
            &mut read,
            &mut write,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(192, 0, 2, 7),
            "internal.example",
            "/",
        )
        .unwrap();
        assert_eq!(report.status_code, 200);
        assert_eq!(report.response_bytes, response.len());
        assert!(complete_chunks(b"z\r\nhello\r\n0\r\n\r\n").is_err());
    }

    #[test]
    fn invalid_http_and_deadline_send_no_packet() {
        let (mut read, mut write, peer) = fake_peer(b"", false);
        assert!(receive_http(
            &mut read,
            &mut write,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(192, 0, 2, 7),
            "bad\r\nhost",
            "/"
        )
        .is_err());
        let flow = Flow {
            local_ip: Ipv4Addr::LOCALHOST,
            peer_ip: Ipv4Addr::new(192, 0, 2, 7),
            local_port: 50000,
            peer_port: 80,
        };
        assert!(matches!(
            exchange(
                &mut read,
                &mut write,
                flow,
                7,
                b"GET / HTTP/1.1\r\n\r\n",
                Instant::now() - Duration::from_millis(1)
            ),
            Err(ProbeError::Timeout)
        ));
        assert_eq!(peer.borrow().packets, 0);
    }

    #[test]
    fn rejects_corrupt_checksum_and_ambiguous_http_framing() {
        let incoming = Flow {
            local_ip: Ipv4Addr::new(192, 0, 2, 7),
            peer_ip: Ipv4Addr::LOCALHOST,
            local_port: 80,
            peer_port: 50000,
        };
        let local = Flow {
            local_ip: incoming.peer_ip,
            peer_ip: incoming.local_ip,
            local_port: 50000,
            peer_port: 80,
        };
        let mut raw = packet(incoming, 1, 2, ACK, b"body");
        raw[40] ^= 1;
        assert!(parse_packet(&raw, local).is_err());
        assert!(parse_http_header(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .is_err());
    }
}
