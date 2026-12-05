//! A bounded TCP byte stream over established raw-IPv4 VPN read/write channels.
//! Only an in-process smoltcp interface is created: there are no OS adapters,
//! routes, DNS settings, raw sockets, or administrator privileges involved.

use crate::tcp_probe::{TimedRead, TimedWrite};
use rsa::rand_core::{OsRng, RngCore};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub(crate) const MTU: usize = 1400;
pub(crate) const TCP_BUFFER: usize = 64 * 1024;
pub(crate) const QUEUE_LIMIT: usize = 64;
const TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Default)]
pub(crate) struct PacketDevice {
    pub(crate) incoming: VecDeque<Vec<u8>>,
    pub(crate) outgoing: VecDeque<Vec<u8>>,
}

pub(crate) struct Received(Vec<u8>);

impl phy::RxToken for Received {
    fn consume<T, F: FnOnce(&[u8]) -> T>(self, f: F) -> T {
        f(&self.0)
    }
}

pub(crate) struct Transmit<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::TxToken for Transmit<'_> {
    fn consume<T, F: FnOnce(&mut [u8]) -> T>(self, length: usize, f: F) -> T {
        let mut packet = vec![0; length];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for PacketDevice {
    type RxToken<'a> = Received;
    type TxToken<'a> = Transmit<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Received, Transmit<'_>)> {
        if self.outgoing.len() >= QUEUE_LIMIT {
            return None;
        }
        self.incoming
            .pop_front()
            .map(|packet| (Received(packet), Transmit(&mut self.outgoing)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Transmit<'_>> {
        (self.outgoing.len() < QUEUE_LIMIT).then_some(Transmit(&mut self.outgoing))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = MTU;
        capabilities.max_burst_size = Some(QUEUE_LIMIT);
        capabilities
    }
}

fn timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "user-space TCP deadline elapsed")
}

pub(crate) fn timestamp(start: Instant) -> SmolInstant {
    SmolInstant::from_millis(start.elapsed().as_millis().min(i64::MAX as u128) as i64)
}

pub(crate) fn interface(
    device: &mut PacketDevice,
    local_ip: Ipv4Addr,
    gateway: Ipv4Addr,
) -> Interface {
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = OsRng.next_u64();
    let mut interface = Interface::new(config, device, SmolInstant::from_millis(0));
    interface.update_ip_addrs(|addresses| {
        addresses
            .push(IpCidr::new(IpAddress::Ipv4(local_ip), 32))
            .expect("one in-process IP address");
    });
    interface
        .routes_mut()
        .add_default_ipv4_route(gateway)
        .expect("one in-process route");
    interface
}

pub(crate) fn take_packet(buffer: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    if buffer.len() < 20 {
        return Ok(None);
    }
    let header_length = usize::from(buffer[0] & 0x0f) * 4;
    let packet_length = usize::from(u16::from_be_bytes([buffer[2], buffer[3]]));
    if buffer[0] >> 4 != 4 || header_length < 20 || packet_length < header_length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid raw IPv4 stream header",
        ));
    }
    if buffer.len() < packet_length {
        return Ok(None);
    }
    Ok(Some(buffer.drain(..packet_length).collect()))
}

/// TCP stream for nesting a normal TLS client inside an L3 VPN connection.
///
/// `R` and `W` are the already authenticated L3 receive/transmit channels.
/// They must apply the supplied timeout to each blocking I/O operation. The
/// entire connect/TLS/HTTP lifetime shares one deadline (ten seconds by default).
/// The gateway is used only by this private stack, never by the host OS.
pub struct RawTcpStream<R: TimedRead, W: TimedWrite> {
    reader: R,
    writer: W,
    device: PacketDevice,
    interface: Interface,
    sockets: SocketSet<'static>,
    socket: SocketHandle,
    wire_buffer: Vec<u8>,
    started: Instant,
    deadline: Instant,
}

impl<R: TimedRead, W: TimedWrite> std::fmt::Debug for RawTcpStream<R, W> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RawTcpStream")
            .field(
                "state",
                &self.sockets.get::<tcp::Socket>(self.socket).state(),
            )
            .finish_non_exhaustive()
    }
}

impl<R: TimedRead, W: TimedWrite> RawTcpStream<R, W> {
    pub fn connect(
        reader: R,
        writer: W,
        virtual_ip: Ipv4Addr,
        gateway: Ipv4Addr,
        target: Ipv4Addr,
        port: u16,
    ) -> io::Result<Self> {
        Self::connect_until(
            reader,
            writer,
            virtual_ip,
            gateway,
            target,
            port,
            Instant::now() + TOTAL_TIMEOUT,
        )
    }

    pub fn connect_until(
        reader: R,
        writer: W,
        virtual_ip: Ipv4Addr,
        gateway: Ipv4Addr,
        target: Ipv4Addr,
        port: u16,
        deadline: Instant,
    ) -> io::Result<Self> {
        if port == 0
            || virtual_ip.is_unspecified()
            || virtual_ip.is_multicast()
            || virtual_ip.is_broadcast()
            || gateway.is_unspecified()
            || gateway.is_multicast()
            || gateway.is_broadcast()
            || target.is_unspecified()
            || target.is_multicast()
            || target.is_broadcast()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TCP endpoint",
            ));
        }
        if deadline <= Instant::now() {
            return Err(timeout());
        }
        let mut device = PacketDevice::default();
        let mut interface = interface(&mut device, virtual_ip, gateway);
        let mut tcp_socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        );
        tcp_socket.set_ack_delay(None);
        tcp_socket.set_nagle_enabled(false);
        tcp_socket.set_timeout(Some(SmolDuration::from_secs(10)));
        let mut sockets = SocketSet::new(vec![]);
        let socket = sockets.add(tcp_socket);
        let local_port = 49152 + (OsRng.next_u32() % 16384) as u16;
        sockets
            .get_mut::<tcp::Socket>(socket)
            .connect(
                interface.context(),
                (IpAddress::Ipv4(target), port),
                (IpAddress::Ipv4(virtual_ip), local_port),
            )
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TCP connect rejected"))?;
        let mut stream = Self {
            reader,
            writer,
            device,
            interface,
            sockets,
            socket,
            wire_buffer: Vec::new(),
            started: Instant::now(),
            deadline,
        };
        loop {
            stream.poll_and_send()?;
            match stream.sockets.get::<tcp::Socket>(stream.socket).state() {
                tcp::State::Established | tcp::State::CloseWait => return Ok(stream),
                tcp::State::Closed => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "TCP peer refused connection",
                    ));
                }
                _ => stream.receive_and_poll()?,
            }
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(timeout)
    }

    fn poll_and_send(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.interface
            .poll(timestamp(self.started), &mut self.device, &mut self.sockets);
        while let Some(packet) = self.device.outgoing.pop_front() {
            let mut offset = 0;
            while offset < packet.len() {
                self.writer.write_timeout(self.remaining()?)?;
                match self.writer.write(&packet[offset..]) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(count) => offset += count,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
        }
        self.writer.write_timeout(self.remaining()?)?;
        self.writer.flush()
    }

    fn receive_and_poll(&mut self) -> io::Result<()> {
        while let Some(packet) = take_packet(&mut self.wire_buffer)? {
            if self.device.incoming.len() >= QUEUE_LIMIT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "IPv4 receive burst exceeds limit",
                ));
            }
            self.device.incoming.push_back(packet);
        }
        if !self.device.incoming.is_empty() {
            return self.poll_and_send();
        }
        let now = timestamp(self.started);
        let wait = self
            .interface
            .poll_delay(now, &self.sockets)
            .map(|duration| Duration::from_millis(duration.total_millis()))
            .unwrap_or(POLL_INTERVAL)
            .max(Duration::from_millis(1))
            .min(POLL_INTERVAL)
            .min(self.remaining()?);
        self.reader.read_timeout(wait)?;
        let mut bytes = [0u8; 8192];
        match self.reader.read(&mut bytes) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => {
                self.wire_buffer.extend_from_slice(&bytes[..count]);
                if self.wire_buffer.len() > 65535 + bytes.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "raw IPv4 buffer exceeds limit",
                    ));
                }
                while let Some(packet) = take_packet(&mut self.wire_buffer)? {
                    if self.device.incoming.len() >= QUEUE_LIMIT {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "IPv4 receive burst exceeds limit",
                        ));
                    }
                    self.device.incoming.push_back(packet);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
        self.poll_and_send()
    }

    pub fn shutdown(&mut self) -> io::Result<()> {
        self.sockets.get_mut::<tcp::Socket>(self.socket).close();
        self.poll_and_send()
    }

    pub fn into_channels(self) -> (R, W) {
        (self.reader, self.writer)
    }
}

impl<R: TimedRead, W: TimedWrite> Read for RawTcpStream<R, W> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        loop {
            self.poll_and_send()?;
            let socket = self.sockets.get_mut::<tcp::Socket>(self.socket);
            if socket.can_recv() {
                let count = socket.recv_slice(bytes).map_err(|_| {
                    io::Error::new(io::ErrorKind::ConnectionReset, "TCP receive closed")
                })?;
                self.poll_and_send()?;
                return Ok(count);
            }
            if !socket.may_recv() {
                return if socket.state() == tcp::State::Closed {
                    Err(io::ErrorKind::ConnectionReset.into())
                } else {
                    Ok(0)
                };
            }
            self.receive_and_poll()?;
        }
    }
}

impl<R: TimedRead, W: TimedWrite> Write for RawTcpStream<R, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        loop {
            self.poll_and_send()?;
            let socket = self.sockets.get_mut::<tcp::Socket>(self.socket);
            if !socket.may_send() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if socket.can_send() {
                let count = socket
                    .send_slice(bytes)
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TCP send closed"))?;
                self.poll_and_send()?;
                return Ok(count);
            }
            self.receive_and_poll()?;
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        loop {
            self.poll_and_send()?;
            let socket = self.sockets.get::<tcp::Socket>(self.socket);
            if socket.send_queue() == 0 {
                return Ok(());
            }
            if !socket.is_open() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.receive_and_poll()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
    const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

    struct Peer {
        device: PacketDevice,
        interface: Interface,
        sockets: SocketSet<'static>,
        handle: SocketHandle,
        input: Vec<u8>,
        output: VecDeque<u8>,
        received: Vec<u8>,
        pending: Vec<u8>,
        expected: usize,
        started: Instant,
        max_packet: usize,
    }

    impl Peer {
        fn new(expected: usize) -> Self {
            let mut device = PacketDevice::default();
            let interface = interface(&mut device, SERVER, CLIENT);
            let socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
                tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
            );
            let mut sockets = SocketSet::new(vec![]);
            let handle = sockets.add(socket);
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            socket.set_ack_delay(None);
            socket.set_nagle_enabled(false);
            socket.listen(443).unwrap();
            Self {
                device,
                interface,
                sockets,
                handle,
                input: Vec::new(),
                output: VecDeque::new(),
                received: Vec::new(),
                pending: Vec::new(),
                expected,
                started: Instant::now(),
                max_packet: 0,
            }
        }

        fn poll(&mut self) -> io::Result<()> {
            while let Some(packet) = take_packet(&mut self.input)? {
                self.max_packet = self.max_packet.max(packet.len());
                self.device.incoming.push_back(packet);
            }
            let now = timestamp(self.started);
            self.interface
                .poll(now, &mut self.device, &mut self.sockets);
            let socket = self.sockets.get_mut::<tcp::Socket>(self.handle);
            while socket.can_recv() {
                let mut bytes = [0u8; 2048];
                let count = socket.recv_slice(&mut bytes).unwrap();
                self.received.extend_from_slice(&bytes[..count]);
                self.pending.extend_from_slice(&bytes[..count]);
            }
            if socket.can_send() && !self.pending.is_empty() {
                let count = socket.send_slice(&self.pending).unwrap();
                self.pending.drain(..count);
            }
            if self.received.len() == self.expected && self.pending.is_empty() {
                socket.close();
            }
            self.interface
                .poll(now, &mut self.device, &mut self.sockets);
            while let Some(packet) = self.device.outgoing.pop_front() {
                self.output.extend(packet);
            }
            Ok(())
        }
    }

    struct FakeRead(Rc<RefCell<Peer>>);
    struct FakeWrite(Rc<RefCell<Peer>>);

    impl Read for FakeRead {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let mut peer = self.0.borrow_mut();
            peer.poll()?;
            let count = bytes.len().min(7).min(peer.output.len());
            if count == 0 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            for destination in &mut bytes[..count] {
                *destination = peer.output.pop_front().unwrap();
            }
            Ok(count)
        }
    }

    impl TimedRead for FakeRead {
        fn read_timeout(&mut self, _remaining: Duration) -> io::Result<()> {
            Ok(())
        }
    }

    impl Write for FakeWrite {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut peer = self.0.borrow_mut();
            let count = bytes.len().min(11);
            peer.input.extend_from_slice(&bytes[..count]);
            peer.poll()?;
            Ok(count)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.borrow_mut().poll()
        }
    }

    impl TimedWrite for FakeWrite {
        fn write_timeout(&mut self, _remaining: Duration) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn byte_stream_survives_split_l3_io_and_tcp_segmentation() {
        let payload = (0..20000)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        let peer = Rc::new(RefCell::new(Peer::new(payload.len())));
        let mut stream = RawTcpStream::connect(
            FakeRead(peer.clone()),
            FakeWrite(peer.clone()),
            CLIENT,
            CLIENT,
            SERVER,
            443,
        )
        .unwrap();
        stream.write_all(&payload).unwrap();
        stream.flush().unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        assert_eq!(response, payload);
        assert_eq!(peer.borrow().received, payload);
        assert!(peer.borrow().max_packet <= MTU);
        stream.shutdown().unwrap();
    }

    #[test]
    fn tcp_connection_refusal_and_expired_deadline_return_errors() {
        let peer = Rc::new(RefCell::new(Peer::new(1)));
        let refused = RawTcpStream::connect(
            FakeRead(peer.clone()),
            FakeWrite(peer.clone()),
            CLIENT,
            CLIENT,
            SERVER,
            80,
        );
        assert_eq!(
            refused.err().unwrap().kind(),
            io::ErrorKind::ConnectionRefused
        );
        let expired = RawTcpStream::connect_until(
            FakeRead(peer.clone()),
            FakeWrite(peer),
            CLIENT,
            CLIENT,
            SERVER,
            443,
            Instant::now() - Duration::from_millis(1),
        );
        assert_eq!(expired.err().unwrap().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn native_tls_client_hello_crosses_the_virtual_tcp_stream() {
        let peer = Rc::new(RefCell::new(Peer::new(usize::MAX)));
        let stream = RawTcpStream::connect_until(
            FakeRead(peer.clone()),
            FakeWrite(peer.clone()),
            CLIENT,
            CLIENT,
            SERVER,
            443,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        let connector = native_tls::TlsConnector::new().unwrap();
        // The fake peer echoes TCP bytes; it is deliberately not a TLS server.
        // This verifies the actual native TLS transport boundary, not a completed handshake.
        assert!(connector.connect("user-tcp.example.test", stream).is_err());
        let received = &peer.borrow().received;
        assert!(received.len() > 5);
        assert_eq!(received[0], 22); // TLS handshake record.
        assert_eq!(received[1], 3);
    }

    #[test]
    fn raw_ipv4_stream_rejects_bad_headers_and_preserves_partial_packets() {
        let mut partial = vec![0x45, 0, 0, 20];
        assert!(take_packet(&mut partial).unwrap().is_none());
        partial.resize(20, 0);
        assert_eq!(take_packet(&mut partial).unwrap().unwrap().len(), 20);
        assert!(partial.is_empty());
        let mut invalid = vec![0; 20];
        assert_eq!(
            take_packet(&mut invalid).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
