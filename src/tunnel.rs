//! A WireGuard tunnel to one relay, inside this process.
//!
//! The tunnel carries only the traffic of the tests. The connection of the
//! computer does not change. WireGuard is `boringtun`, TCP and UDP are `smoltcp`.

use crate::key::{self, Key};
use crate::measure::*;
use crate::relays::Relay;
use crate::Res;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const WIREGUARD_PORT: u16 = 51820;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
/// A handshake packet with no answer after this time is sent again.
const HANDSHAKE_RETRY: Duration = Duration::from_millis(500);
/// Smaller than the MTU of all usual lines, minus the WireGuard header.
const MTU: usize = 1280;
static TUNNEL_INDEX: AtomicU32 = AtomicU32::new(1);
/// The most time for one HTTPS request through the tunnel, from the TCP connect
/// to the end of the reply. The DNS lookup before it has its own `DNS_TIMEOUT`.
const HTTPS_TIMEOUT: Duration = Duration::from_secs(20);

/// The encrypted UDP link to the relay.
struct Link {
    udp: UdpSocket,
    wireguard: Box<Tunn>,
    buf: Vec<u8>,
}

impl Link {
    /// Do the WireGuard handshake. Returns the link and the round trip of the handshake.
    fn open(key: &Key, relay: &Relay) -> Res<(Link, f64)> {
        let udp = UdpSocket::bind("0.0.0.0:0")?;
        udp.connect((relay.ipv4_addr_in, WIREGUARD_PORT))?;
        udp.set_read_timeout(Some(Duration::from_millis(1)))?;
        let wireguard = Tunn::new(
            StaticSecret::from(key::decode(&key.private_key)?),
            PublicKey::from(key::decode(&relay.public_key)?),
            None,
            None,
            TUNNEL_INDEX.fetch_add(1, Ordering::Relaxed),
            None,
        );
        let mut link = Link {
            udp,
            wireguard: Box::new(wireguard),
            buf: vec![0; 2048],
        };

        let start = Instant::now();
        let mut sent = start;
        let mut datagram = [0u8; 2048];
        link.initiate(false);
        while link.wireguard.time_since_last_handshake().is_none() {
            if start.elapsed() > HANDSHAKE_TIMEOUT {
                return Err("no handshake".into());
            }
            if sent.elapsed() > HANDSHAKE_RETRY {
                link.initiate(true);
                sent = Instant::now();
            }
            let Ok(n) = link.udp.recv(&mut datagram) else {
                continue;
            };
            // A handshake reply has no IP packet in it, so the sink does nothing.
            link.decrypt(&datagram[..n], &mut |_| {});
        }
        Ok((link, ms(sent.elapsed())))
    }

    fn initiate(&mut self, again: bool) {
        if let TunnResult::WriteToNetwork(p) = self.wireguard.format_handshake_initiation(&mut self.buf, again) {
            let _ = self.udp.send(p);
        }
    }

    /// Decrypt one datagram from the relay. An IP packet in it goes to `sink`.
    fn decrypt(&mut self, datagram: &[u8], sink: &mut impl FnMut(&[u8])) {
        let mut source = datagram;
        loop {
            match self.wireguard.decapsulate(None, source, &mut self.buf) {
                // A handshake or keepalive reply. Then ask for queued packets.
                TunnResult::WriteToNetwork(p) => {
                    let _ = self.udp.send(p);
                    source = &[];
                }
                TunnResult::WriteToTunnelV4(p, _) => return sink(p),
                _ => return,
            }
        }
    }

    /// Encrypt one IP packet and send it to the relay.
    fn encrypt(&mut self, packet: &[u8]) {
        if let TunnResult::WriteToNetwork(p) = self.wireguard.encapsulate(packet, &mut self.buf) {
            let _ = self.udp.send(p);
        }
    }

    fn timers(&mut self) {
        if let TunnResult::WriteToNetwork(p) = self.wireguard.update_timers(&mut self.buf) {
            let _ = self.udp.send(p);
        }
    }
}

/// IP packets between `smoltcp` and the link.
#[derive(Default)]
struct Queue {
    from_relay: VecDeque<Vec<u8>>,
    to_relay: VecDeque<Vec<u8>>,
}

struct Received(Vec<u8>);
struct ToSend<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for Received {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}

impl phy::TxToken for ToSend<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl phy::Device for Queue {
    type RxToken<'a> = Received;
    type TxToken<'a> = ToSend<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Received, ToSend<'_>)> {
        let packet = self.from_relay.pop_front()?;
        Some((Received(packet), ToSend(&mut self.to_relay)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<ToSend<'_>> {
        Some(ToSend(&mut self.to_relay))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

fn ip(a: Ipv4Addr) -> IpAddress {
    IpAddress::Ipv4(Ipv4Address::from_bytes(&a.octets()))
}

pub fn tls_config() -> Arc<ClientConfig> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// One HTTPS download through the tunnel.
struct Download {
    socket: SocketHandle,
    tls: ClientConnection,
    requested: bool,
    /// The head of the reply that arrived: the status line and the headers,
    /// up to and with the empty line that ends them. See `body_bytes`.
    head: Vec<u8>,
    /// The bytes of the file that arrived: the body of the reply, not its head.
    bytes: u64,
    /// Why the server refused this download (see `refusal`). It then stops,
    /// and the other downloads go on.
    refused: Option<String>,
}

/// The end of the head of an HTTP reply: an empty line.
const HEAD_END: &[u8] = b"\r\n\r\n";

/// Take `piece`, the next plain bytes of a reply: add the part that belongs to
/// the head to `head`, and return the number of bytes of the body.
fn body_bytes(head: &mut Vec<u8>, piece: &[u8]) -> u64 {
    if head.ends_with(HEAD_END) {
        return piece.len() as u64;
    }
    for (i, &byte) in piece.iter().enumerate() {
        head.push(byte);
        if head.ends_with(HEAD_END) {
            return (piece.len() - i - 1) as u64;
        }
    }
    0
}

/// True if the status line in `head` is there and its status is not 200.
fn status_refused(head: &[u8]) -> bool {
    head.len() >= 12 && &head[9..12] != b"200"
}

/// Why the server refused a download, from its head: "status 429", for
/// example. `None` while the status is 200 or not there yet.
fn refusal(head: &[u8]) -> Option<String> {
    status_refused(head).then(|| format!("status {}", String::from_utf8_lossy(&head[9..12])))
}

/// Why a run of the downloads of one file gave no result, or `None` if it has
/// one: at least one download got the whole head of a reply of 200 (`sent`).
/// The reason is the first refusal (`refused`), or "no reply" if the server
/// refused none (no connect, or no TLS handshake, in the time of the test).
fn no_result(sent: bool, refused: &[&str]) -> Option<String> {
    if sent {
        return None;
    }
    Some(refused.first().map_or("no reply".to_owned(), |r| (*r).to_owned()))
}

/// True if the whole head of the reply arrived, with the status 200: the
/// server sends the file.
fn replied(head: &[u8]) -> bool {
    head.ends_with(HEAD_END) && head.get(9..12) == Some(b"200".as_slice())
}

/// True if the file of a download ended (see `Load::ended`): it got a reply
/// of 200, so it was connected, and now its socket can receive no more
/// (`may_recv` false). A socket that never connected cannot receive either.
fn download_ended(head: &[u8], may_recv: bool) -> bool {
    replied(head) && !may_recv
}

/// The downloads of a full test: the probes while they ran, the speed in
/// Mbps, and what they got.
struct Busy {
    probes: Vec<(usize, f64)>,
    mbps: f64,
    load: Load,
    /// The file of `LOAD_FILES` that was downloaded.
    file: (&'static str, &'static str),
}

/// The run to keep after a slow run `first` ran `again` (`None`: the second
/// time, the server refused or gave no reply, or the lookup of its name
/// failed): the faster one, with the speed of the other in `other_mbps`. The
/// first if the two are the same, or if the second has no result.
fn keep_faster(first: Busy, again: Option<Busy>) -> Busy {
    match again {
        Some(mut again) if again.mbps > first.mbps => {
            again.load.other_mbps = Some(first.mbps);
            again
        }
        Some(again) => {
            let mut first = first;
            first.load.other_mbps = Some(again.mbps);
            first
        }
        None => first,
    }
}

/// The run to keep of a full test: `first`, or, if it is slow for the usual
/// speed `usual` (see `SLOW_RATIO`), the faster of it and a second run of the
/// same file, from `again`.
fn rerun_if_slow(
    first: Option<Busy>,
    usual: Option<f64>,
    again: impl FnOnce((&'static str, &'static str)) -> Option<Busy>,
) -> Option<Busy> {
    let first = first?;
    if !slow(first.mbps, usual) {
        return Some(first);
    }
    let second = again(first.file);
    Some(keep_faster(first, second))
}

pub struct Tunnel {
    link: Link,
    queue: Queue,
    interface: Interface,
    sockets: SocketSet<'static>,
    opened: Instant,
    timers_at: Instant,
    local_port: u16,
    dns: Ipv4Addr,
    pub handshake_ms: f64,
}

impl Tunnel {
    pub fn open(key: &Key, relay: &Relay, dns: Ipv4Addr) -> Res<Tunnel> {
        let (link, handshake_ms) = Link::open(key, relay)?;
        let mut queue = Queue::default();
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand_core::RngCore::next_u64(&mut rand_core::OsRng);
        let mut interface = Interface::new(config, &mut queue, smoltcp::time::Instant::ZERO);
        interface.update_ip_addrs(|addresses| {
            let _ = addresses.push(IpCidr::new(ip(key.address), 32));
        });
        let gateway = Ipv4Address::from_bytes(&key.address.octets());
        interface
            .routes_mut()
            .add_default_ipv4_route(gateway)
            .map_err(|_| "no route")?;
        let now = Instant::now();
        Ok(Tunnel {
            link,
            queue,
            interface,
            sockets: SocketSet::new(vec![]),
            opened: now,
            timers_at: now,
            // A random first port: each test then uses other connections
            // (address and ports) than the test before it, so what the relay
            // or the server still knows of an old connection does not hit a
            // new one.
            local_port: 49152 + (rand_core::RngCore::next_u32(&mut rand_core::OsRng) % (65000 - 49152)) as u16,
            dns,
            handshake_ms,
        })
    }

    /// Move packets between the relay and the sockets. Waits 1 ms at most for a packet.
    fn pump(&mut self) {
        let mut datagram = [0u8; 2048];
        for _ in 0..64 {
            let Ok(n) = self.link.udp.recv(&mut datagram) else {
                break;
            };
            let queue = &mut self.queue;
            self.link.decrypt(&datagram[..n], &mut |packet| {
                queue.from_relay.push_back(packet.to_vec())
            });
        }
        let now = smoltcp::time::Instant::from_micros(self.opened.elapsed().as_micros() as i64);
        self.interface.poll(now, &mut self.queue, &mut self.sockets);
        while let Some(packet) = self.queue.to_relay.pop_front() {
            self.link.encrypt(&packet);
        }
        if self.timers_at.elapsed() > Duration::from_millis(100) {
            self.link.timers();
            self.timers_at = Instant::now();
        }
    }

    fn next_port(&mut self) -> u16 {
        self.local_port = if self.local_port >= 65000 {
            49152
        } else {
            self.local_port + 1
        };
        self.local_port
    }

    /// Start a TCP connect. The connect completes during later `pump` calls.
    fn tcp_open(&mut self, address: Ipv4Addr, receive_buffer: usize, send_buffer: usize) -> SocketHandle {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; receive_buffer]),
            tcp::SocketBuffer::new(vec![0; send_buffer]),
        );
        let port = self.next_port();
        let _ = socket.connect(self.interface.context(), (ip(address), 443), port);
        self.sockets.add(socket)
    }

    fn tcp_state(&self, socket: SocketHandle) -> tcp::State {
        self.sockets.get::<tcp::Socket>(socket).state()
    }

    fn tcp_close(&mut self, socket: SocketHandle) {
        self.sockets.get_mut::<tcp::Socket>(socket).abort();
        self.pump();
        self.sockets.remove(socket);
    }

    /// Time of one TCP connect through the tunnel. A failure counts as the timeout.
    fn round_trip_ms(&mut self, target: Ipv4Addr) -> f64 {
        let socket = self.tcp_open(target, 1024, 1024);
        let start = Instant::now();
        let time = loop {
            self.pump();
            match self.tcp_state(socket) {
                tcp::State::Established => break ms(start.elapsed()),
                tcp::State::Closed => break ms(PROBE_TIMEOUT),
                _ if start.elapsed() > PROBE_TIMEOUT => break ms(PROBE_TIMEOUT),
                _ => {}
            }
        };
        self.tcp_close(socket);
        time
    }

    /// One DNS lookup at the resolver of the relay: (time, address).
    fn lookup(&mut self, name: &str) -> (f64, Option<Ipv4Addr>) {
        let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 2048]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        let port = self.next_port();
        let _ = socket.bind(port);
        let _ = socket.send_slice(&dns_query(name, port), IpEndpoint::new(ip(self.dns), 53));
        let socket = self.sockets.add(socket);
        let start = Instant::now();
        let mut reply = [0u8; 2048];
        let result = loop {
            self.pump();
            match self.sockets.get_mut::<udp::Socket>(socket).recv_slice(&mut reply) {
                Ok((n, _)) if n >= 2 && reply[..2] == port.to_be_bytes() => {
                    break (ms(start.elapsed()), dns_answer(&reply[..n]));
                }
                _ if start.elapsed() > DNS_TIMEOUT => break (ms(DNS_TIMEOUT), None),
                _ => {}
            }
        };
        self.sockets.remove(socket);
        result
    }

    fn dns_ms(&mut self) -> f64 {
        let times: Vec<f64> = DNS_NAMES.iter().map(|name| self.lookup(name).0).collect();
        quantile(&times, 0.5)
    }

    fn idle(&mut self) -> Idle {
        let probes: Vec<_> = (0..IDLE_PROBES)
            .map(|i| (i % 3, self.round_trip_ms(PROBE_TARGETS[i % 3])))
            .collect();
        Idle::new(&probes)
    }

    /// A small measurement that uses almost no data: DNS plus idle round trip.
    pub fn light(&mut self) -> f64 {
        self.dns_ms() + self.idle().ms
    }

    /// The full measurement. It downloads data for some seconds. `usual`: the
    /// usual download speed of the relay (see `store::usual_mbps`). A run that
    /// is slow for it runs again, and the faster run is kept: see `SLOW_RATIO`.
    /// The downloads get the first file of `LOAD_FILES` whose server sends it:
    /// see `loaded`.
    pub fn sample(&mut self, relay: &str, tls: &Arc<ClientConfig>, usual: Option<f64>) -> Sample {
        let dns = self.dns_ms();
        let idle = self.idle();
        let mut skipped = Vec::new();
        let first = LOAD_FILES.iter().find_map(|&file| match self.loaded(tls, file) {
            Ok(busy) => Some(busy),
            Err(why) => {
                skipped.push(format!("{}: {why}", file.0));
                None
            }
        });
        let mut sample = match rerun_if_slow(first, usual, |file| self.loaded(tls, file).ok()) {
            Some(busy) => {
                let mut sample = Sample::new(
                    relay,
                    self.handshake_ms,
                    dns,
                    idle.ms,
                    (idle.loaded_ms(&busy.probes), busy.mbps),
                );
                sample.load = Some(busy.load);
                sample
            }
            // No server sent a file: the line was not busy, and the speed is unknown.
            None => Sample::new(relay, self.handshake_ms, dns, idle.ms, (idle.ms, 0.0)),
        };
        sample.skipped = skipped;
        sample
    }

    /// One HTTPS request through the tunnel. `request` is a whole HTTP/1.0
    /// request, so the server closes the connection after its reply. Returns
    /// the whole reply: the status line, the headers and the body.
    pub fn https(&mut self, tls: &Arc<ClientConfig>, host: &str, request: &[u8]) -> Res<Vec<u8>> {
        let address = self
            .lookup(host)
            .1
            .ok_or_else(|| format!("no address for {host} at the resolver of the relay"))?;
        let mut connection = ClientConnection::new(tls.clone(), ServerName::try_from(host.to_owned())?)?;
        let socket = self.tcp_open(address, 256 * 1024, 64 * 1024);
        let result = self.exchange(socket, &mut connection, request);
        self.tcp_close(socket);
        result
    }

    /// Send `request` on an open TLS connection and read the reply up to its end.
    fn exchange(&mut self, socket: SocketHandle, tls: &mut ClientConnection, request: &[u8]) -> Res<Vec<u8>> {
        let start = Instant::now();
        let mut sent = false;
        let mut reply = Vec::new();
        loop {
            if start.elapsed() > HTTPS_TIMEOUT {
                return Err("no complete reply through the tunnel".into());
            }
            self.pump();
            let socket = self.sockets.get_mut::<tcp::Socket>(socket);
            if tls_receive(socket, tls, &mut reply)? {
                // The server sent close_notify: the reply is complete.
                return Ok(reply);
            }
            if tls.is_handshaking() && closed_by_server(socket.state()) {
                return Err("the server closed the connection before the end of the TLS handshake".into());
            }
            if !sent && !tls.is_handshaking() {
                tls.writer().write_all(request)?;
                sent = true;
            }
            tls_send(socket, tls)?;
            // The server closed the TCP connection with no close_notify. The
            // reply is used only if it has its whole body: see `key::http_reply`.
            if sent && !socket.may_recv() && !socket.can_recv() {
                return Ok(reply);
            }
        }
    }

    /// `LOAD_STREAMS` downloads of `file`, and probes while they run. A
    /// download that the server refuses stops, and the others go on. An
    /// error, with the reason, if the server is not seen to send the file:
    /// the lookup of its name failed, or no download got the whole head of a
    /// reply of 200 by the end (see `no_result`).
    fn loaded(&mut self, tls: &Arc<ClientConfig>, file: (&'static str, &'static str)) -> Result<Busy, String> {
        let (host, path) = file;
        let address = self.lookup(host).1.ok_or("lookup failed")?;
        let name = ServerName::try_from(host.to_owned()).map_err(|_| "bad name")?;
        // `Connection: close`: the server closes the connection after the
        // whole file, so a download whose file ended can be seen.
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        let mut downloads = Vec::new();
        for _ in 0..LOAD_STREAMS {
            downloads.push(Download {
                socket: self.tcp_open(address, 512 * 1024, 64 * 1024),
                tls: ClientConnection::new(tls.clone(), name.clone()).map_err(|e| e.to_string())?,
                requested: false,
                head: Vec::new(),
                bytes: 0,
                refused: None,
            });
        }

        let start = Instant::now();
        // The time and the bytes of each download at the end of `LOAD_WARMUP`.
        let mut warm: Option<(Instant, Vec<u64>)> = None;
        let mut probes = Probes {
            open: None,
            opened_at: start,
            times: Vec::new(),
        };
        let mut plain = vec![0u8; 64 * 1024];

        while start.elapsed() < LOAD_WARMUP + LOAD_TIME && downloads.iter().any(|d| d.refused.is_none()) {
            self.pump();
            for d in downloads.iter_mut().filter(|d| d.refused.is_none()) {
                match self.move_data(d, request.as_bytes(), &mut plain) {
                    (received, None) => d.bytes += received,
                    // The bytes of this pass are not the file.
                    (_, why) => d.refused = why,
                }
            }
            if warm.is_none() && start.elapsed() >= LOAD_WARMUP {
                warm = Some((Instant::now(), downloads.iter().map(|d| d.bytes).collect()));
            }
            self.probe(&mut probes, warm.is_some());
        }

        let ended = downloads
            .iter()
            .filter(|d| download_ended(&d.head, self.sockets.get::<tcp::Socket>(d.socket).may_recv()))
            .count();
        let sent = downloads.iter().any(|d| replied(&d.head));
        let refused: Vec<&str> = downloads.iter().filter_map(|d| d.refused.as_deref()).collect();
        let why = no_result(sent, &refused);
        let refused = refused.len();
        for socket in downloads.iter().map(|d| d.socket).chain(probes.open.map(|p| p.0)) {
            self.tcp_close(socket);
        }
        if let Some(why) = why {
            return Err(why);
        }
        // The loop ran its whole time, as a download got a reply of 200.
        let (warm_at, warm_bytes) = warm.ok_or("no reply")?;
        if probes.times.is_empty() {
            return Err("no probe result".into());
        }
        let stream_bytes: Vec<u64> = downloads.iter().zip(&warm_bytes).map(|(d, w)| d.bytes - w).collect();
        let mbps = stream_bytes.iter().sum::<u64>() as f64 * 8.0 / 1e6 / warm_at.elapsed().as_secs_f64();
        let load = Load {
            hosts: vec![host.to_owned()],
            stream_bytes,
            ended,
            other_mbps: None,
            refused,
        };
        Ok(Busy {
            probes: probes.times,
            mbps,
            load,
            file,
        })
    }

    /// One pass for one download: take the data that arrived, send the request
    /// one time, and send what TLS has to send. Returns the bytes of the file
    /// that arrived (the body of the reply, not its head), and why the server
    /// refused, if it did: a TLS error, or an HTTP status that is not 200.
    fn move_data(&mut self, d: &mut Download, request: &[u8], plain: &mut [u8]) -> (u64, Option<String>) {
        let socket = self.sockets.get_mut::<tcp::Socket>(d.socket);
        let mut bytes = 0u64;
        let mut refused = false;
        while socket.can_recv() {
            let tls = &mut d.tls;
            let taken = socket.recv(|data| {
                let n = tls.read_tls(&mut &*data).unwrap_or(0);
                (n, n)
            });
            refused |= d.tls.process_new_packets().is_err();
            while let Ok(n @ 1..) = d.tls.reader().read(plain) {
                bytes += body_bytes(&mut d.head, &plain[..n]);
            }
            if refused || taken.unwrap_or(0) == 0 {
                break;
            }
        }
        if !d.requested && !d.tls.is_handshaking() {
            let _ = d.tls.writer().write_all(request);
            d.requested = true;
        }
        while d.tls.wants_write() && socket.can_send() {
            let mut record = Vec::new();
            if d.tls.write_tls(&mut record).is_err() || socket.send_slice(&record).is_err() {
                break;
            }
        }
        if refused {
            return (bytes, Some("TLS error".into()));
        }
        (bytes, refusal(&d.head))
    }

    /// The result of an open probe, in ms: the time of the connect, or the
    /// timeout if the probe failed. `None` while the probe has no result yet.
    fn probe_time(&self, socket: SocketHandle, sent: Instant) -> Option<f64> {
        let state = self.tcp_state(socket);
        if state == tcp::State::Established {
            return Some(ms(sent.elapsed()));
        }
        if state == tcp::State::Closed || sent.elapsed() > PROBE_TIMEOUT {
            return Some(ms(PROBE_TIMEOUT));
        }
        None
    }

    /// One pass for the probes: close the open probe if it has a result, or
    /// open the next one when the warm-up is done and the gap has passed.
    fn probe(&mut self, probes: &mut Probes, warm: bool) {
        match probes.open {
            Some((socket, sent, target)) => {
                if let Some(time) = self.probe_time(socket, sent) {
                    probes.times.push((target, time));
                    self.tcp_close(socket);
                    probes.open = None;
                }
            }
            None if warm && probes.opened_at.elapsed() >= PROBE_GAP => {
                let target = probes.times.len() % 3;
                probes.opened_at = Instant::now();
                let socket = self.tcp_open(PROBE_TARGETS[target], 1024, 1024);
                probes.open = Some((socket, probes.opened_at, target));
            }
            None => {}
        }
    }
}

/// Give TLS the bytes that arrived on the socket, and add the plain bytes to
/// `reply` on the way, so the buffer of TLS never fills up. True if the server
/// ended the TLS session (close_notify). It stops when TLS takes no more bytes,
/// so the caller can check its timeout.
fn tls_receive(socket: &mut tcp::Socket, tls: &mut ClientConnection, reply: &mut Vec<u8>) -> Res<bool> {
    loop {
        if read_plain(tls, reply)? {
            return Ok(true);
        }
        if !socket.can_recv() {
            return Ok(false);
        }
        let taken = socket.recv(|data| match tls.read_tls(&mut &*data) {
            Ok(n) => (n, Ok(n)),
            Err(e) => (0, Err(e)),
        })??;
        // No byte taken: for example bytes after close_notify.
        if taken == 0 {
            return Ok(false);
        }
        tls.process_new_packets()?;
    }
}

/// True if the server ended the TCP connection, or it never opened.
fn closed_by_server(state: tcp::State) -> bool {
    matches!(
        state,
        tcp::State::Closed | tcp::State::CloseWait | tcp::State::LastAck | tcp::State::Closing | tcp::State::TimeWait
    )
}

/// Add the plain bytes that TLS has to `reply`. True if the server ended the
/// TLS session (close_notify).
fn read_plain(tls: &mut ClientConnection, reply: &mut Vec<u8>) -> Res<bool> {
    let mut plain = [0u8; 16 * 1024];
    loop {
        match tls.reader().read(&mut plain) {
            Ok(0) => return Ok(true),
            Ok(n) => reply.extend_from_slice(&plain[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e.into()),
        }
    }
}

/// Send what TLS has to send. The request is small, so it fits in the send
/// buffer of the socket.
fn tls_send(socket: &mut tcp::Socket, tls: &mut ClientConnection) -> Res<()> {
    while tls.wants_write() && socket.can_send() {
        let mut record = Vec::new();
        tls.write_tls(&mut record)?;
        if socket.send_slice(&record)? < record.len() {
            return Err("the request does not fit in the send buffer of the tunnel".into());
        }
    }
    Ok(())
}

/// The probes of one load test: TCP connects, one at a time.
struct Probes {
    /// The probe that has no result yet: its socket, its start and its target.
    open: Option<(SocketHandle, Instant, usize)>,
    /// The start of the newest probe.
    opened_at: Instant,
    /// The results: (index in `PROBE_TARGETS`, ms).
    times: Vec<(usize, f64)>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(mbps: f64) -> Busy {
        Busy {
            probes: Vec::new(),
            mbps,
            load: Load::default(),
            file: LOAD_FILES[0],
        }
    }

    #[test]
    fn a_faster_second_run_is_kept() {
        let kept = keep_faster(run(1.0), Some(run(90.0)));
        assert_eq!(kept.mbps, 90.0);
        assert_eq!(kept.load.other_mbps, Some(1.0));
    }

    #[test]
    fn a_slower_second_run_is_not_kept() {
        let kept = keep_faster(run(2.0), Some(run(1.0)));
        assert_eq!(kept.mbps, 2.0);
        assert_eq!(kept.load.other_mbps, Some(1.0));
    }

    #[test]
    fn of_two_runs_with_the_same_speed_the_first_is_kept() {
        let mut first = run(2.0);
        first.load.ended = 1;
        let kept = keep_faster(first, Some(run(2.0)));
        assert_eq!(kept.load.ended, 1);
        assert_eq!(kept.load.other_mbps, Some(2.0));
    }

    #[test]
    fn a_second_run_with_no_result_keeps_the_first_with_no_other_speed() {
        let kept = keep_faster(run(2.0), None);
        assert_eq!(kept.mbps, 2.0);
        assert_eq!(kept.load.other_mbps, None);
    }

    #[test]
    fn a_run_that_is_not_slow_does_not_run_again() {
        let kept = rerun_if_slow(Some(run(30.0)), Some(100.0), |_| panic!("ran again"));
        assert_eq!(kept.map(|k| k.mbps), Some(30.0));
        // With no usual speed, nothing is slow.
        let kept = rerun_if_slow(Some(run(1.0)), None, |_| panic!("ran again"));
        assert_eq!(kept.map(|k| k.mbps), Some(1.0));
        // With no first run, there is nothing to run again.
        assert!(rerun_if_slow(None, Some(100.0), |_| panic!("ran again")).is_none());
    }

    #[test]
    fn a_slow_run_runs_again_with_the_same_file_and_the_faster_is_kept() {
        let mut first = run(1.0);
        first.file = LOAD_FILES[1];
        let mut asked = Vec::new();
        let kept = rerun_if_slow(Some(first), Some(100.0), |file| {
            asked.push(file);
            Some(run(90.0))
        })
        .unwrap();
        assert_eq!(asked, [LOAD_FILES[1]]);
        assert_eq!(kept.mbps, 90.0);
        assert_eq!(kept.load.other_mbps, Some(1.0));
    }

    #[test]
    fn the_head_of_the_reply_is_not_counted_as_bytes_of_the_file() {
        let mut head = Vec::new();
        // The head arrives in two pieces, the second with the start of the body.
        assert_eq!(body_bytes(&mut head, b"HTTP/1.1 200 OK\r\nContent-"), 0);
        assert_eq!(body_bytes(&mut head, b"Length: 9\r\n\r\nabc"), 3);
        let whole = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n";
        assert_eq!(head, whole);
        // After the head, all is body, an empty line too.
        assert_eq!(body_bytes(&mut head, b"de\r\n\r\n"), 6);
        assert_eq!(head, whole);
    }

    #[test]
    fn a_reply_is_there_when_its_whole_head_with_status_200_arrived() {
        assert!(replied(b"HTTP/1.1 200 OK\r\n\r\n"));
        assert!(!replied(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n"));
        assert!(!replied(b"HTTP/1.1 403 Forbidden\r\n\r\n"));
        assert!(!replied(b"\r\n\r\n"));
        assert!(status_refused(b"HTTP/1.1 403"));
        // Not known yet: the status is not there.
        assert!(!status_refused(b"HTTP/1.1 4"));
        assert!(!status_refused(b"HTTP/1.1 200 OK"));
    }

    #[test]
    fn a_file_ended_when_a_download_with_a_reply_can_receive_no_more() {
        let head = b"HTTP/1.1 200 OK\r\n\r\n";
        assert!(download_ended(head, false));
        assert!(!download_ended(head, true));
        // A download that never connected cannot receive either: it got no reply.
        assert!(!download_ended(b"", false));
        assert!(!download_ended(b"HTTP/1.1 403 Forbidden\r\n\r\n", false));
    }

    #[test]
    fn a_refusal_is_the_status_that_is_not_200() {
        assert_eq!(refusal(b"HTTP/1.1 429 Too Many"), Some("status 429".into()));
        assert_eq!(refusal(b"HTTP/1.1 200 OK"), None);
        // The status is not there yet.
        assert_eq!(refusal(b"HTTP/1.1 4"), None);
    }

    #[test]
    fn a_run_has_a_result_if_one_download_got_the_file() {
        assert_eq!(no_result(true, &["status 429"]), None);
        assert_eq!(
            no_result(false, &["status 403", "TLS error"]),
            Some("status 403".into())
        );
        assert_eq!(no_result(false, &[]), Some("no reply".into()));
    }
}
