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
    got: Got,
}

/// What one download got so far.
#[derive(Default, Debug, PartialEq)]
struct Got {
    /// The head of the reply that arrived: the status line and the headers,
    /// up to and with the empty line that ends them. See `body_bytes`.
    head: Vec<u8>,
    /// The bytes of the file that arrived: the body of the reply, not its head.
    bytes: u64,
    /// Why the server refused this download (see `after_pass`). It then
    /// stops with no bytes, and the other downloads go on.
    refused: Option<String>,
    /// A TLS error after the whole head of a reply of 200 ended this
    /// download. It stops, and its bytes count.
    broken: bool,
}

impl Got {
    /// True while the download goes on: not refused, and not ended by a TLS error.
    fn going(&self) -> bool {
        self.refused.is_none() && !self.broken
    }
}

/// Update `got` after one pass of its download (see `move_data`), which got
/// `received` bytes of the file, and a TLS error if `tls_error`.
/// A refusal is a failure before the whole head of a reply of 200 arrived: a
/// status that is not 200, or a TLS error. The download then stops, and the
/// bytes of this pass do not count (after a status that is not 200 they are
/// not the file), so it has no bytes. A TLS error after that head only ends
/// the download: its bytes, of this pass too, count, and it is not refused.
fn after_pass(got: &mut Got, received: u64, tls_error: bool) {
    if let Some(why) = refusal(&got.head) {
        got.refused = Some(why);
    } else if tls_error && !replied(&got.head) {
        got.refused = Some("TLS error".into());
    } else {
        got.bytes += received;
        got.broken = tls_error;
    }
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
/// The reason is that of the first download, in order, that was refused
/// (`refused`), or "no reply" if the server refused none (no connect, or no
/// TLS handshake, in the time of the test).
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
    /// The reason of the first download, in order, that was refused, if one was.
    first_refusal: Option<String>,
}

/// True if run `a` is better than run `b`: fewer of its downloads were
/// refused, or as many and it is faster. A run with refused downloads
/// measured with fewer downloads, so the line was less busy.
fn better(a: &Busy, b: &Busy) -> bool {
    a.load.refused < b.load.refused || (a.load.refused == b.load.refused && a.mbps > b.mbps)
}

/// Why a run that got a result was not kept: some of its downloads were
/// refused, and a better run was kept (see `better`). For example
/// "speed.cloudflare.com: 3 of 4 downloads refused (status 429)".
fn not_kept(run: &Busy) -> String {
    let why = run.first_refusal.as_deref().unwrap_or("none");
    format!(
        "{}: {} of {LOAD_STREAMS} downloads refused ({why})",
        run.file.0, run.load.refused
    )
}

/// The run to keep of the files of `LOAD_FILES`, each run in order by `run`,
/// and each file that was run and not kept, as "host: reason". A run with no
/// refused download is kept, and the next files are not run. A run with some
/// refused downloads measured with fewer downloads, so the next file is run
/// too, and the better run is kept (see `better`).
fn pick_file(mut run: impl FnMut((&'static str, &'static str)) -> Result<Busy, String>) -> (Option<Busy>, Vec<String>) {
    let mut kept: Option<Busy> = None;
    let mut skipped = Vec::new();
    for file in LOAD_FILES {
        if kept.as_ref().is_some_and(|k| k.load.refused == 0) {
            break;
        }
        match run(file) {
            Err(why) => skipped.push(format!("{}: {why}", file.0)),
            Ok(new) => {
                let (keep, other) = match kept.take() {
                    Some(old) if !better(&new, &old) => (old, Some(new)),
                    old => (new, old),
                };
                skipped.extend(other.as_ref().map(not_kept));
                kept = Some(keep);
            }
        }
    }
    (kept, skipped)
}

/// The run to keep after a slow run `first` ran `again` (`None`: the second
/// time, the server refused every download, or none got a reply, or the
/// lookup of its name failed): the better one (see `better`), with the speed
/// of the other in `other_mbps`. The first if the two are the same, or if
/// the second has no result.
fn keep_better(first: Busy, again: Option<Busy>) -> Busy {
    match again {
        Some(mut again) if better(&again, &first) => {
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
/// speed `usual` (see `SLOW_RATIO`), the better of it and a second run of the
/// same file, from `again` (see `keep_better`).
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
    Some(keep_better(first, second))
}

/// The local ports of the tunnel: each connect and lookup takes the next.
const LOW_PORT: u16 = 49152;
const HIGH_PORT: u16 = 65000;

/// The first local port of a tunnel, from the random number `r`: from
/// `LOW_PORT` to `HIGH_PORT`.
fn first_port(r: u32) -> u16 {
    LOW_PORT + (r % u32::from(HIGH_PORT - LOW_PORT + 1)) as u16
}

/// The local port after `port`: back to `LOW_PORT` after `HIGH_PORT`.
fn after(port: u16) -> u16 {
    if port >= HIGH_PORT {
        LOW_PORT
    } else {
        port + 1
    }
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
            local_port: first_port(rand_core::RngCore::next_u32(&mut rand_core::OsRng)),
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
        self.local_port = after(self.local_port);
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
    /// is slow for it runs again, and the better run is kept: see `SLOW_RATIO`
    /// and `keep_better`. The downloads get the first file of `LOAD_FILES`
    /// whose server sends it to all of them, or else the best run of the
    /// files: see `pick_file` and `loaded`.
    pub fn sample(&mut self, relay: &str, tls: &Arc<ClientConfig>, usual: Option<f64>) -> Sample {
        let dns = self.dns_ms();
        let idle = self.idle();
        let (first, skipped) = pick_file(|file| self.loaded(tls, file));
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
    /// download that the server refuses stops, and the others go on (see
    /// `after_pass`). An error, with the reason, if the server is not seen to
    /// send the file: the lookup of its name failed, or no download got the
    /// whole head of a reply of 200 by the end (see `no_result`).
    fn loaded(&mut self, tls: &Arc<ClientConfig>, file: (&'static str, &'static str)) -> Result<Busy, String> {
        let (host, path) = file;
        let address = self.lookup(host).1.ok_or("lookup failed")?;
        // The names of `LOAD_FILES` are valid, and the TLS setup is fixed, so
        // these two errors do not happen. Each still gets a reason listed in
        // `Sample::skipped`.
        let name = ServerName::try_from(host.to_owned()).map_err(|_| "lookup failed")?;
        // `Connection: close`: the server closes the connection after the
        // whole file, so a download whose file ended can be seen.
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        let mut downloads = Vec::new();
        for _ in 0..LOAD_STREAMS {
            downloads.push(Download {
                socket: self.tcp_open(address, 512 * 1024, 64 * 1024),
                tls: ClientConnection::new(tls.clone(), name.clone()).map_err(|_| "TLS error")?,
                requested: false,
                got: Got::default(),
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

        while start.elapsed() < LOAD_WARMUP + LOAD_TIME && downloads.iter().any(|d| d.got.going()) {
            self.pump();
            for d in downloads.iter_mut().filter(|d| d.got.going()) {
                let (received, tls_error) = self.move_data(d, request.as_bytes(), &mut plain);
                after_pass(&mut d.got, received, tls_error);
            }
            if warm.is_none() && start.elapsed() >= LOAD_WARMUP {
                warm = Some((Instant::now(), downloads.iter().map(|d| d.got.bytes).collect()));
            }
            self.probe(&mut probes, warm.is_some());
        }

        let ended = downloads
            .iter()
            .filter(|d| download_ended(&d.got.head, self.sockets.get::<tcp::Socket>(d.socket).may_recv()))
            .count();
        let sent = downloads.iter().any(|d| replied(&d.got.head));
        let refused: Vec<&str> = downloads.iter().filter_map(|d| d.got.refused.as_deref()).collect();
        let why = no_result(sent, &refused);
        let first_refusal = refused.first().map(|r| (*r).to_owned());
        let refused = refused.len();
        for socket in downloads.iter().map(|d| d.socket).chain(probes.open.map(|p| p.0)) {
            self.tcp_close(socket);
        }
        if let Some(why) = why {
            return Err(why);
        }
        // `warm` is there unless every download stopped within the warm-up:
        // each was refused, or a TLS error ended it after its reply of 200.
        let (warm_at, warm_bytes) = warm.ok_or_else(|| first_refusal.clone().unwrap_or("TLS error".into()))?;
        if probes.times.is_empty() {
            return Err("no probe result".into());
        }
        let stream_bytes: Vec<u64> = downloads
            .iter()
            .zip(&warm_bytes)
            .map(|(d, w)| d.got.bytes - w)
            .collect();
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
            first_refusal,
        })
    }

    /// One pass for one download: take the data that arrived, send the request
    /// one time, and send what TLS has to send. Returns the bytes of the file
    /// that arrived (the body of the reply, not its head), and true if TLS
    /// failed. `after_pass` then updates what the download got.
    fn move_data(&mut self, d: &mut Download, request: &[u8], plain: &mut [u8]) -> (u64, bool) {
        let socket = self.sockets.get_mut::<tcp::Socket>(d.socket);
        let mut bytes = 0u64;
        let mut tls_error = false;
        while socket.can_recv() {
            let tls = &mut d.tls;
            let taken = socket.recv(|data| {
                let n = tls.read_tls(&mut &*data).unwrap_or(0);
                (n, n)
            });
            tls_error |= d.tls.process_new_packets().is_err();
            while let Ok(n @ 1..) = d.tls.reader().read(plain) {
                bytes += body_bytes(&mut d.got.head, &plain[..n]);
            }
            if tls_error || taken.unwrap_or(0) == 0 {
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
        (bytes, tls_error)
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
            first_refusal: None,
        }
    }

    /// A run of `file` at `mbps` with `refused` downloads refused with a status 429.
    fn run_of(file: (&'static str, &'static str), mbps: f64, refused: usize) -> Busy {
        let mut busy = run(mbps);
        busy.file = file;
        busy.load.refused = refused;
        busy.first_refusal = (refused > 0).then(|| "status 429".into());
        busy
    }

    #[test]
    fn a_faster_second_run_is_kept() {
        let kept = keep_better(run(1.0), Some(run(90.0)));
        assert_eq!(kept.mbps, 90.0);
        assert_eq!(kept.load.other_mbps, Some(1.0));
    }

    #[test]
    fn a_slower_second_run_is_not_kept() {
        let kept = keep_better(run(2.0), Some(run(1.0)));
        assert_eq!(kept.mbps, 2.0);
        assert_eq!(kept.load.other_mbps, Some(1.0));
    }

    #[test]
    fn of_two_runs_with_the_same_speed_the_first_is_kept() {
        let mut first = run(2.0);
        first.load.ended = 1;
        let kept = keep_better(first, Some(run(2.0)));
        assert_eq!(kept.load.ended, 1);
        assert_eq!(kept.load.other_mbps, Some(2.0));
    }

    #[test]
    fn a_second_run_with_no_result_keeps_the_first_with_no_other_speed() {
        let kept = keep_better(run(2.0), None);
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

    #[test]
    fn a_refused_download_stops_with_no_bytes_and_the_others_go_on() {
        let mut downloads: Vec<Got> = (0..3).map(|_| Got::default()).collect();
        // A status that is not 200: the body of this pass is not the file.
        downloads[0].head = b"HTTP/1.1 429 Too Many Requests\r\n\r\n".to_vec();
        after_pass(&mut downloads[0], 50, false);
        // A TLS error before the whole head of a reply of 200.
        downloads[1].head = b"HTTP/1.1 200 OK\r\n".to_vec();
        after_pass(&mut downloads[1], 0, true);
        // A reply of 200 that goes on.
        downloads[2].head = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        after_pass(&mut downloads[2], 70, false);
        assert_eq!(downloads[0].refused.as_deref(), Some("status 429"));
        assert_eq!(downloads[1].refused.as_deref(), Some("TLS error"));
        assert_eq!((downloads[0].bytes, downloads[1].bytes), (0, 0));
        assert_eq!(downloads[2].bytes, 70);
        assert!(downloads.iter().any(Got::going));
    }

    #[test]
    fn a_tls_error_after_a_reply_of_200_ends_the_download_and_its_bytes_count() {
        let mut got = Got {
            head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            ..Got::default()
        };
        after_pass(&mut got, 100, false);
        after_pass(&mut got, 20, true);
        assert_eq!(got.bytes, 120);
        assert_eq!(got.refused, None);
        assert!(got.broken && !got.going());
    }

    #[test]
    fn the_downloads_stop_when_each_is_refused_or_ended_by_a_tls_error() {
        let mut refused = Got {
            head: b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec(),
            ..Got::default()
        };
        let mut broken = Got {
            head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            ..Got::default()
        };
        after_pass(&mut refused, 0, false);
        after_pass(&mut broken, 10, true);
        assert!(![refused, broken].iter().any(Got::going));
    }

    #[test]
    fn a_run_with_no_refused_download_is_kept_and_the_next_file_is_not_run() {
        let mut asked = Vec::new();
        let (kept, skipped) = pick_file(|file| {
            asked.push(file);
            Ok(run_of(file, 50.0, 0))
        });
        assert_eq!(asked, [LOAD_FILES[0]]);
        assert_eq!(kept.map(|k| k.file), Some(LOAD_FILES[0]));
        assert!(skipped.is_empty());
    }

    #[test]
    fn a_run_with_refused_downloads_runs_the_next_file_and_the_one_with_fewer_refused_is_kept() {
        let (kept, skipped) = pick_file(|file| {
            if file == LOAD_FILES[0] {
                Ok(run_of(file, 90.0, 3))
            } else {
                Ok(run_of(file, 40.0, 0))
            }
        });
        let kept = kept.unwrap();
        assert_eq!((kept.file, kept.load.refused), (LOAD_FILES[1], 0));
        assert_eq!(skipped, ["speed.cloudflare.com: 3 of 4 downloads refused (status 429)"]);
    }

    #[test]
    fn a_run_with_refused_downloads_is_kept_when_no_file_does_better() {
        let (kept, skipped) = pick_file(|file| {
            if file == LOAD_FILES[0] {
                Ok(run_of(file, 20.0, 3))
            } else {
                Err("lookup failed".into())
            }
        });
        let kept = kept.unwrap();
        assert_eq!((kept.file, kept.load.refused), (LOAD_FILES[0], 3));
        assert_eq!(skipped, ["mensura.cdn-apple.com: lookup failed"]);
        // Two runs with as many refused downloads: the faster is kept.
        let (kept, skipped) = pick_file(|file| {
            if file == LOAD_FILES[0] {
                Ok(run_of(file, 20.0, 2))
            } else {
                Ok(run_of(file, 10.0, 2))
            }
        });
        assert_eq!(kept.map(|k| k.file), Some(LOAD_FILES[0]));
        assert_eq!(
            skipped,
            ["mensura.cdn-apple.com: 2 of 4 downloads refused (status 429)"]
        );
    }

    #[test]
    fn files_with_no_result_are_skipped_with_the_reason() {
        let (kept, skipped) = pick_file(|file| Err(format!("no reply from {}", file.0)));
        assert!(kept.is_none());
        assert_eq!(
            skipped,
            [
                "speed.cloudflare.com: no reply from speed.cloudflare.com",
                "mensura.cdn-apple.com: no reply from mensura.cdn-apple.com"
            ]
        );
    }

    #[test]
    fn a_second_run_with_fewer_refused_downloads_is_kept_even_if_slower() {
        let kept = keep_better(run_of(LOAD_FILES[0], 9.0, 3), Some(run_of(LOAD_FILES[0], 5.0, 0)));
        assert_eq!((kept.mbps, kept.load.refused), (5.0, 0));
        assert_eq!(kept.load.other_mbps, Some(9.0));
    }

    #[test]
    fn the_first_port_is_from_49152_to_65000() {
        assert_eq!(first_port(0), 49152);
        assert!((49152..=65000).contains(&first_port(u32::MAX)));
        assert_eq!(first_port(65000 - 49152), 65000);
    }

    #[test]
    fn the_port_after_65000_is_49152() {
        assert_eq!(after(49152), 49153);
        assert_eq!(after(64999), 65000);
        assert_eq!(after(65000), 49152);
    }
}
