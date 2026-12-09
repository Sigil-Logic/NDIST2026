//! UDP drivers for pqtftp-core: the loop of pq-tftp/icd/07-c-api.md §8,
//! without the PQ layer.
//!
//! This crate is not verified.  It owns everything the verified core does
//! not: sockets, the clock, the timer, files, and the choice of transfer
//! identifiers (each transfer binds a fresh UDP socket, so the operating
//! system picks a new ephemeral port: PQT-REQ-201's driver half).  It
//! performs the core's actions in order and feeds it every event.

pub mod crypto;

use pqtftp_core::codec::{self, Limits, Packet};
use pqtftp_core::handshake::{HsAction, HsConfig, HsEvent, HsState, Initiator, RespConfig, Responder};
use pqtftp_core::machine::{Action, Endpoint, Event, Machine, Outcome, Status, TidClass};
use pqtftp_core::pq::{KeySource, PqEndpoint};
use pqtftp_core::negotiate::*;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// The build (04-product-line.md): constants, never configuration
// (PQT-REQ-235).  Reference values of the profiles, without PQ.
// ---------------------------------------------------------------------------

pub const BLKSIZE_MAX: u16 = 1428; // PQT-PAR-01
pub const TIMEOUT_MIN_S: u8 = 1; // PQT-PAR-02
pub const TIMEOUT_MAX_S: u8 = 60;
pub const TSIZE_MAX: u32 = 67_108_864; // PQT-PAR-03
pub const MAX_OPTIONS: u16 = 16; // PQT-PAR-05
pub const RETRANSMIT_MAX: u8 = 5; // PQT-PAR-06
pub const RTO_INITIAL_MS: u32 = 1000;
pub const RTO_MIN_MS: u32 = 200;
/// At least timeout_max_s x 1000, so an agreed timeout is never clamped
/// (D-F1-3).
pub const RTO_MAX_MS: u32 = 60_000;
pub const DALLY_MS: u32 = 3000;

pub fn build(write: bool) -> Build {
    Build {
        features: F_BLKSIZE | F_TSIZE | F_TIMEOUT | if write { F_WRITE } else { 0 },
        blksize_max: BLKSIZE_MAX,
        max_options: MAX_OPTIONS,
        tsize_max: TSIZE_MAX,
        timeout_min_s: TIMEOUT_MIN_S,
        timeout_max_s: TIMEOUT_MAX_S,
        retransmit_max: RETRANSMIT_MAX,
        auth_failure_max: 0,
        session_table_max: 0,
    }
}

pub fn config(role: Role, direction: Direction) -> Config {
    Config {
        role,
        direction,
        pq_required: false,
        retransmit_max: RETRANSMIT_MAX,
        blksize_max: BLKSIZE_MAX,
        tsize_max: TSIZE_MAX,
        rto_initial_ms: RTO_INITIAL_MS,
        rto_min_ms: RTO_MIN_MS,
        rto_max_ms: RTO_MAX_MS,
        dally_ms: DALLY_MS,
    }
}

// ---------------------------------------------------------------------------
// Endpoints and the clock
// ---------------------------------------------------------------------------

pub fn to_endpoint(a: SocketAddr) -> Endpoint {
    let mut addr = [0u8; 16];
    let addr_len = match a.ip() {
        IpAddr::V4(v4) => {
            addr[..4].copy_from_slice(&v4.octets());
            4
        }
        IpAddr::V6(v6) => {
            addr.copy_from_slice(&v6.octets());
            16
        }
    };
    Endpoint { addr, addr_len, port: a.port() }
}

pub fn to_socket_addr(e: &Endpoint) -> SocketAddr {
    let ip = if e.addr_len == 4 {
        IpAddr::V4(Ipv4Addr::new(e.addr[0], e.addr[1], e.addr[2], e.addr[3]))
    } else {
        IpAddr::V6(Ipv6Addr::from(e.addr))
    };
    SocketAddr::new(ip, e.port)
}

/// Monotonic milliseconds, modulo 2^32, as every part's time arithmetic is.
#[derive(Clone, Copy)]
pub struct Clock(Instant);

impl Clock {
    pub fn new() -> Self {
        Clock(Instant::now())
    }
    pub fn now_ms(&self) -> u32 {
        self.0.elapsed().as_millis() as u32
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Where the data comes from and goes to
// ---------------------------------------------------------------------------

/// The driver's storage: the source of a sender's blocks and the sink of a
/// receiver's.
pub trait Storage {
    /// The octets of block `n` (1-based) at `blksize`: a full block, or a
    /// shorter final one.  `Err(code)` is the ERROR code to send: 1, 2, or 0.
    fn read_block(&mut self, n: u16, blksize: u16) -> Result<Vec<u8>, u16>;
    /// Append the octets of block `n`.
    fn write_block(&mut self, n: u16, data: &[u8]) -> io::Result<()>;
    /// Parameters were agreed.  A sink may refuse what it cannot hold.
    fn negotiated(&mut self, _agreed: &Agreed) -> io::Result<()> {
        Ok(())
    }
}

/// How a transfer ended, as the machine's DONE said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ending {
    pub outcome: Outcome,
    pub error_code: u16,
}

/// Encode and send one packet.  The core's packets are all encodable; one
/// that is not would be a driver bug, reported rather than sent.
pub fn send_packet(sock: &UdpSocket, dest: &Endpoint, p: &Packet) -> io::Result<()> {
    match codec::encode(p) {
        Some(dg) => sock.send_to(&dg, to_socket_addr(dest)).map(|_| ()),
        None => Err(io::Error::new(io::ErrorKind::InvalidData, "unencodable packet")),
    }
}

/// Run one transfer to its end: the driver loop of 07-c-api.md §8.
///
/// `acts` are the start actions the machine emitted.
/// One transfer as the driver sees it: a plain F1 machine, or F1 composed
/// with F4.
pub trait Stepper {
    fn tid_check(&self, source: &Endpoint) -> Result<TidClass, Status>;
    fn agreed(&self) -> Agreed;
    /// Whether datagrams decode with the PQ opcodes.
    fn pq(&self) -> bool;
    fn step(&mut self, ev: Event, now_ms: u32) -> Result<Vec<Action>, Status>;
}

impl Stepper for Machine {
    fn tid_check(&self, source: &Endpoint) -> Result<TidClass, Status> {
        Machine::tid_check(self, source)
    }
    fn agreed(&self) -> Agreed {
        Machine::agreed(self)
    }
    fn pq(&self) -> bool {
        false
    }
    fn step(&mut self, ev: Event, now_ms: u32) -> Result<Vec<Action>, Status> {
        Machine::step(self, ev, now_ms)
    }
}

/// An authenticated transfer: F1 and F4, with the source of its keys.
pub struct PqXfer<K: KeySource> {
    pub e: PqEndpoint,
    pub keys: K,
}

impl<K: KeySource> Stepper for PqXfer<K> {
    fn tid_check(&self, source: &Endpoint) -> Result<TidClass, Status> {
        self.e.m.tid_check(source)
    }
    fn agreed(&self) -> Agreed {
        self.e.m.agreed()
    }
    fn pq(&self) -> bool {
        true
    }
    fn step(&mut self, ev: Event, now_ms: u32) -> Result<Vec<Action>, Status> {
        self.e.step(&crypto::Provider, &self.keys, ev, now_ms)
    }
}

pub fn drive(
    sock: &UdpSocket,
    m: &mut dyn Stepper,
    acts: Vec<Action>,
    storage: &mut dyn Storage,
    clock: &Clock,
) -> io::Result<Ending> {
    let mut timer: Option<(Instant, u32)> = None;
    let mut queue: VecDeque<Event> = VecDeque::new();
    let mut buf = vec![0u8; 65536];
    if let Some(end) = perform(sock, m, acts, storage, clock, &mut timer, &mut queue)? {
        return Ok(end);
    }
    loop {
        // Events the driver itself produced (DATA_READY, SINK_ERROR, ...)
        // go first, in order.
        if let Some(ev) = queue.pop_front() {
            let acts = m
                .step(ev, clock.now_ms())
                .map_err(|e| io::Error::other(format!("step refused: {e:?}")))?;
            if let Some(end) = perform(sock, m, acts, storage, clock, &mut timer, &mut queue)? {
                return Ok(end);
            }
            continue;
        }
        // Wait for a datagram or the timer.
        let wait = match timer {
            Some((t, _)) => t.saturating_duration_since(Instant::now()),
            None => Duration::from_secs(3600),
        };
        sock.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                let source = to_endpoint(src);
                let ev = match m.tid_check(&source) {
                    Err(_) => continue,
                    Ok(TidClass::Foreign(Action::Send { dest, packet })) => {
                        // PQT-REQ-202: ERROR 5 to the datagram's own source.
                        let _ = send_packet(sock, &dest, &packet);
                        continue;
                    }
                    Ok(TidClass::Foreign(_)) => continue,
                    Ok(TidClass::Peer) | Ok(TidClass::First) => {
                        let lim = Limits {
                            max_payload: m.agreed().blksize,
                            max_options: MAX_OPTIONS,
                            pq_enabled: m.pq(),
                        };
                        let dg = &buf[..n];
                        match codec::decode(dg, lim) {
                            Ok(p) => Event::Packet { source, packet: codec::to_owned(&p, dg) },
                            Err(error) => Event::Malformed { source, error },
                        }
                    }
                };
                queue.push_back(ev);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                if let Some((t, generation)) = timer {
                    if Instant::now() >= t {
                        timer = None;
                        queue.push_back(Event::Timer { generation });
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// Perform one step's actions, in order.  Returns the ending once DONE has
/// been performed.
fn perform(
    sock: &UdpSocket,
    m: &mut dyn Stepper,
    acts: Vec<Action>,
    storage: &mut dyn Storage,
    clock: &Clock,
    timer: &mut Option<(Instant, u32)>,
    queue: &mut VecDeque<Event>,
) -> io::Result<Option<Ending>> {
    for a in acts {
        match a {
            Action::Send { dest, packet } => {
                send_packet(sock, &dest, &packet)?;
            }
            Action::SetTimer { ms, generation } => {
                *timer = Some((Instant::now() + Duration::from_millis(ms as u64), generation));
            }
            Action::CancelTimer => *timer = None,
            Action::BindPeer { .. } => {}
            Action::Negotiated { agreed } => {
                if storage.negotiated(&agreed).is_err() {
                    // What cannot be held is refused before any data: the
                    // remaining actions are not performed (07-c-api.md §8).
                    queue.push_front(Event::SinkError { code: 3 });
                    return Ok(None);
                }
            }
            Action::RequestData { block } => {
                let blksize = m.agreed().blksize;
                queue.push_back(match storage.read_block(block, blksize) {
                    Ok(data) => Event::DataReady { block, data },
                    Err(code) => Event::SourceError { code },
                });
            }
            Action::Deliver { block, data } => {
                if storage.write_block(block, &data).is_err() {
                    // Neither the ACK nor the timer that follow are
                    // performed; F1 hears SINK_ERROR(3) instead (D-F1-1).
                    queue.push_front(Event::SinkError { code: 3 });
                    return Ok(None);
                }
            }
            Action::Done { outcome, error_code } => {
                let _ = clock;
                return Ok(Some(Ending { outcome, error_code }));
            }
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// A file read block by block.
pub struct FileSource {
    pub file: std::fs::File,
}

impl Storage for FileSource {
    fn read_block(&mut self, n: u16, blksize: u16) -> Result<Vec<u8>, u16> {
        use std::io::{Read, Seek, SeekFrom};
        let off = (n as u64 - 1) * blksize as u64;
        self.file.seek(SeekFrom::Start(off)).map_err(|_| 0u16)?;
        let mut buf = vec![0u8; blksize as usize];
        let mut got = 0;
        while got < buf.len() {
            match self.file.read(&mut buf[got..]) {
                Ok(0) => break,
                Ok(k) => got += k,
                Err(_) => return Err(0),
            }
        }
        buf.truncate(got);
        Ok(buf)
    }
    fn write_block(&mut self, _n: u16, _data: &[u8]) -> io::Result<()> {
        Err(io::Error::other("a source does not store"))
    }
}

/// A file written block by block.  `limit` is what the sink can hold.
pub struct FileSink {
    pub file: std::fs::File,
    pub limit: u64,
    pub written: u64,
}

impl Storage for FileSink {
    fn read_block(&mut self, _n: u16, _blksize: u16) -> Result<Vec<u8>, u16> {
        Err(0)
    }
    fn write_block(&mut self, _n: u16, data: &[u8]) -> io::Result<()> {
        use std::io::Write;
        if self.written + data.len() as u64 > self.limit {
            return Err(io::Error::other("sink full"));
        }
        self.file.write_all(data)?;
        self.written += data.len() as u64;
        Ok(())
    }
    fn negotiated(&mut self, agreed: &Agreed) -> io::Result<()> {
        if agreed.tsize_known && agreed.tsize as u64 > self.limit {
            return Err(io::Error::other("announced size exceeds what the sink can hold"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The served root (PQT-REQ-214)
// ---------------------------------------------------------------------------

/// Resolve a requested name inside `root`, or `None` when it does not
/// resolve inside it.  Decided from the name alone, before any lookup, so
/// that what lies outside the root is never revealed: an absolute name, any
/// `..` component, a backslash, or a non-UTF-8 name is outside.
pub fn resolve(root: &std::path::Path, name: &[u8]) -> Option<std::path::PathBuf> {
    let s = std::str::from_utf8(name).ok()?;
    if s.is_empty() || s.starts_with('/') || s.contains('\\') {
        return None;
    }
    let mut p = root.to_path_buf();
    for comp in s.split('/') {
        match comp {
            "" | "." => continue,
            ".." => return None,
            c => p.push(c),
        }
    }
    if p == root {
        return None;
    }
    Some(p)
}

/// The facts the request decision needs (pqt_request_facts), from the
/// filesystem.
pub fn facts_for(root: &std::path::Path, req: &Packet) -> (Facts, Option<std::path::PathBuf>) {
    let mut facts = Facts {
        file_exists: false,
        file_permitted: false,
        resource_protected: false,
        session_valid: false,
        file_size: 0,
        space_available: TSIZE_MAX,
    };
    let Packet::Req { filename, .. } = req else {
        return (facts, None);
    };
    let Some(path) = resolve(root, filename) else {
        return (facts, None);
    };
    facts.file_permitted = true;
    if let Ok(md) = std::fs::metadata(&path) {
        if md.is_file() {
            facts.file_exists = true;
            facts.file_size = md.len().min(u32::MAX as u64) as u32;
        } else {
            // A directory or device is not a file this server serves.
            facts.file_permitted = false;
        }
    }
    (facts, Some(path))
}

/// Fresh options for a request: as D-F1-6's domain requires, canonical
/// decimals only.
pub fn request(
    write: bool,
    filename: &str,
    blksize: Option<u16>,
    timeout: Option<u8>,
    tsize: Option<u32>,
) -> Packet {
    let mut options = vec![];
    if let Some(b) = blksize {
        options.push(codec::Opt { name: b"blksize".to_vec(), value: b.to_string().into_bytes() });
    }
    if let Some(t) = timeout {
        options.push(codec::Opt { name: b"timeout".to_vec(), value: t.to_string().into_bytes() });
    }
    if let Some(s) = tsize {
        options.push(codec::Opt { name: b"tsize".to_vec(), value: s.to_string().into_bytes() });
    }
    Packet::Req {
        wrq: write,
        filename: filename.as_bytes().to_vec(),
        mode: b"octet".to_vec(),
        options,
    }
}

pub fn outcome_text(e: &Ending) -> String {
    match e.outcome {
        Outcome::Completed => "completed".into(),
        Outcome::Aborted => format!("aborted (error {})", e.error_code),
        Outcome::Abandoned => "abandoned: no answer after retransmissions".into(),
    }
}

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

/// What the client asks for.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientOptions {
    pub blksize: Option<u16>,
    pub timeout: Option<u8>,
    pub tsize: bool,
}

fn client_socket(server: SocketAddr) -> io::Result<UdpSocket> {
    // A fresh socket per transfer: the OS chooses a new TID (PQT-REQ-201).
    match server {
        SocketAddr::V4(_) => UdpSocket::bind("0.0.0.0:0"),
        SocketAddr::V6(_) => UdpSocket::bind("[::]:0"),
    }
}

fn temp_beside(path: &std::path::Path) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(format!(".part-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    path.with_file_name(name)
}

/// Read `remote` from `server` into `local`.  The file appears only if the
/// transfer completes.
pub fn get(
    server: SocketAddr,
    remote: &str,
    local: &std::path::Path,
    opts: ClientOptions,
) -> io::Result<Ending> {
    let sock = client_socket(server)?;
    let clock = Clock::new();
    let req = request(false, remote, opts.blksize, opts.timeout, opts.tsize.then_some(0));
    let (mut m, acts) = Machine::start_initiator(
        config(Role::Initiator, Direction::Read),
        &build(false),
        to_endpoint(server),
        req,
        clock.now_ms(),
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("request refused: {e:?}")))?;
    let tmp = temp_beside(local);
    let file = std::fs::File::create(&tmp)?;
    let mut sink = FileSink { file, limit: TSIZE_MAX as u64, written: 0 };
    let r = drive(&sock, &mut m, acts, &mut sink, &clock);
    drop(sink);
    match r {
        Ok(end) if end.outcome == Outcome::Completed => {
            std::fs::rename(&tmp, local)?;
            Ok(end)
        }
        other => {
            let _ = std::fs::remove_file(&tmp);
            other
        }
    }
}

/// Write `local` to `server` as `remote`.
pub fn put(
    server: SocketAddr,
    local: &std::path::Path,
    remote: &str,
    opts: ClientOptions,
) -> io::Result<Ending> {
    let file = std::fs::File::open(local)?;
    let len = file.metadata()?.len();
    if len > TSIZE_MAX as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "file exceeds the transfer size ceiling"));
    }
    let sock = client_socket(server)?;
    let clock = Clock::new();
    let req = request(true, remote, opts.blksize, opts.timeout, opts.tsize.then_some(len as u32));
    let (mut m, acts) = Machine::start_initiator(
        config(Role::Initiator, Direction::Write),
        &build(true),
        to_endpoint(server),
        req,
        clock.now_ms(),
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("request refused: {e:?}")))?;
    let mut source = FileSource { file };
    drive(&sock, &mut m, acts, &mut source, &clock)
}

// ---------------------------------------------------------------------------
// The server
// ---------------------------------------------------------------------------

/// Serve requests arriving on `sock` from files under `root`, one thread and
/// one fresh socket per transfer.  `write` selects the Write feature.
/// `log` receives one line per request and per ending.
pub fn serve(
    sock: UdpSocket,
    root: std::path::PathBuf,
    write: bool,
    pq: Option<PqServer>,
    log: fn(&str),
) -> io::Result<()> {
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};
    let live: Arc<Mutex<HashSet<(SocketAddr, Vec<u8>)>>> = Arc::new(Mutex::new(HashSet::new()));
    let server_clock = Clock::new();
    let protect_all = pq.as_ref().map_or(false, |p| p.protect_all);
    let responder: Option<Arc<Mutex<Responder>>> = match pq {
        Some(p) => {
            let cfg = RespConfig {
                table_max: SESSION_TABLE_MAX,
                refuse_when_full: false,
                session_lifetime_ms: SESSION_LIFETIME_MS,
            };
            let r = Responder::new(cfg, p.sk, p.pk, false)
                .map_err(|_| io::Error::other("bad responder configuration"))?;
            Some(Arc::new(Mutex::new(r)))
        }
        None => None,
    };
    // Names being written: to a WRQ they exist already (ERROR 6), so two
    // writers never race for one name.
    let writing: Arc<Mutex<HashSet<std::path::PathBuf>>> = Arc::new(Mutex::new(HashSet::new()));
    let local_ip = sock.local_addr()?.ip();
    let mut buf = vec![0u8; 65536];
    let mut b = build(write);
    if responder.is_some() {
        b.features |= F_PQ;
    }
    loop {
        let (n, src) = sock.recv_from(&mut buf)?;
        let dg = buf[..n].to_vec();
        let lim = Limits { max_payload: 512, max_options: MAX_OPTIONS, pq_enabled: responder.is_some() };
        if let Some(r) = &responder {
            // D-F3-4: dead sessions are wiped at least once per lifetime.
            let _ = r.lock().unwrap().expire(server_clock.now_ms());
        }
        let req = match codec::decode(&dg, lim) {
            Ok(p) => codec::to_owned(&p, &dg),
            Err(e) => {
                // D-F1-5: a request that fails to decode gets ERROR 4.
                log(&format!("{src}: malformed request ({e:?})"));
                let _ = send_packet(&sock, &to_endpoint(src), &error_packet(4));
                continue;
            }
        };
        if let (Packet::KemInit { .. }, Some(r)) = (&req, &responder) {
            // F3: answer the handshake at its source.  A refusal is silent.
            match r.lock().unwrap().handle(&crypto::Provider, server_clock.now_ms(), to_endpoint(src), &req) {
                Ok(Some(HsAction::Send { dest, packet })) => {
                    let _ = send_packet(&sock, &dest, &packet);
                    log(&format!("{src}: handshake answered"));
                }
                _ => log(&format!("{src}: handshake refused")),
            }
            continue;
        }
        match &req {
            Packet::Req { .. } => {}
            Packet::Error { .. } => continue, // never answer an ERROR
            _ => {
                let _ = send_packet(&sock, &to_endpoint(src), &error_packet(4));
                continue;
            }
        }
        // PQT-REQ-216: a request identical to one that started a live
        // transfer from the same source starts no second one.
        let key = (src, dg.clone());
        if live.lock().unwrap().contains(&key) {
            log(&format!("{src}: duplicate request discarded"));
            continue;
        }
        let (mut facts, path) = facts_for(&root, &req);
        facts.resource_protected = protect_all;
        if let (Some(r), Some(sid)) = (&responder, pqsid_of(&req)) {
            facts.session_valid = r.lock().unwrap().lookup(server_clock.now_ms(), &sid).unwrap_or(false);
        }
        let decided_at = server_clock.now_ms();
        if let Some(p) = &path {
            if writing.lock().unwrap().contains(p) {
                facts.file_exists = true;
            }
        }
        let (wrq, name) = match &req {
            Packet::Req { wrq, filename, .. } => (*wrq, String::from_utf8_lossy(filename).to_string()),
            _ => unreachable!(),
        };
        let decision = request_decide(&req, &b, &facts).expect("a request");
        let (send_oack, agreed) = match decision {
            Decision::Refuse { code } => {
                log(&format!("{src}: {} {name}: refused, error {code}", if wrq { "WRQ" } else { "RRQ" }));
                let _ = send_packet(&sock, &to_endpoint(src), &error_packet(code));
                continue;
            }
            Decision::Proceed { send_oack, agreed } => (send_oack, agreed),
        };
        let path = path.expect("a permitted name resolves");
        log(&format!(
            "{src}: {} {name}: blksize {}{}",
            if wrq { "WRQ" } else { "RRQ" },
            agreed.blksize,
            if agreed.tsize_known { format!(", tsize {}", agreed.tsize) } else { String::new() }
        ));
        live.lock().unwrap().insert(key.clone());
        if wrq {
            writing.lock().unwrap().insert(path.clone());
        }
        let live2 = Arc::clone(&live);
        let writing2 = Arc::clone(&writing);
        let responder2 = responder.clone();
        let req2 = req.dup();
        std::thread::spawn(move || {
            let r = (|| -> io::Result<Ending> {
                let tsock = UdpSocket::bind(SocketAddr::new(local_ip, 0))?;
                let clock = Clock::new();
                let dir = if wrq { Direction::Write } else { Direction::Read };
                let start = |acts_storage: &mut dyn Storage| -> io::Result<Ending> {
                    let refused = |e| io::Error::other(format!("start refused: {e:?}"));
                    match (&responder2, agreed.pq) {
                        (Some(r), true) => {
                            // An authenticated transfer: F4 is keyed now, from the
                            // session the request named (D-F3-3).
                            let keys = SrvKeys {
                                resp: Arc::clone(r),
                                now: decided_at,
                                sid: agreed.session_id,
                                request: req2.dup(),
                            };
                            let (e, acts) = PqEndpoint::start_responder(
                                &crypto::Provider,
                                &keys,
                                config(Role::Responder, dir),
                                to_endpoint(src),
                                agreed,
                                send_oack,
                                clock.now_ms(),
                                AUTH_FAILURE_MAX,
                            )
                            .map_err(refused)?;
                            let mut x = PqXfer { e, keys };
                            drive(&tsock, &mut x, acts, acts_storage, &clock)
                        }
                        _ => {
                            let (mut m, acts) = Machine::start_responder(
                                config(Role::Responder, dir),
                                to_endpoint(src),
                                agreed,
                                send_oack,
                                clock.now_ms(),
                            )
                            .map_err(refused)?;
                            drive(&tsock, &mut m, acts, acts_storage, &clock)
                        }
                    }
                };
                if wrq {
                    let tmp = temp_beside(&path);
                    let file = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
                    let mut sink = FileSink { file, limit: TSIZE_MAX as u64, written: 0 };
                    let r = start(&mut sink);
                    drop(sink);
                    match &r {
                        Ok(e) if e.outcome == Outcome::Completed => {
                            // Refuse to replace a file that appeared meanwhile.
                            if std::fs::hard_link(&tmp, &path).is_err() {
                                let _ = std::fs::remove_file(&tmp);
                                return Err(io::Error::other("file appeared during the transfer"));
                            }
                            let _ = std::fs::remove_file(&tmp);
                        }
                        _ => {
                            let _ = std::fs::remove_file(&tmp);
                        }
                    }
                    r
                } else {
                    let file = std::fs::File::open(&path)?;
                    let mut source = FileSource { file };
                    start(&mut source)
                }
            })();
            match r {
                Ok(e) => log(&format!("{src}: {name}: {}", outcome_text(&e))),
                Err(e) => log(&format!("{src}: {name}: driver error: {e}")),
            }
            live2.lock().unwrap().remove(&key);
            if wrq {
                writing2.lock().unwrap().remove(&path);
            }
        });
    }
}

pub fn error_packet(code: u16) -> Packet {
    Packet::Error { code, msg: pqtftp_core::machine::error_text(code) }
}

// ---------------------------------------------------------------------------
// The PQ layer: keys, the handshake, and authenticated transfers
// ---------------------------------------------------------------------------

pub const AUTH_FAILURE_MAX: u8 = 8; // PQT-PAR-07
pub const SESSION_TABLE_MAX: u16 = 64; // PQT-PAR-08
pub const SESSION_LIFETIME_MS: u32 = 300_000;

/// Fresh randomness from the operating system (ASSUMPTIONS.md A-02).
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("the OS random source");
    b
}

/// The server's KEM key pair, and whether every file is protected.
pub struct PqServer {
    pub sk: Vec<u8>,
    pub pk: Vec<u8>,
    pub protect_all: bool,
}

/// Generate a server key pair: `server.sk` (2400 octets, owner-only) and
/// `server.pk` (1184 octets, the devices' trust anchor).
pub fn keygen(dir: &std::path::Path) -> io::Result<()> {
    let (sk, pk) = crypto::kem_keypair(random());
    std::fs::create_dir_all(dir)?;
    let skp = dir.join("server.sk");
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&skp)?.write_all(&sk)?;
    }
    std::fs::write(dir.join("server.pk"), pk)?;
    Ok(())
}

pub fn load_server(dir: &std::path::Path, protect_all: bool) -> io::Result<PqServer> {
    let sk = std::fs::read(dir.join("server.sk"))?;
    let pk = std::fs::read(dir.join("server.pk"))?;
    if sk.len() != crypto::KEM_SK_LEN || pk.len() != crypto::KEM_PK_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not an ML-KEM-768 key pair"));
    }
    Ok(PqServer { sk, pk, protect_all })
}

/// The session a request names, when its pqsid is well formed.
fn pqsid_of(req: &Packet) -> Option<[u8; 8]> {
    let Packet::Req { options, .. } = req else { return None };
    let o = options.iter().find(|o| o.name.eq_ignore_ascii_case(b"pqsid"))?;
    if o.value.len() != 16 || !o.value.iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c)) {
        return None;
    }
    let s = std::str::from_utf8(&o.value).ok()?;
    let mut sid = [0u8; 8];
    for (i, b) in sid.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(sid)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The server's keys for one transfer, from its session table.
struct SrvKeys {
    resp: std::sync::Arc<std::sync::Mutex<Responder>>,
    now: u32,
    sid: [u8; 8],
    request: Packet,
}

impl KeySource for SrvKeys {
    fn transfer_keys(&self, agreed: &Agreed) -> ([u8; 32], [u8; 32]) {
        match self.resp.lock().unwrap().transfer_keys(&crypto::Provider, self.now, &self.sid, &self.request, agreed) {
            Ok(k) => k,
            // Unreachable: the decision found the session live, and a decoded
            // request always binds.  Fail closed: keys nobody knows, so
            // every tag fails and the transfer aborts.
            Err(_) => (random(), random()),
        }
    }
}

/// The device's keys for one transfer, from its established handshake.
struct DevKeys<'a> {
    hs: &'a Initiator,
    request: Packet,
}

impl KeySource for DevKeys<'_> {
    fn transfer_keys(&self, agreed: &Agreed) -> ([u8; 32], [u8; 32]) {
        match self.hs.transfer_keys(&crypto::Provider, &self.request, agreed) {
            Ok(k) => k,
            // Unreachable, as for the server: fail closed.
            Err(_) => (random(), random()),
        }
    }
}

/// Run the device's handshake with the server's port (D-F3-1).
pub fn handshake(sock: &UdpSocket, server: SocketAddr, server_pk: &[u8]) -> io::Result<Initiator> {
    let cfg = HsConfig {
        retransmit_max: RETRANSMIT_MAX,
        auth_failure_max: AUTH_FAILURE_MAX,
        rto_initial_ms: RTO_INITIAL_MS,
        rto_max_ms: RTO_MAX_MS,
    };
    let (mut hs, mut acts) = Initiator::start(&crypto::Provider, cfg, server_pk, to_endpoint(server), &random(), &random())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("handshake refused: {e:?}")))?;
    let mut timer: Option<(Instant, u32)> = None;
    let mut buf = vec![0u8; 65536];
    loop {
        for a in acts.drain(..) {
            match a {
                HsAction::Send { dest, packet } => send_packet(sock, &dest, &packet)?,
                HsAction::SetTimer { ms, generation } => {
                    timer = Some((Instant::now() + Duration::from_millis(ms as u64), generation))
                }
                HsAction::CancelTimer => timer = None,
                HsAction::Established { .. } => {}
                HsAction::Failed { outcome, error_code } => {
                    return Err(io::Error::other(format!(
                        "handshake failed: {}",
                        outcome_text(&Ending { outcome, error_code })
                    )))
                }
            }
        }
        if hs.state == HsState::Up {
            return Ok(hs);
        }
        let wait = timer.map_or(Duration::from_secs(3600), |(t, _)| t.saturating_duration_since(Instant::now()));
        sock.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        let ev = match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                let lim = Limits { max_payload: 512, max_options: MAX_OPTIONS, pq_enabled: true };
                let dg = &buf[..n];
                match codec::decode(dg, lim) {
                    Ok(p) => HsEvent::Packet { source: to_endpoint(src), packet: codec::to_owned(&p, dg) },
                    Err(_) => HsEvent::Malformed { source: to_endpoint(src) },
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                match timer {
                    Some((t, generation)) if Instant::now() >= t => {
                        timer = None;
                        HsEvent::Timer { generation }
                    }
                    _ => continue,
                }
            }
            Err(e) => return Err(e),
        };
        acts = hs.step(&crypto::Provider, ev).map_err(|e| io::Error::other(format!("handshake step: {e:?}")))?;
    }
}

/// An authenticated read: handshake, then a request naming the session and
/// a fresh transfer nonce, with PQRequired (PQT-REQ-309).  The file appears
/// only if the transfer completes.
pub fn get_pq(
    server: SocketAddr,
    remote: &str,
    local: &std::path::Path,
    opts: ClientOptions,
    server_pk: &[u8],
) -> io::Result<Ending> {
    let sock = client_socket(server)?;
    let mut hs = handshake(&sock, server, server_pk)?;
    let clock = Clock::new();
    let x: [u8; 16] = random();
    let mut req = request(false, remote, opts.blksize, opts.timeout, opts.tsize.then_some(0));
    if let Packet::Req { options, .. } = &mut req {
        options.push(codec::Opt { name: b"pqsid".to_vec(), value: hex(&hs.sid).into_bytes() });
        options.push(codec::Opt { name: b"pqnonce".to_vec(), value: hex(&x).into_bytes() });
    }
    let mut cfg = config(Role::Initiator, Direction::Read);
    cfg.pq_required = true;
    let mut b = build(false);
    b.features |= F_PQ | F_PQ_REQUIRED;
    let (e, acts) = PqEndpoint::start_initiator(cfg, &b, to_endpoint(server), req.dup(), clock.now_ms(), AUTH_FAILURE_MAX)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("request refused: {e:?}")))?;
    let tmp = temp_beside(local);
    let file = std::fs::File::create(&tmp)?;
    let mut sink = FileSink { file, limit: TSIZE_MAX as u64, written: 0 };
    let r = {
        let mut x = PqXfer { e, keys: DevKeys { hs: &hs, request: req } };
        drive(&sock, &mut x, acts, &mut sink, &clock)
    };
    hs.wipe(); // PQT-REQ-311: no further transfer uses this session
    drop(sink);
    match r {
        Ok(end) if end.outcome == Outcome::Completed => {
            std::fs::rename(&tmp, local)?;
            Ok(end)
        }
        other => {
            let _ = std::fs::remove_file(&tmp);
            other
        }
    }
}
