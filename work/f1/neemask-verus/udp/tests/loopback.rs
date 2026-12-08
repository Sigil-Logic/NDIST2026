//! End to end over loopback UDP: the client and the server, each a verified
//! machine under an unverified driver, transfer real files.

use pqtftp_core::codec::{self, Limits, Packet};
use pqtftp_core::machine::Outcome;
use pqtftp_udp::*;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::time::Duration;

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pqtftp-{}-{}-{}", tag, std::process::id(), rand_u32()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn rand_u32() -> u32 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64);
    h.finish() as u32
}

fn content(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u32).wrapping_mul(2654435761).wrapping_add(seed as u32) as u8).collect()
}

fn quiet(_: &str) {}

/// The receiving server completes only when its dally ends (PQT-REQ-209),
/// after the sending client has finished; wait for the file to appear.
fn await_file(p: &std::path::Path) -> Vec<u8> {
    for _ in 0..100 {
        if let Ok(b) = std::fs::read(p) {
            return b;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("{} never appeared", p.display())
}

/// Start a server on an ephemeral loopback port; returns its address.
fn server(root: PathBuf, write: bool) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || serve(sock, root, write, None, quiet));
    addr
}

#[test]
fn reads_of_many_shapes() {
    let root = scratch("root");
    let out = scratch("out");
    let cases: Vec<(&str, usize, ClientOptions)> = vec![
        ("empty.bin", 0, ClientOptions::default()),
        ("one.bin", 100, ClientOptions::default()),
        ("exact512.bin", 512 * 3, ClientOptions::default()),
        ("big.bin", 300_000, ClientOptions { blksize: Some(1428), timeout: None, tsize: true }),
        ("exact1428.bin", 1428 * 4, ClientOptions { blksize: Some(1428), timeout: Some(2), tsize: true }),
        ("tiny-blocks.bin", 1000, ClientOptions { blksize: Some(8), timeout: None, tsize: false }),
        // The server clamps 65464 to its ceiling, 1428 (PQT-REQ-232).
        ("clamped.bin", 10_000, ClientOptions { blksize: Some(1428), timeout: None, tsize: true }),
    ];
    for (name, len, _) in &cases {
        std::fs::write(root.join(name), content(*len, 7)).unwrap();
    }
    let addr = server(root.clone(), false);
    for (name, len, opts) in cases {
        let dest = out.join(name);
        let end = get(addr, name, &dest, opts).unwrap();
        assert_eq!(end.outcome, Outcome::Completed, "{name}: {end:?}");
        assert_eq!(std::fs::read(&dest).unwrap(), content(len, 7), "{name}: content differs");
    }
}

#[test]
fn writes_and_their_refusals() {
    let root = scratch("wroot");
    let src = scratch("wsrc");
    std::fs::write(src.join("up.bin"), content(5000, 3)).unwrap();
    std::fs::write(src.join("exact.bin"), content(512 * 2, 4)).unwrap();
    let addr = server(root.clone(), true);
    let o = ClientOptions { blksize: Some(1024), timeout: None, tsize: true };
    let end = put(addr, &src.join("up.bin"), "up.bin", o).unwrap();
    assert_eq!(end.outcome, Outcome::Completed);
    // While up.bin is being received, a second WRQ for it is refused: the
    // name exists for writers from the moment its first WRQ is accepted.
    let end = put(addr, &src.join("up.bin"), "up.bin", o).unwrap();
    assert_eq!((end.outcome, end.error_code), (Outcome::Aborted, 6));
    assert_eq!(await_file(&root.join("up.bin")), content(5000, 3));
    let end = put(addr, &src.join("exact.bin"), "exact.bin", ClientOptions::default()).unwrap();
    assert_eq!(end.outcome, Outcome::Completed);
    assert_eq!(await_file(&root.join("exact.bin")), content(1024, 4));
    // A WRQ for an existing file: ERROR 6.
    let end = put(addr, &src.join("up.bin"), "up.bin", o).unwrap();
    assert_eq!((end.outcome, end.error_code), (Outcome::Aborted, 6));
    // Outside the root: ERROR 2.
    let end = put(addr, &src.join("up.bin"), "../escape.bin", o).unwrap();
    assert_eq!((end.outcome, end.error_code), (Outcome::Aborted, 2));
}

#[test]
fn read_refusals() {
    let root = scratch("rroot");
    let out = scratch("rout");
    std::fs::write(root.join("present.bin"), b"x").unwrap();
    let addr = server(root.clone(), false);
    let o = ClientOptions::default();
    // PQT-SC-214.1: a missing file inside the root is ERROR 1.
    let end = get(addr, "absent.bin", &out.join("a"), o).unwrap();
    assert_eq!((end.outcome, end.error_code), (Outcome::Aborted, 1));
    assert!(!out.join("a").exists(), "nothing is left behind by a failed read");
    // PQT-SC-214.2: a name outside the root is ERROR 2, whether or not
    // anything exists there.
    for name in ["../present.bin", "/etc/passwd", "a/../../x"] {
        let end = get(addr, name, &out.join("b"), o).unwrap();
        assert_eq!((end.outcome, end.error_code), (Outcome::Aborted, 2), "{name}");
    }
    // A server without the Write feature refuses every WRQ with ERROR 4.
    std::fs::write(out.join("up"), b"data").unwrap();
    let end = put(addr, &out.join("up"), "new.bin", o).unwrap();
    assert_eq!((end.outcome, end.error_code), (Outcome::Aborted, 4));
}

/// Raw datagrams at the server's port: what a decoded-but-refused or
/// malformed request gets.
#[test]
fn raw_requests() {
    let root = scratch("raw");
    std::fs::write(root.join("f"), content(2000, 1)).unwrap();
    let addr = server(root, false);
    let c = UdpSocket::bind("127.0.0.1:0").unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let lim = Limits { max_payload: 512, max_options: 16, pq_enabled: false };
    let mut buf = [0u8; 2048];
    let mut ask = |dg: &[u8]| -> (SocketAddr, Packet) {
        c.send_to(dg, addr).unwrap();
        let (n, from) = c.recv_from(&mut buf).unwrap();
        (from, codec::to_owned(&codec::decode(&buf[..n], lim).unwrap(), &buf[..n]))
    };
    // PQT-SC-103.3: netascii is refused with ERROR 4, from port 69.
    let (from, p) = ask(b"\x00\x01f\x00netascii\x00");
    assert_eq!(from, addr);
    assert!(matches!(p, Packet::Error { code: 4, .. }), "{p:?}");
    // PQT-SC-103.2: so is mail.
    let (_, p) = ask(b"\x00\x01f\x00mail\x00");
    assert!(matches!(p, Packet::Error { code: 4, .. }), "{p:?}");
    // PQT-SC-102.3: an odd number of option strings is malformed, ERROR 4.
    let (_, p) = ask(b"\x00\x01f\x00octet\x00blksize\x00");
    assert!(matches!(p, Packet::Error { code: 4, .. }), "{p:?}");
    // PQT-SC-103.1: OCTET is octet; the reply is DATA 1 from a new port.
    let (from, p) = ask(b"\x00\x01f\x00OCTET\x00");
    assert_ne!(from, addr, "the reply comes from a fresh TID");
    assert!(matches!(p, Packet::Data { block: 1, ref payload } if payload.len() == 512), "{p:?}");
    // PQT-SC-202.1: a packet to that TID from another port gets ERROR 5,
    // sent to that port, and the transfer goes on.
    let intruder = UdpSocket::bind("127.0.0.1:0").unwrap();
    intruder.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    intruder.send_to(b"\x00\x04\x00\x01", from).unwrap();
    let mut ib = [0u8; 100];
    let (n, f2) = intruder.recv_from(&mut ib).unwrap();
    assert_eq!(f2, from);
    assert!(matches!(codec::to_owned(&codec::decode(&ib[..n], lim).unwrap(), &ib[..n]), Packet::Error { code: 5, .. }));
    // The real client acknowledges and receives block 2.
    c.send_to(b"\x00\x04\x00\x01", from).unwrap();
    let (n, _) = c.recv_from(&mut buf).unwrap();
    let p = codec::to_owned(&codec::decode(&buf[..n], lim).unwrap(), &buf[..n]);
    assert!(matches!(p, Packet::Data { block: 2, .. }), "{p:?}");
    // PQT-SC-206.1: a duplicate ACK 1 gets nothing.
    c.send_to(b"\x00\x04\x00\x01", from).unwrap();
    c.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
    assert!(c.recv_from(&mut buf).is_err(), "a duplicate ACK is never answered");
}

#[test]
fn unanswered_request_is_abandoned() {
    // A port nobody answers: the request is retransmitted with backoff and
    // the transfer ends abandoned (PQT-REQ-208).  RTO 1 s doubling to 32 s
    // over five retransmissions is about a minute; run it only on request.
    if std::env::var("PQTFTP_SLOW").is_err() {
        return;
    }
    let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = dead.local_addr().unwrap();
    let out = scratch("dead");
    let end = get(addr, "x", &out.join("x"), ClientOptions::default()).unwrap();
    assert_eq!(end.outcome, Outcome::Abandoned);
}


/// End to end with the PQ layer: handshake, authenticated request, tagged
/// blocks, and a server that serves protected files only to a session.
#[test]
fn authenticated_reads() {
    let keys = scratch("keys");
    keygen(&keys).unwrap();
    let pk = std::fs::read(keys.join("server.pk")).unwrap();
    let root = scratch("pqroot");
    let out = scratch("pqout");
    std::fs::write(root.join("fw.bin"), content(100_000, 9)).unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let pq = load_server(&keys, true).unwrap();
    std::thread::spawn(move || serve(sock, root, false, Some(pq), quiet));
    let o = ClientOptions { blksize: Some(1428), timeout: None, tsize: true };
    // A device holding the right anchor reads the protected file.
    let end = get_pq(addr, "fw.bin", &out.join("fw.bin"), o, &pk).unwrap();
    assert_eq!(end.outcome, Outcome::Completed, "{end:?}");
    assert_eq!(std::fs::read(out.join("fw.bin")).unwrap(), content(100_000, 9));
    // Without a session, a protected file is refused with ERROR 2
    // (PQT-REQ-310), whether or not it exists.
    let end = get(addr, "fw.bin", &out.join("plain"), o).unwrap();
    assert_eq!((end.outcome, end.error_code), (Outcome::Aborted, 2));
    let end = get(addr, "absent.bin", &out.join("plain"), o).unwrap();
    assert_eq!((end.outcome, end.error_code), (Outcome::Aborted, 2));
}

/// A device with the wrong anchor never establishes: every KEMREPLY's
/// confirm tag fails, and with one bad reply per KEMINIT the handshake is
/// abandoned when its retransmissions run out, about a minute (PQT-REQ-304,
/// 306).  No file appears.  Run with PQTFTP_SLOW=1.
#[test]
fn wrong_anchor_never_establishes() {
    if std::env::var("PQTFTP_SLOW").is_err() {
        return;
    }
    let keys = scratch("keys2");
    keygen(&keys).unwrap();
    let root = scratch("pqroot2");
    let out = scratch("pqout2");
    std::fs::write(root.join("fw.bin"), content(1000, 9)).unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let pq = load_server(&keys, true).unwrap();
    std::thread::spawn(move || serve(sock, root, false, Some(pq), quiet));
    let o = ClientOptions::default();
    let other = scratch("otherkeys");
    keygen(&other).unwrap();
    let wrong = std::fs::read(other.join("server.pk")).unwrap();
    let r = get_pq(addr, "fw.bin", &out.join("wrong"), o, &wrong);
    assert!(r.is_err(), "{r:?}");
    assert!(!out.join("wrong").exists());
}
