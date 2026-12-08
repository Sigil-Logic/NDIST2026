//! pqtftpd: a TFTP server (RFC 1350, RFC 1123, RFC 2347 to 2349) on the
//! verified pqtftp-core.  Serves files under ROOT in octet mode.
//!
//!     pqtftpd [-l ADDR] [-p PORT] [-w] [-K KEYDIR [-P]] ROOT
//!     pqtftpd --keygen KEYDIR

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::process::exit;

fn usage() -> ! {
    eprintln!(
        "usage: pqtftpd [-l ADDR] [-p PORT] [-w] [-K KEYDIR [-P]] ROOT\n       \
         pqtftpd --keygen KEYDIR\n\n  \
         -l  listen on this address (default 0.0.0.0)\n  \
         -p  listen on this port (default 69)\n  \
         -w  accept writes (WRQ) of files that do not yet exist\n  \
         -K  answer PQ handshakes with the ML-KEM-768 key pair in KEYDIR\n  \
         -P  with -K, serve every file only over authenticated transfers\n  \
         --keygen  write a new key pair, server.sk and server.pk, to KEYDIR"
    );
    exit(2)
}

fn log(s: &str) {
    eprintln!("pqtftpd: {s}");
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut addr: IpAddr = "0.0.0.0".parse().unwrap();
    let mut port: u16 = 69;
    let mut write = false;
    let mut keydir: Option<String> = None;
    let mut protect_all = false;
    if args.first().map(|a| a.as_str()) == Some("--keygen") {
        let dir = args.get(1).cloned().unwrap_or_else(|| usage());
        match pqtftp_udp::keygen(std::path::Path::new(&dir)) {
            Ok(()) => {
                println!("pqtftpd: wrote {dir}/server.sk and {dir}/server.pk");
                exit(0)
            }
            Err(e) => {
                eprintln!("pqtftpd: keygen: {e}");
                exit(1)
            }
        }
    }
    while let Some(a) = args.first().cloned() {
        match a.as_str() {
            "-l" if args.len() >= 2 => {
                addr = args[1].parse().unwrap_or_else(|_| usage());
                args.drain(..2);
            }
            "-p" if args.len() >= 2 => {
                port = args[1].parse().unwrap_or_else(|_| usage());
                args.drain(..2);
            }
            "-w" => {
                write = true;
                args.remove(0);
            }
            "-K" if args.len() >= 2 => {
                keydir = Some(args[1].clone());
                args.drain(..2);
            }
            "-P" => {
                protect_all = true;
                args.remove(0);
            }
            "-h" | "--help" => usage(),
            _ => break,
        }
    }
    if args.len() != 1 {
        usage();
    }
    let root = std::fs::canonicalize(&args[0]).unwrap_or_else(|e| {
        eprintln!("pqtftpd: {}: {e}", args[0]);
        exit(1)
    });
    let sock = UdpSocket::bind(SocketAddr::new(addr, port)).unwrap_or_else(|e| {
        eprintln!("pqtftpd: bind {addr}:{port}: {e}");
        exit(1)
    });
    log(&format!("serving {} on {}{}", root.display(), sock.local_addr().unwrap(), if write { ", writes allowed" } else { "" }));
    if protect_all && keydir.is_none() {
        eprintln!("pqtftpd: -P needs -K");
        exit(2)
    }
    let pq = keydir.map(|d| {
        pqtftp_udp::load_server(std::path::Path::new(&d), protect_all).unwrap_or_else(|e| {
            eprintln!("pqtftpd: {d}: {e}");
            exit(1)
        })
    });
    if let Some(p) = &pq {
        log(&format!("PQ handshakes answered{}", if p.protect_all { "; every file protected" } else { "" }));
    }
    if let Err(e) = pqtftp_udp::serve(sock, root, write, pq, log) {
        eprintln!("pqtftpd: {e}");
        exit(1)
    }
}
