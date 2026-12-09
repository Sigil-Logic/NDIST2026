//! pqtftpd: a TFTP server (RFC 1350, RFC 1123, RFC 2347 to 2349) on the
//! verified pqtftp-core.  Serves files under ROOT in octet mode.
//!
//!     pqtftpd [-l ADDR] [-p PORT] [-w] ROOT

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::process::exit;

fn usage() -> ! {
    eprintln!(
        "usage: pqtftpd [-l ADDR] [-p PORT] [-w] ROOT\n\n  \
         -l  listen on this address (default 0.0.0.0)\n  \
         -p  listen on this port (default 69)\n  \
         -w  accept writes (WRQ) of files that do not yet exist"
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
    if let Err(e) = pqtftp_udp::serve(sock, root, write, log) {
        eprintln!("pqtftpd: {e}");
        exit(1)
    }
}
