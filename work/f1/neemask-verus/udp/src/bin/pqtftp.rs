//! pqtftp: a TFTP client (RFC 1350, RFC 1123, RFC 2347 to 2349) on the
//! verified pqtftp-core.
//!
//!     pqtftp [-b BLKSIZE] [-t TIMEOUT] [-s] [-k SERVER_PK] get HOST[:PORT] REMOTE [LOCAL]
//!     pqtftp [-b BLKSIZE] [-t TIMEOUT] [-s] put HOST[:PORT] LOCAL [REMOTE]

use pqtftp_udp::{get, get_pq, outcome_text, put, ClientOptions};
use pqtftp_core::machine::Outcome;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::process::exit;

fn usage() -> ! {
    eprintln!(
        "usage: pqtftp [-b BLKSIZE] [-t TIMEOUT] [-s] [-k SERVER_PK] get HOST[:PORT] REMOTE [LOCAL]\n       \
         pqtftp [-b BLKSIZE] [-t TIMEOUT] [-s] put HOST[:PORT] LOCAL [REMOTE]\n\n  \
         -b  request this block size (RFC 2348; 8 to {})\n  \
         -t  request this retransmission timeout in seconds (RFC 2349; 1 to 255)\n  \
         -s  request the transfer size (RFC 2349 tsize)\n  \
         -k  authenticate the server with this ML-KEM-768 public key, and refuse\n      \
             any unauthenticated transfer (PQ-TFTP; reads only)",
        pqtftp_udp::BLKSIZE_MAX
    );
    exit(2)
}

fn server_addr(s: &str) -> SocketAddr {
    let with_port = if s.contains(':') && !s.starts_with('[') && s.matches(':').count() == 1 || s.contains("]:") {
        s.to_string()
    } else if s.starts_with('[') {
        format!("{s}:69")
    } else if s.matches(':').count() > 1 {
        format!("[{s}]:69")
    } else {
        format!("{s}:69")
    };
    match with_port.to_socket_addrs().ok().and_then(|mut a| a.next()) {
        Some(a) => a,
        None => {
            eprintln!("pqtftp: cannot resolve {s}");
            exit(2)
        }
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = ClientOptions::default();
    let mut server_pk: Option<Vec<u8>> = None;
    while let Some(a) = args.first().cloned() {
        match a.as_str() {
            "-b" | "-t" if args.len() >= 2 => {
                let v = args[1].clone();
                if a == "-b" {
                    opts.blksize = Some(v.parse().unwrap_or_else(|_| usage()));
                } else {
                    opts.timeout = Some(v.parse().unwrap_or_else(|_| usage()));
                }
                args.drain(..2);
            }
            "-k" if args.len() >= 2 => {
                server_pk = Some(std::fs::read(&args[1]).unwrap_or_else(|e| {
                    eprintln!("pqtftp: {}: {e}", args[1]);
                    exit(2)
                }));
                args.drain(..2);
            }
            "-s" => {
                opts.tsize = true;
                args.remove(0);
            }
            "-h" | "--help" => usage(),
            _ => break,
        }
    }
    if args.len() < 3 {
        usage();
    }
    let server = server_addr(&args[1]);
    let r = match args[0].as_str() {
        "get" => {
            let remote = &args[2];
            let local = args.get(3).cloned().unwrap_or_else(|| {
                Path::new(remote).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| usage())
            });
            match &server_pk {
                Some(pk) => get_pq(server, remote, Path::new(&local), opts, pk),
                None => get(server, remote, Path::new(&local), opts),
            }
        }
        "put" if server_pk.is_some() => {
            eprintln!("pqtftp: -k authenticates reads only");
            exit(2)
        }
        "put" => {
            let local = &args[2];
            let remote = args.get(3).cloned().unwrap_or_else(|| {
                Path::new(local).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| usage())
            });
            put(server, Path::new(local), &remote, opts)
        }
        _ => usage(),
    };
    match r {
        Ok(e) => {
            println!("pqtftp: {}", outcome_text(&e));
            exit(if e.outcome == Outcome::Completed { 0 } else { 1 })
        }
        Err(e) => {
            eprintln!("pqtftp: {e}");
            exit(1)
        }
    }
}
