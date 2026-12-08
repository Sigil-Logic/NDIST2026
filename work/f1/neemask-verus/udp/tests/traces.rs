//! Runs the F1 and F2 traces of the PQ-TFTP corpus against pqtftp-core.
//!
//! An `accept` trace passes when every step's actual output matches the
//! trace's; a `reject` trace passes when at least one step's does not
//! (pq-tftp/traces/README.md, "Verdicts" and "Matching").
//!
//! This runner is test code, not verified: it is the bridge from the corpus's
//! JSON to the verified API.

use pqtftp_core::codec::{self, DecErr, Limits, Opt, Packet, Pkt};
use pqtftp_core::integrity::{Integ, Verdict};
use pqtftp_core::machine::{Action, Endpoint, Event, Machine, Outcome, Status, TidClass};
use pqtftp_core::negotiate::*;
use pqtftp_core::pq::{KeySource, PqEndpoint};
use pqtftp_core::handshake::{HsAction, HsConfig, HsEvent, Initiator, RespConfig, Responder};
use pqtftp_udp::crypto::{self, sha256, Provider};
use pqtftp_core::integrity::MacProvider;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// Symbolic values, made concrete
//
// The corpus writes keys, nonces, and tags as symbols (traces/README.md,
// "Symbolic values").  This runner instantiates them: a `fresh` symbol is
// 32 deterministic pseudo-random octets per name (expanded to its length),
// and a `term` is evaluated with the real provider, MAC as HMAC-SHA-256 and
// H as SHA-256.  Two terms then have equal octets exactly when they are
// equal terms, short of a collision in SHA-256 or HMAC.
// ---------------------------------------------------------------------------

thread_local! {
    static SYMS: RefCell<HashMap<String, Vec<u8>>> = RefCell::new(HashMap::new());
}

fn sym(name: &str) -> Vec<u8> {
    SYMS.with(|s| s.borrow().get(name).cloned()).unwrap_or_else(|| panic!("undefined symbol {name}"))
}

fn fresh(name: &str, len: usize) -> Vec<u8> {
    let mut out = vec![];
    let mut i = 0u32;
    while out.len() < len {
        out.extend_from_slice(&sha256(&[b"pqtftp-trace-fresh", name.as_bytes(), &i.to_be_bytes()]));
        i += 1;
    }
    out.truncate(len);
    out
}

#[derive(Debug, Clone)]
enum Term {
    Name(String),
    Text(String),
    Num(u64),
    Call(String, Vec<Term>),
}

fn parse_term(s: &str) -> Term {
    fn skip(s: &[u8], i: &mut usize) {
        while *i < s.len() && s[*i] == b' ' {
            *i += 1;
        }
    }
    fn go(s: &[u8], i: &mut usize) -> Term {
        skip(s, i);
        if s[*i] == b'"' {
            let start = *i + 1;
            *i = start;
            while s[*i] != b'"' {
                *i += 1;
            }
            let t = String::from_utf8(s[start..*i].to_vec()).unwrap();
            *i += 1;
            return Term::Text(t);
        }
        let start = *i;
        while *i < s.len() && (s[*i].is_ascii_alphanumeric() || s[*i] == b'_') {
            *i += 1;
        }
        let word = String::from_utf8(s[start..*i].to_vec()).unwrap();
        skip(s, i);
        if *i < s.len() && s[*i] == b'(' {
            *i += 1;
            let mut args = vec![];
            loop {
                skip(s, i);
                if s[*i] == b')' {
                    *i += 1;
                    break;
                }
                args.push(go(s, i));
                skip(s, i);
                if s[*i] == b',' {
                    *i += 1;
                }
            }
            Term::Call(word, args)
        } else if word.chars().all(|c| c.is_ascii_digit()) {
            Term::Num(word.parse().unwrap())
        } else {
            Term::Name(word)
        }
    }
    let mut i = 0;
    go(s.as_bytes(), &mut i)
}

fn eval(t: &Term) -> Vec<u8> {
    let cat = |args: &[Term]| -> Vec<u8> { args.iter().flat_map(eval).collect() };
    match t {
        Term::Name(n) => sym(n),
        Term::Text(x) => x.as_bytes().to_vec(),
        Term::Num(_) => panic!("a bare number is not an octet string"),
        Term::Call(f, a) => {
            let num = |k: usize| match &a[k] {
                Term::Num(n) => *n,
                other => panic!("expected a number, got {other:?}"),
            };
            match f.as_str() {
                "CAT" => cat(a),
                "be16" => (num(0) as u16).to_be_bytes().to_vec(),
                "be32" => (num(0) as u32).to_be_bytes().to_vec(),
                "u8" => vec![num(0) as u8],
                "LP" => {
                    let x = eval(&a[0]);
                    let mut v = (x.len() as u16).to_be_bytes().to_vec();
                    v.extend(x);
                    v
                }
                "TRUNC" => {
                    let mut x = eval(&a[1]);
                    x.truncate(num(0) as usize);
                    x
                }
                "HEX" => eval(&a[0]).iter().map(|b| format!("{b:02x}")).collect::<String>().into_bytes(),
                "H" => sha256(&[&cat(a)]).to_vec(),
                "MAC" => {
                    let k: [u8; 32] = eval(&a[0]).try_into().expect("a 32-octet key");
                    Provider.mac(&k, &cat(&a[1..])).to_vec()
                }
                "KDF" => {
                    let k: [u8; 32] = eval(&a[0]).try_into().expect("a 32-octet key");
                    crypto::kdf(&k, &eval(&a[1]), &cat(&a[2..])).to_vec()
                }
                // A KEM secret key is a real ML-KEM-768 decapsulation key
                // (see load_symbols); any other key's public half is a hash.
                "PK" => {
                    let sk = eval(&a[0]);
                    if sk.len() == crypto::KEM_SK_LEN {
                        crypto::kem_pk_of(&sk)
                    } else {
                        sha256(&[b"pqtftp-trace-pk", &sk]).to_vec()
                    }
                }
                "KEM_CT" => crypto::kem_encaps(&eval(&a[0]), &eval(&a[1]).try_into().unwrap()).0.to_vec(),
                "KEM_SS" => crypto::kem_encaps(&eval(&a[0]), &eval(&a[1]).try_into().unwrap()).1.to_vec(),
                "KEM_DEC" => crypto::kem_decaps(&eval(&a[0]), &eval(&a[1])).to_vec(),
                x => panic!("term {x} is not supported by this runner"),
            }
        }
    }
}

fn load_symbols(t: &Value) {
    SYMS.with(|s| s.borrow_mut().clear());
    let Some(defs) = t.get("symbols").and_then(|v| v.as_object()) else { return };
    // Definitions may refer to each other in any order: resolve fresh ones
    // first, then terms until none is left.
    let mut pending: Vec<(String, Value)> = defs.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    for (k, v) in &pending {
        if let Some(desc) = v.get("fresh") {
            let _ = desc;
            let len = v["len"].as_u64().unwrap() as usize;
            // A fresh KEM secret key must be a real one: derive a key pair
            // from the symbol's seed.
            let val = if len == crypto::KEM_SK_LEN {
                crypto::kem_keypair(fresh(k, 64).try_into().unwrap()).0
            } else {
                fresh(k, len)
            };
            SYMS.with(|s| s.borrow_mut().insert(k.clone(), val));
        }
    }
    pending.retain(|(_, v)| v.get("term").is_some());
    // A term whose symbols are not yet defined panics; catch it quietly and
    // try again in the next round.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    while !pending.is_empty() {
        let before = pending.len();
        pending.retain(|(k, v)| {
            let term = parse_term(v["term"].as_str().unwrap());
            let ready = std::panic::catch_unwind(|| eval(&term));
            match ready {
                Ok(val) => {
                    SYMS.with(|s| s.borrow_mut().insert(k.clone(), val));
                    false
                }
                Err(_) => true,
            }
        });
        if pending.len() == before {
            std::panic::set_hook(hook);
            panic!("unresolvable symbols: {:?}", pending.iter().map(|p| &p.0).collect::<Vec<_>>());
        }
    }
    std::panic::set_hook(hook);
}

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../../pq-tftp/traces/corpus")
}

// ---------------------------------------------------------------------------
// JSON to core values
// ---------------------------------------------------------------------------

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// An input octet string.  `{"len": n}` is n octets whose content the trace
/// does not constrain.
fn bytes_in(v: &Value) -> Vec<u8> {
    match v {
        Value::String(s) if s.starts_with("hex:") => hex_decode(&s[4..]),
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Object(o) if o.contains_key("sym") => sym(o["sym"].as_str().unwrap()),
        Value::Object(o) if o.contains_key("len") => {
            let n = o["len"].as_u64().unwrap() as usize;
            (0..n).map(|i| (i % 251) as u8 + 1).collect()
        }
        _ => panic!("unsupported octet string {v}"),
    }
}

/// Whether actual octets match an expected octet string.
fn bytes_match(v: &Value, actual: &[u8]) -> bool {
    match v {
        Value::Object(o) if o.contains_key("len") && !o.contains_key("sym") => {
            o["len"].as_u64().unwrap() as usize == actual.len()
        }
        _ => bytes_in(v) == actual,
    }
}

fn int(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not an integer: {v}"))
}

fn get_u64(o: &Value, k: &str) -> u64 {
    o.get(k).map(int).unwrap_or(0)
}

fn flag(o: &Value, k: &str) -> bool {
    get_u64(o, k) != 0
}

fn endpoint(s: &str, names: &BTreeMap<String, Endpoint>) -> Endpoint {
    if let Some(e) = names.get(s) {
        return *e;
    }
    let (a, p) = s.rsplit_once(':').unwrap();
    let mut addr = [0u8; 16];
    for (i, part) in a.split('.').enumerate() {
        addr[i] = part.parse().unwrap();
    }
    Endpoint { addr, addr_len: 4, port: p.parse().unwrap() }
}

fn options_in(v: &Value) -> Vec<Opt> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|p| Opt { name: bytes_in(&p[0]), value: bytes_in(&p[1]) })
                .collect()
        })
        .unwrap_or_default()
}

fn packet_in(v: &Value) -> Packet {
    let op = v["op"].as_str().unwrap();
    match op {
        "RRQ" | "WRQ" => Packet::Req {
            wrq: op == "WRQ",
            filename: bytes_in(&v["filename"]),
            mode: bytes_in(&v["mode"]),
            options: options_in(&v["options"]),
        },
        "DATA" => Packet::Data { block: int(&v["block"]) as u16, payload: bytes_in(&v["payload"]) },
        "ACK" => Packet::Ack { block: int(&v["block"]) as u16 },
        "ERROR" => Packet::Error {
            code: int(&v["code"]) as u16,
            msg: v.get("message").map(bytes_in).unwrap_or_default(),
        },
        "OACK" => Packet::Oack { options: options_in(&v["options"]) },
        "KEMINIT" => Packet::KemInit {
            version: int(&v["version"]) as u8,
            suite: int(&v["suite"]) as u8,
            nonce: bytes_in(&v["nonce"]),
            ct: bytes_in(&v["ct"]),
        },
        "KEMREPLY" => Packet::KemReply {
            version: int(&v["version"]) as u8,
            suite: int(&v["suite"]) as u8,
            sid: bytes_in(&v["sid"]),
            confirm: bytes_in(&v["confirm"]),
        },
        "ADATA" => Packet::AData {
            block: int(&v["block"]) as u16,
            payload: bytes_in(&v["payload"]),
            tag: bytes_in(&v["tag"]),
        },
        "AACK" => Packet::AAck { block: int(&v["block"]) as u16, tag: bytes_in(&v["tag"]) },
        _ => panic!("unknown op {op}"),
    }
}

fn options_match(v: &Value, actual: &[Opt]) -> bool {
    let exp = v.as_array().unwrap();
    exp.len() == actual.len()
        && exp
            .iter()
            .zip(actual)
            .all(|(e, a)| bytes_match(&e[0], &a.name) && bytes_match(&e[1], &a.value))
}

/// Each field the expected packet names must match (omitted fields are
/// unconstrained).
fn packet_match(v: &Value, p: &Packet) -> bool {
    let op = v["op"].as_str().unwrap();
    let f = |k: &str| v.get(k);
    let num = |k: &str, x: u64| f(k).map_or(true, |e| int(e) == x);
    let oct = |k: &str, x: &[u8]| f(k).map_or(true, |e| bytes_match(e, x));
    let opts = |x: &[Opt]| f("options").map_or(true, |e| options_match(e, x));
    match (op, p) {
        ("RRQ", Packet::Req { wrq: false, filename, mode, options })
        | ("WRQ", Packet::Req { wrq: true, filename, mode, options }) => {
            oct("filename", filename) && oct("mode", mode) && opts(options)
        }
        ("DATA", Packet::Data { block, payload }) => {
            num("block", *block as u64) && oct("payload", payload)
        }
        ("ACK", Packet::Ack { block }) => num("block", *block as u64),
        ("ERROR", Packet::Error { code, msg }) => num("code", *code as u64) && oct("message", msg),
        ("OACK", Packet::Oack { options }) => opts(options),
        ("KEMINIT", Packet::KemInit { version, suite, nonce, ct }) => {
            num("version", *version as u64)
                && num("suite", *suite as u64)
                && oct("nonce", nonce)
                && oct("ct", ct)
        }
        ("KEMREPLY", Packet::KemReply { version, suite, sid, confirm }) => {
            num("version", *version as u64)
                && num("suite", *suite as u64)
                && oct("sid", sid)
                && oct("confirm", confirm)
        }
        ("ADATA", Packet::AData { block, payload, tag }) => {
            num("block", *block as u64) && oct("payload", payload) && oct("tag", tag)
        }
        ("AACK", Packet::AAck { block, tag }) => num("block", *block as u64) && oct("tag", tag),
        _ => false,
    }
}

fn features(v: Option<&Value>) -> u32 {
    let mut f = 0;
    for name in v.and_then(|x| x.as_array()).into_iter().flatten() {
        f |= match name.as_str().unwrap() {
            "BLKSIZE" => F_BLKSIZE,
            "TSIZE" => F_TSIZE,
            "TIMEOUT" => F_TIMEOUT,
            "PQ" => F_PQ,
            "PQ_REQUIRED" => F_PQ_REQUIRED,
            "WRITE" => F_WRITE,
            "UPDATE_AGENT" => F_UPDATE_AGENT,
            "REFUSE_WHEN_FULL" => F_REFUSE_WHEN_FULL,
            x => panic!("unknown feature {x}"),
        };
    }
    f
}

fn build_in(v: Option<&Value>) -> Build {
    let null = Value::Null;
    let v = v.unwrap_or(&null);
    Build {
        features: features(v.get("features")),
        blksize_max: get_u64(v, "blksize_max") as u16,
        max_options: get_u64(v, "max_options") as u16,
        tsize_max: get_u64(v, "tsize_max") as u32,
        timeout_min_s: get_u64(v, "timeout_min_s") as u8,
        timeout_max_s: get_u64(v, "timeout_max_s") as u8,
        retransmit_max: get_u64(v, "retransmit_max") as u8,
        auth_failure_max: get_u64(v, "auth_failure_max") as u8,
        session_table_max: get_u64(v, "session_table_max") as u16,
    }
}

fn config_in(v: &Value) -> Config {
    Config {
        role: match v["role"].as_str().unwrap() {
            "INITIATOR" => Role::Initiator,
            _ => Role::Responder,
        },
        direction: match v["direction"].as_str().unwrap() {
            "READ" => Direction::Read,
            _ => Direction::Write,
        },
        pq_required: flag(v, "pq_required"),
        retransmit_max: get_u64(v, "retransmit_max") as u8,
        blksize_max: get_u64(v, "blksize_max") as u16,
        tsize_max: get_u64(v, "tsize_max") as u32,
        rto_initial_ms: get_u64(v, "rto_initial_ms") as u32,
        rto_min_ms: get_u64(v, "rto_min_ms") as u32,
        rto_max_ms: get_u64(v, "rto_max_ms") as u32,
        dally_ms: get_u64(v, "dally_ms") as u32,
    }
}

fn facts_in(v: &Value) -> Facts {
    Facts {
        file_exists: flag(v, "file_exists"),
        file_permitted: flag(v, "file_permitted"),
        resource_protected: flag(v, "resource_protected"),
        session_valid: flag(v, "session_valid"),
        file_size: get_u64(v, "file_size") as u32,
        space_available: get_u64(v, "space_available") as u32,
    }
}

fn agreed_match(v: &Value, a: &Agreed) -> bool {
    let num = |k: &str, x: u64| v.get(k).map_or(true, |e| int(e) == x);
    let mut ok = num("blksize", a.blksize as u64)
        && num("timeout_s", a.timeout_s as u64)
        && num("tsize_known", a.tsize_known as u64)
        && num("tsize", a.tsize as u64)
        && num("pq", a.pq as u64);
    if let Some(acc) = v.get("accepted") {
        let mut want: Vec<&str> = acc.as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
        want.sort();
        let mut have = vec![];
        if a.accepted & ACC_BLKSIZE != 0 {
            have.push("blksize");
        }
        if a.accepted & ACC_PQ != 0 {
            have.push("pq");
        }
        if a.accepted & ACC_TIMEOUT != 0 {
            have.push("timeout");
        }
        if a.accepted & ACC_TSIZE != 0 {
            have.push("tsize");
        }
        have.sort();
        ok &= want == have;
    }
    if let Some(s) = v.get("session_id") {
        ok &= bytes_match(s, &a.session_id);
    }
    if let Some(s) = v.get("xfer_nonce") {
        ok &= bytes_match(s, &a.xfer_nonce);
    }
    ok
}

fn agreed_in(v: &Value) -> Agreed {
    let mut accepted = 0u8;
    for n in v.get("accepted").and_then(|x| x.as_array()).into_iter().flatten() {
        accepted |= match n.as_str().unwrap() {
            "blksize" => ACC_BLKSIZE,
            "timeout" => ACC_TIMEOUT,
            "tsize" => ACC_TSIZE,
            "pq" => ACC_PQ,
            x => panic!("unknown accepted option {x}"),
        };
    }
    let fixed = |k: &str, n: usize| -> Vec<u8> { v.get(k).map(bytes_in).unwrap_or_else(|| vec![0; n]) };
    Agreed {
        blksize: get_u64(v, "blksize") as u16,
        timeout_s: get_u64(v, "timeout_s") as u8,
        tsize_known: flag(v, "tsize_known"),
        tsize: get_u64(v, "tsize") as u32,
        pq: flag(v, "pq"),
        accepted,
        session_id: fixed("session_id", 8).try_into().unwrap(),
        xfer_nonce: fixed("xfer_nonce", 16).try_into().unwrap(),
    }
}

fn keys_match(out: &Value, kd: &[u8; 32], ka: &[u8; 32]) -> bool {
    out.get("data_key").map_or(true, |x| bytes_match(x, kd)) && out.get("ack_key").map_or(true, |x| bytes_match(x, ka))
}

fn hs_action_match(v: &Value, a: &HsAction, names: &BTreeMap<String, Endpoint>) -> bool {
    let kind = v["action"].as_str().unwrap();
    match (kind, a) {
        ("SEND", HsAction::Send { dest, packet }) => {
            v.get("dest").map_or(true, |e| {
                let w = endpoint(e.as_str().unwrap(), names);
                w.addr == dest.addr && w.port == dest.port
            }) && v.get("packet").map_or(true, |p| packet_match(p, packet))
        }
        ("SET_TIMER", HsAction::SetTimer { ms, generation }) => {
            v.get("ms").map_or(true, |x| int(x) == *ms as u64)
                && v.get("generation").map_or(true, |x| int(x) == *generation as u64)
        }
        ("CANCEL_TIMER", HsAction::CancelTimer) => true,
        ("ESTABLISHED", HsAction::Established { sid }) => v.get("session_id").map_or(true, |x| bytes_match(x, sid)),
        ("FAILED", HsAction::Failed { outcome, error_code }) => {
            v.get("outcome").map_or(true, |x| x.as_str().unwrap() == outcome_name(*outcome))
                && v.get("error_code").map_or(true, |x| int(x) == *error_code as u64)
        }
        _ => false,
    }
}

/// `hs_initiator`: the device's handshake machine.
fn hs_initiator_step(step: &Value, setup: &Value, names: &BTreeMap<String, Endpoint>, m: &mut Option<Initiator>) -> StepResult {
    let input = &step["in"];
    if input.get("op").and_then(|o| o.as_str()) == Some("keys") {
        let r = m.as_ref().ok_or("no machine")?.transfer_keys(&Provider, &packet_in(&input["request"]), &agreed_in(&input["agreed"]));
        return match r {
            Err(_) => status_ok(step, "E_STATE").and_then(|_| empty_ok(step)),
            Ok((kd, ka)) => {
                status_ok(step, "OK")?;
                if keys_match(&step["out"], &kd, &ka) { Ok(()) } else { Err("keys differ".into()) }
            }
        };
    }
    let c = &setup["config"];
    let r: Result<Vec<HsAction>, &str> = match input["event"].as_str().unwrap() {
        "START" => {
            let cfg = HsConfig {
                retransmit_max: get_u64(c, "retransmit_max") as u8,
                auth_failure_max: get_u64(c, "auth_failure_max") as u8,
                rto_initial_ms: get_u64(c, "rto_initial_ms") as u32,
                rto_max_ms: get_u64(c, "rto_max_ms") as u32,
            };
            let pk = bytes_in(&setup["anchors"]["server_kem_pk"]);
            let server = endpoint(input["server"].as_str().unwrap(), names);
            let e: [u8; 32] = bytes_in(&input["kem_entropy"]).try_into().unwrap();
            let n: [u8; 32] = bytes_in(&input["nonce"]).try_into().unwrap();
            match Initiator::start(&Provider, cfg, &pk, server, &e, &n) {
                Ok((mm, a)) => {
                    *m = Some(mm);
                    Ok(a)
                }
                Err(_) => Err("E_INVALID_ARGUMENT"),
            }
        }
        ev => {
            let mm = m.as_mut().ok_or("no machine")?;
            let e = match ev {
                "PACKET" => HsEvent::Packet {
                    source: endpoint(input["source"].as_str().unwrap(), names),
                    packet: packet_in(&input["packet"]),
                },
                "MALFORMED" => HsEvent::Malformed { source: endpoint(input["source"].as_str().unwrap(), names) },
                "TIMER" => HsEvent::Timer { generation: int(&input["generation"]) as u32 },
                "CANCEL" => HsEvent::Cancel,
                x => panic!("unknown handshake event {x}"),
            };
            mm.step(&Provider, e).map_err(|_| "E_STATE")
        }
    };
    match r {
        Err(st) => status_ok(step, st).and_then(|_| empty_ok(step)),
        Ok(acts) => {
            status_ok(step, "OK")?;
            let exp = step["out"].as_array().unwrap();
            if exp.len() == acts.len() && exp.iter().zip(&acts).all(|(e, a)| hs_action_match(e, a, names)) {
                Ok(())
            } else {
                Err(format!("got {acts:?}"))
            }
        }
    }
}

/// `hs_responder`: the server's session table.
fn hs_responder_step(step: &Value, names: &BTreeMap<String, Endpoint>, t: &mut Responder) -> StepResult {
    let input = &step["in"];
    let out = &step["out"];
    let now = int(&input["now_ms"]) as u32;
    let sid_in = || -> [u8; 8] { bytes_in(&input["sid"]).try_into().unwrap() };
    match input["op"].as_str().unwrap() {
        "handle" => {
            let source = endpoint(input["source"].as_str().unwrap(), names);
            match t.handle(&Provider, now, source, &packet_in(&input["packet"])) {
                Err(_) => status_ok(step, "E_STATE").and_then(|_| empty_ok(step)),
                Ok(None) => {
                    status_ok(step, "OK")?;
                    if out.get("refused") == Some(&Value::Bool(true)) { Ok(()) } else { Err("refused".into()) }
                }
                Ok(Some(HsAction::Send { dest, packet })) => {
                    status_ok(step, "OK")?;
                    let dest_ok = out.get("dest").map_or(false, |e| {
                        let w = endpoint(e.as_str().unwrap(), names);
                        w.addr == dest.addr && w.port == dest.port
                    });
                    if dest_ok && out.get("packet").map_or(false, |p| packet_match(p, &packet)) {
                        Ok(())
                    } else {
                        Err(format!("replied {packet:?}"))
                    }
                }
                Ok(Some(other)) => Err(format!("unexpected {other:?}")),
            }
        }
        "lookup" => match t.lookup(now, &sid_in()) {
            Err(_) => status_ok(step, "E_STATE"),
            Ok(live) => {
                if out.get("live").map_or(true, |x| int(x) == live as u64) { Ok(()) } else { Err(format!("live {live}")) }
            }
        },
        "expire" => match t.expire(now) {
            Err(_) => status_ok(step, "E_STATE"),
            Ok(n) => {
                if out.get("wiped").map_or(true, |x| int(x) == n as u64) { Ok(()) } else { Err(format!("wiped {n}")) }
            }
        },
        "keys" => match t.transfer_keys(&Provider, now, &sid_in(), &packet_in(&input["request"]), &agreed_in(&input["agreed"])) {
            Err(_) => status_ok(step, "E_INVALID_ARGUMENT").and_then(|_| empty_ok(step)),
            Ok((kd, ka)) => {
                status_ok(step, "OK")?;
                if keys_match(out, &kd, &ka) { Ok(()) } else { Err("keys differ".into()) }
            }
        },
        x => panic!("unknown responder op {x}"),
    }
}

fn status_name(s: Status) -> &'static str {
    match s {
        Status::InvalidArgument => "E_INVALID_ARGUMENT",
        Status::State => "E_STATE",
    }
}

fn outcome_name(o: Outcome) -> &'static str {
    match o {
        Outcome::Completed => "COMPLETED",
        Outcome::Aborted => "ABORTED",
        Outcome::Abandoned => "ABANDONED",
    }
}

fn action_match(v: &Value, a: &Action, names: &BTreeMap<String, Endpoint>) -> bool {
    let kind = v["action"].as_str().unwrap();
    let dest_ok = |d: &Endpoint| {
        v.get("dest").map_or(true, |e| {
            let w = endpoint(e.as_str().unwrap(), names);
            w.addr == d.addr && w.addr_len == d.addr_len && w.port == d.port
        })
    };
    match (kind, a) {
        ("SEND", Action::Send { dest, packet }) => {
            dest_ok(dest) && v.get("packet").map_or(true, |p| packet_match(p, packet))
        }
        ("SET_TIMER", Action::SetTimer { ms, generation }) => {
            v.get("ms").map_or(true, |x| int(x) == *ms as u64)
                && v.get("generation").map_or(true, |x| int(x) == *generation as u64)
        }
        ("CANCEL_TIMER", Action::CancelTimer) => true,
        ("BIND_PEER", Action::BindPeer { dest }) => dest_ok(dest),
        ("NEGOTIATED", Action::Negotiated { agreed }) => {
            v.get("agreed").map_or(true, |x| agreed_match(x, agreed))
        }
        ("REQUEST_DATA", Action::RequestData { block }) => {
            v.get("block").map_or(true, |x| int(x) == *block as u64)
        }
        ("DELIVER", Action::Deliver { block, data }) => {
            v.get("block").map_or(true, |x| int(x) == *block as u64)
                && v.get("data").map_or(true, |x| bytes_match(x, data))
        }
        ("DONE", Action::Done { outcome, error_code }) => {
            v.get("outcome").map_or(true, |x| x.as_str().unwrap() == outcome_name(*outcome))
                && v.get("error_code").map_or(true, |x| int(x) == *error_code as u64)
        }
        _ => false,
    }
}

fn actions_match(v: &Value, acts: &[Action], names: &BTreeMap<String, Endpoint>) -> bool {
    let exp = v.as_array().unwrap();
    exp.len() == acts.len() && exp.iter().zip(acts).all(|(e, a)| action_match(e, a, names))
}

fn describe(acts: &[Action]) -> String {
    acts.iter()
        .map(|a| match a {
            Action::Send { dest, packet } => format!("SEND({}:{:?})", dest.port, short(packet)),
            Action::SetTimer { ms, generation } => format!("SET_TIMER({ms},g{generation})"),
            Action::CancelTimer => "CANCEL_TIMER".into(),
            Action::BindPeer { dest } => format!("BIND_PEER({})", dest.port),
            Action::Negotiated { agreed } => format!("NEGOTIATED(blk {}, acc {})", agreed.blksize, agreed.accepted),
            Action::RequestData { block } => format!("REQUEST_DATA({block})"),
            Action::Deliver { block, data } => format!("DELIVER({block}, {} octets)", data.len()),
            Action::Done { outcome, error_code } => format!("DONE({}, {error_code})", outcome_name(*outcome)),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn short(p: &Packet) -> String {
    match p {
        Packet::Data { block, payload } => format!("DATA {block} [{}]", payload.len()),
        Packet::Ack { block } => format!("ACK {block}"),
        Packet::Error { code, .. } => format!("ERROR {code}"),
        Packet::Oack { options } => format!("OACK {}", options.len()),
        Packet::Req { wrq, .. } => (if *wrq { "WRQ" } else { "RRQ" }).into(),
        _ => "PQ".into(),
    }
}

// ---------------------------------------------------------------------------
// Subjects
// ---------------------------------------------------------------------------

/// The result of one step: whether it matched, and a note on why not.
type StepResult = Result<(), String>;

fn status_ok(step: &Value, got: &str) -> StepResult {
    let want = step.get("status").and_then(|s| s.as_str()).unwrap_or("OK");
    if want == got {
        Ok(())
    } else {
        Err(format!("status {got}, trace says {want}"))
    }
}

struct EndpointRun {
    names: BTreeMap<String, Endpoint>,
    cfg: Config,
    build: Build,
    m: Option<Machine>,
    /// For `pq_endpoint`: F1 composed with F4, and F4's keys and limit.
    pq: Option<PqRun>,
}

struct PqRun {
    keys: SetupKeys,
    auth_failure_max: u8,
    e: Option<PqEndpoint>,
}

#[derive(Clone, Copy)]
struct SetupKeys {
    data: [u8; 32],
    ack: [u8; 32],
}

impl KeySource for SetupKeys {
    fn transfer_keys(&self, _agreed: &Agreed) -> ([u8; 32], [u8; 32]) {
        (self.data, self.ack)
    }
}

fn setup_keys(setup: &Value) -> SetupKeys {
    let k = &setup["keys"];
    SetupKeys {
        data: bytes_in(&k["data_key"]).try_into().unwrap(),
        ack: bytes_in(&k["ack_key"]).try_into().unwrap(),
    }
}

impl EndpointRun {
    fn step(&mut self, step: &Value) -> StepResult {
        if self.pq.is_some() {
            return self.pq_step(step);
        }
        let input = &step["in"];
        let now = int(&input["now_ms"]) as u32;
        let ev_name = input["event"].as_str().unwrap();
        let result: Result<Vec<Action>, Status> = match ev_name {
            "START" => {
                let server = endpoint(input["server"].as_str().unwrap(), &self.names);
                match Machine::start_initiator(self.cfg, &self.build, server, packet_in(&input["request"]), now) {
                    Ok((m, a)) => {
                        self.m = Some(m);
                        Ok(a)
                    }
                    Err(e) => Err(e),
                }
            }
            "REQUEST" => {
                let source = endpoint(input["source"].as_str().unwrap(), &self.names);
                let req = packet_in(&input["packet"]);
                match request_decide(&req, &self.build, &facts_in(&input["facts"])) {
                    Err(()) => Err(Status::InvalidArgument),
                    Ok(Decision::Refuse { code }) => Ok(vec![Action::Send {
                        dest: source,
                        packet: Packet::Error { code, msg: vec![] },
                    }]),
                    Ok(Decision::Proceed { send_oack, agreed }) => {
                        match Machine::start_responder(self.cfg, source, agreed, send_oack, now) {
                            Ok((m, a)) => {
                                self.m = Some(m);
                                Ok(a)
                            }
                            Err(e) => Err(e),
                        }
                    }
                }
            }
            _ => {
                let m = self.m.as_mut().ok_or("no machine")?;
                let ev = match ev_name {
                    "PACKET" | "MALFORMED" => {
                        let source = endpoint(input["source"].as_str().unwrap(), &self.names);
                        match m.tid_check(&source) {
                            Err(e) => return status_ok(step, status_name(e)).and_then(|_| empty_ok(step)),
                            Ok(TidClass::Foreign(a)) => {
                                return compare(step, &Ok(vec![a]), &self.names);
                            }
                            Ok(_) => {}
                        }
                        if ev_name == "PACKET" {
                            Event::Packet { source, packet: packet_in(&input["packet"]) }
                        } else {
                            Event::Malformed { source, error: DecErr::Empty }
                        }
                    }
                    "TIMER" => Event::Timer { generation: int(&input["generation"]) as u32 },
                    "DATA_READY" => Event::DataReady {
                        block: int(&input["block"]) as u16,
                        data: bytes_in(&input["data"]),
                    },
                    "SOURCE_ERROR" => Event::SourceError { code: int(&input["error_code"]) as u16 },
                    "SINK_ERROR" => Event::SinkError { code: int(&input["error_code"]) as u16 },
                    "CANCEL" => Event::Cancel { code: int(&input["error_code"]) as u16 },
                    x => panic!("unknown event {x}"),
                };
                m.step(ev, now)
            }
        };
        compare(step, &result, &self.names)
    }
}

impl EndpointRun {
    /// `pq_endpoint`: as `endpoint`, with F4 between F1 and the network.
    fn pq_step(&mut self, step: &Value) -> StepResult {
        let input = &step["in"];
        let now = int(&input["now_ms"]) as u32;
        let ev_name = input["event"].as_str().unwrap();
        let pq = self.pq.as_mut().unwrap();
        let (keys, afm) = (pq.keys, pq.auth_failure_max);
        let result: Result<Vec<Action>, Status> = match ev_name {
            "START" => {
                let server = endpoint(input["server"].as_str().unwrap(), &self.names);
                match PqEndpoint::start_initiator(self.cfg, &self.build, server, packet_in(&input["request"]), now, afm) {
                    Ok((e, a)) => {
                        pq.e = Some(e);
                        Ok(a)
                    }
                    Err(e) => Err(e),
                }
            }
            "REQUEST" => {
                let source = endpoint(input["source"].as_str().unwrap(), &self.names);
                let req = packet_in(&input["packet"]);
                match request_decide(&req, &self.build, &facts_in(&input["facts"])) {
                    Err(()) => Err(Status::InvalidArgument),
                    Ok(Decision::Refuse { code }) => Ok(vec![Action::Send {
                        dest: source,
                        packet: Packet::Error { code, msg: vec![] },
                    }]),
                    Ok(Decision::Proceed { send_oack, agreed }) => {
                        match PqEndpoint::start_responder(&Provider, &keys, self.cfg, source, agreed, send_oack, now, afm) {
                            Ok((e, a)) => {
                                pq.e = Some(e);
                                Ok(a)
                            }
                            Err(e) => Err(e),
                        }
                    }
                }
            }
            _ => {
                let e = pq.e.as_mut().ok_or("no endpoint")?;
                let ev = match ev_name {
                    "PACKET" | "MALFORMED" => {
                        let source = endpoint(input["source"].as_str().unwrap(), &self.names);
                        match e.m.tid_check(&source) {
                            Err(err) => return status_ok(step, status_name(err)).and_then(|_| empty_ok(step)),
                            Ok(TidClass::Foreign(a)) => return compare(step, &Ok(vec![a]), &self.names),
                            Ok(_) => {}
                        }
                        if ev_name == "PACKET" {
                            Event::Packet { source, packet: packet_in(&input["packet"]) }
                        } else {
                            Event::Malformed { source, error: DecErr::Empty }
                        }
                    }
                    "TIMER" => Event::Timer { generation: int(&input["generation"]) as u32 },
                    "DATA_READY" => Event::DataReady {
                        block: int(&input["block"]) as u16,
                        data: bytes_in(&input["data"]),
                    },
                    "SOURCE_ERROR" => Event::SourceError { code: int(&input["error_code"]) as u16 },
                    "SINK_ERROR" => Event::SinkError { code: int(&input["error_code"]) as u16 },
                    "CANCEL" => Event::Cancel { code: int(&input["error_code"]) as u16 },
                    x => panic!("unknown event {x}"),
                };
                e.step(&Provider, &keys, ev, now)
            }
        };
        compare(step, &result, &self.names)
    }
}

/// `integrity`: F4 on its own.
fn integrity_step(step: &Value, g: &mut Option<Integ>) -> StepResult {
    let input = &step["in"];
    let out = &step["out"];
    let gi = g.as_mut().unwrap();
    match input["op"].as_str().unwrap() {
        "wrap" => match gi.wrap(&Provider, &packet_in(&input["packet"])) {
            Err(_) => status_ok(step, "E_STATE").and_then(|_| empty_ok(step)),
            Ok(w) => {
                status_ok(step, "OK")?;
                if out.get("packet").map_or(true, |p| packet_match(p, &w)) {
                    Ok(())
                } else {
                    Err(format!("wrapped as {w:?}"))
                }
            }
        },
        op @ ("unwrap" | "malformed") => {
            let r = if op == "unwrap" { gi.unwrap(&Provider, &packet_in(&input["packet"])) } else { gi.note_malformed() };
            match r {
                Err(_) => status_ok(step, "E_STATE").and_then(|_| empty_ok(step)),
                Ok(v) => {
                    status_ok(step, "OK")?;
                    let (name, plain) = match &v {
                        Verdict::Pass(p) => ("PASS", Some(p)),
                        Verdict::Drop => ("DROP", None),
                        Verdict::Abort => ("ABORT", None),
                    };
                    let want = out["verdict"].as_str().unwrap();
                    let packet_ok = match (out.get("packet"), plain) {
                        (Some(pv), Some(p)) => packet_match(pv, p),
                        (Some(_), None) => false,
                        _ => true,
                    };
                    if want == name && packet_ok {
                        Ok(())
                    } else {
                        Err(format!("verdict {name}"))
                    }
                }
            }
        }
        x => panic!("unknown integrity op {x}"),
    }
}

fn empty_ok(step: &Value) -> StepResult {
    match step.get("out") {
        Some(Value::Array(a)) if a.is_empty() => Ok(()),
        Some(Value::Object(o)) if o.is_empty() => Ok(()),
        None => Ok(()),
        _ => Err("call refused, but the trace expects output".into()),
    }
}

fn compare(step: &Value, r: &Result<Vec<Action>, Status>, names: &BTreeMap<String, Endpoint>) -> StepResult {
    match r {
        Err(e) => status_ok(step, status_name(*e)).and_then(|_| empty_ok(step)),
        Ok(acts) => {
            status_ok(step, "OK")?;
            if actions_match(&step["out"], acts, names) {
                Ok(())
            } else {
                Err(format!("got [{}]", describe(acts)))
            }
        }
    }
}

fn dec_err_name(e: DecErr) -> &'static str {
    match e {
        DecErr::Empty => "EMPTY",
        DecErr::ShortHeader => "SHORT_HEADER",
        DecErr::UnknownOpcode => "UNKNOWN_OPCODE",
        DecErr::RequestTooLong => "REQUEST_TOO_LONG",
        DecErr::UnterminatedFilename => "UNTERMINATED_FILENAME",
        DecErr::EmptyFilename => "EMPTY_FILENAME",
        DecErr::UnterminatedMode => "UNTERMINATED_MODE",
        DecErr::IncompleteOption => "INCOMPLETE_OPTION",
        DecErr::EmptyOptionName => "EMPTY_OPTION_NAME",
        DecErr::DuplicateOption => "DUPLICATE_OPTION",
        DecErr::TooManyOptions => "TOO_MANY_OPTIONS",
        DecErr::PayloadTooLong => "PAYLOAD_TOO_LONG",
        DecErr::BadLength => "BAD_LENGTH",
        DecErr::UnterminatedMessage => "UNTERMINATED_MESSAGE",
        DecErr::TrailingBytes => "TRAILING_BYTES",
        DecErr::BadHsVersion => "BAD_HS_VERSION",
        DecErr::EmptyOack => "EMPTY_OACK",
    }
}

fn decode_step(step: &Value) -> StepResult {
    let input = &step["in"];
    let dg = bytes_in(&input["datagram"]);
    let l = &input["limits"];
    let lim = Limits {
        max_payload: get_u64(l, "max_payload") as u16,
        max_options: get_u64(l, "max_options") as u16,
        pq_enabled: flag(l, "pq_enabled"),
    };
    let out = &step["out"];
    let r: Result<Pkt, DecErr> = codec::decode(&dg, lim);
    let got = match &r {
        Ok(_) => "OK",
        Err(e) => dec_err_name(*e),
    };
    let want = out["error"].as_str().unwrap();
    if got != want {
        return Err(format!("decoded as {got}"));
    }
    if let (Ok(p), Some(pv)) = (&r, out.get("packet")) {
        let owned = codec::to_owned(p, &dg);
        if !packet_match(pv, &owned) {
            return Err(format!("decoded packet differs: {owned:?}"));
        }
    }
    Ok(())
}

fn encode_step(step: &Value) -> StepResult {
    let p = packet_in(&step["in"]["packet"]);
    match codec::encode(&p) {
        None => status_ok(step, "E_INVALID_ARGUMENT").and_then(|_| empty_ok(step)),
        Some(dg) => {
            status_ok(step, "OK")?;
            let want = step["out"]["datagram"].as_str().unwrap();
            let got = format!("hex:{}", hex_encode(&dg));
            if got == want {
                Ok(())
            } else {
                Err(format!("encoded {got}"))
            }
        }
    }
}

fn request_decide_step(step: &Value, build: &Build) -> StepResult {
    let input = &step["in"];
    let out = &step["out"];
    match request_decide(&packet_in(&input["packet"]), build, &facts_in(&input["facts"])) {
        Err(()) => status_ok(step, "E_INVALID_ARGUMENT").and_then(|_| empty_ok(step)),
        Ok(d) => {
            status_ok(step, "OK")?;
            let verdict = out.get("verdict").and_then(|v| v.as_str());
            let ok = match d {
                Decision::Refuse { code } => {
                    verdict.map_or(true, |v| v == "REFUSE")
                        && out.get("error_code").map_or(true, |c| int(c) == code as u64)
                        && out.get("send_oack").map_or(true, |s| int(s) == 0)
                }
                Decision::Proceed { send_oack, agreed } => {
                    verdict.map_or(true, |v| v == "PROCEED")
                        && out.get("send_oack").map_or(true, |s| int(s) == send_oack as u64)
                        && out.get("agreed").map_or(true, |a| agreed_match(a, &agreed))
                        && out.get("error_code").map_or(true, |c| int(c) == 0)
                }
            };
            if ok {
                Ok(())
            } else {
                Err(format!("decided {d:?}"))
            }
        }
    }
}

fn oack_check_step(step: &Value, cfg: &Config) -> StepResult {
    let input = &step["in"];
    let out = &step["out"];
    let r = oack_check(&packet_in(&input["request"]), &packet_in(&input["oack"]), cfg);
    status_ok(step, "OK")?;
    let verdict = out.get("verdict").and_then(|v| v.as_str());
    let ok = match &r {
        None => verdict.map_or(true, |v| v == "REJECT") && out.get("agreed").is_none(),
        Some(a) => {
            verdict.map_or(true, |v| v == "ACCEPT")
                && out.get("agreed").map_or(true, |x| agreed_match(x, a))
        }
    };
    if ok {
        Ok(())
    } else {
        Err(format!("checked {r:?}"))
    }
}

/// Run one trace; true when it passes (accept: every step matches; reject:
/// some step does not).
fn run_trace(t: &Value) -> (bool, String) {
    let subject = t["subject"].as_str().unwrap();
    load_symbols(t);
    let mut names = BTreeMap::new();
    if let Some(eps) = t.get("endpoints").and_then(|e| e.as_object()) {
        for (k, v) in eps {
            let e = endpoint(v.as_str().unwrap(), &BTreeMap::new());
            names.insert(k.clone(), e);
        }
    }
    let setup = t.get("setup").cloned().unwrap_or(Value::Null);
    let mut run = EndpointRun {
        names: names.clone(),
        cfg: setup.get("config").filter(|_| matches!(subject, "endpoint" | "pq_endpoint" | "oack_check")).map(config_in).unwrap_or(Config {
            role: Role::Initiator,
            direction: Direction::Read,
            pq_required: false,
            retransmit_max: 0,
            blksize_max: 0,
            tsize_max: 0,
            rto_initial_ms: 0,
            rto_min_ms: 0,
            rto_max_ms: 0,
            dally_ms: 0,
        }),
        build: build_in(setup.get("build")),
        m: None,
        pq: (subject == "pq_endpoint").then(|| PqRun {
            keys: setup_keys(&setup),
            auth_failure_max: get_u64(&setup, "auth_failure_max") as u8,
            e: None,
        }),
    };
    let mut hs_init: Option<Initiator> = None;
    let mut hs_resp = (subject == "hs_responder").then(|| {
        let c = &setup["config"];
        let cfg = RespConfig {
            table_max: get_u64(c, "table_max") as u16,
            refuse_when_full: flag(c, "refuse_when_full"),
            session_lifetime_ms: get_u64(c, "session_lifetime_ms") as u32,
        };
        let refuse_bit = features(setup.get("build").and_then(|b| b.get("features"))) & F_REFUSE_WHEN_FULL != 0;
        Responder::new(cfg, bytes_in(&setup["server_sk"]), bytes_in(&setup["server_pk"]), refuse_bit)
            .ok()
            .expect("a valid responder configuration")
    });
    let mut integ = (subject == "integrity").then(|| {
        let k = setup_keys(&setup);
        Integ::new(k.data, k.ack, get_u64(&setup, "auth_failure_max") as u8).ok().expect("a valid limit")
    });
    let mut first_mismatch = None;
    for (i, step) in t["steps"].as_array().unwrap().iter().enumerate() {
        let r = match subject {
            "endpoint" | "pq_endpoint" => run.step(step),
            "integrity" => integrity_step(step, &mut integ),
            "hs_initiator" => hs_initiator_step(step, &setup, &names, &mut hs_init),
            "hs_responder" => hs_responder_step(step, &names, hs_resp.as_mut().unwrap()),
            "decode" => decode_step(step),
            "encode" => encode_step(step),
            "request_decide" => request_decide_step(step, &run.build),
            "oack_check" => oack_check_step(step, &run.cfg),
            x => panic!("unsupported subject {x}"),
        };
        if let Err(why) = r {
            first_mismatch = Some(format!("step {}: {}", i + 1, why));
            break;
        }
    }
    match (t["verdict"].as_str().unwrap(), first_mismatch) {
        ("accept", None) => (true, String::new()),
        ("accept", Some(why)) => (false, why),
        ("reject", Some(why)) => (true, format!("rejected at {why}")),
        ("reject", None) => (false, "every step matched a reject trace".into()),
        _ => unreachable!(),
    }
}

#[test]
fn corpus_f1_to_f4() {
    let mut files: Vec<_> = std::fs::read_dir(corpus_dir())
        .expect("trace corpus")
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            n.starts_with("pqt-tr-f1-") || n.starts_with("pqt-tr-f2-") || n.starts_with("pqt-tr-f3-") || n.starts_with("pqt-tr-f4-")
        })
        .collect();
    files.sort();
    let mut failures = vec![];
    for f in &files {
        let t: Value = serde_json::from_str(&std::fs::read_to_string(f).unwrap()).unwrap();
        let id = t["id"].as_str().unwrap().to_string();
        let (pass, why) = run_trace(&t);
        println!("{} {:<14} {:<7} {}", if pass { "PASS" } else { "FAIL" }, id, t["verdict"].as_str().unwrap(), why);
        if !pass {
            failures.push(format!("{id}: {why}"));
        }
    }
    println!("{} traces, {} failed", files.len(), failures.len());
    assert!(failures.is_empty(), "failing traces:\n{}", failures.join("\n"));
}
