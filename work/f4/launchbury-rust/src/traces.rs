//! The trace corpus's `integrity` traces (pq-tftp/traces/corpus/pqt-tr-f4-*.json), run against
//! the exported C functions with the test provider, and judged by the corpus's matching rules
//! (traces/README.md, "Matching"): an output field the trace omits is unconstrained, and status
//! defaults to OK.  An `accept` trace must match at every step; a `reject` trace must differ at one.
//!
//! Symbols: a `fresh` symbol becomes distinct pseudo-random octets; CAT, u8, be16, be32 and quoted
//! strings are evaluated to octets; a MAC term is the stand-in MAC.  So that no trace passes through
//! a stand-in collision, each trace also checks that MAC terms with different keys or messages
//! have different values (the corpus's Dolev-Yao reading).  The same rules as
//! work/f4/launchbury-cryptol/tools/traces2cry.py.

use crate::abi::*;
use crate::properties::{Inst, Pkt};
use crate::test_provider::{provider, standin_mac};
use serde_json::Value;
use std::collections::HashMap;

struct Syms<'a> {
    id: String,
    defs: &'a serde_json::Map<String, Value>,
    cache: HashMap<String, Vec<u8>>,
}

fn split_args(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut depth, mut q) = (vec![], String::new(), 0, false);
    for c in s.chars() {
        if c == '"' {
            q = !q;
        }
        if !q && c == '(' {
            depth += 1;
        }
        if !q && c == ')' {
            depth -= 1;
        }
        if !q && depth == 0 && c == ',' {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn call(term: &str) -> Option<(&str, &str)> {
    let open = term.find('(')?;
    term.ends_with(')').then(|| (&term[..open], &term[open + 1..term.len() - 1]))
}

impl<'a> Syms<'a> {
    fn fresh(&self, name: &str, n: usize) -> Vec<u8> {
        let mut out = vec![];
        let mut i = 0u32;
        while out.len() < n {
            out.extend_from_slice(&standin_mac(format!("{}/{}/{}", self.id, name, i).as_bytes(), &[]));
            i += 1;
        }
        out.truncate(n);
        out
    }

    /// A term that is not a MAC, as octets.
    fn octets(&mut self, term: &str) -> Vec<u8> {
        let term = term.trim();
        if self.defs.contains_key(term) {
            return self.sym(term);
        }
        if term.len() >= 2 && term.starts_with('"') && term.ends_with('"') {
            return term.as_bytes()[1..term.len() - 1].to_vec();
        }
        let (f, args) = call(term).unwrap_or_else(|| panic!("term {term}"));
        let args = split_args(args);
        let num = |a: &str| -> u64 {
            let a = a.trim();
            if let Some(h) = a.strip_prefix("0x") { u64::from_str_radix(h, 16).unwrap() } else { a.parse().unwrap() }
        };
        match f {
            "CAT" => args.iter().flat_map(|a| self.octets(a)).collect(),
            "u8" => vec![num(&args[0]) as u8],
            "be16" => (num(&args[0]) as u16).to_be_bytes().to_vec(),
            "be32" => (num(&args[0]) as u32).to_be_bytes().to_vec(),
            "MAC" => self.mac(term).to_vec(),
            _ => panic!("unsupported {f} in {term}"),
        }
    }

    fn sym(&mut self, name: &str) -> Vec<u8> {
        if let Some(v) = self.cache.get(name) {
            return v.clone();
        }
        let d = &self.defs[name];
        let v = if let Some(n) = d.get("len").filter(|_| d.get("fresh").is_some()) {
            self.fresh(name, n.as_u64().unwrap() as usize)
        } else {
            let t = d["term"].as_str().unwrap().to_string();
            self.octets(&t)
        };
        self.cache.insert(name.to_string(), v.clone());
        v
    }

    /// A MAC term, as (key, message) and its stand-in value.
    fn mac_parts(&mut self, term: &str) -> (Vec<u8>, Vec<u8>) {
        let (_, args) = call(term.trim()).unwrap();
        let args = split_args(args);
        let key = self.sym(&args[0]);
        let msg = args[1..].iter().flat_map(|a| self.octets(a)).collect();
        (key, msg)
    }

    fn mac(&mut self, term: &str) -> [u8; 32] {
        let (k, m) = self.mac_parts(term);
        standin_mac(&k, &[&m])
    }

    fn value(&mut self, v: &Value) -> Vec<u8> {
        self.sym(v["sym"].as_str().unwrap())
    }
}

fn opcode(s: &str) -> u16 {
    match s {
        "RRQ" => PQT_OP_RRQ,
        "WRQ" => PQT_OP_WRQ,
        "DATA" => PQT_OP_DATA,
        "ACK" => PQT_OP_ACK,
        "ERROR" => PQT_OP_ERROR,
        "OACK" => PQT_OP_OACK,
        "ADATA" => PQT_OP_ADATA,
        "AACK" => PQT_OP_AACK,
        _ => panic!("opcode {s}"),
    }
}

fn span(k: &mut Pkt, v: Vec<u8>) -> PqtBytes {
    if v.is_empty() {
        return PqtBytes::EMPTY;
    }
    let b = v;
    let s = PqtBytes { ptr: b.as_ptr(), len: b.len() };
    k.bufs.push(b);
    s
}

fn bytes(b: PqtBytes) -> Vec<u8> {
    if b.len == 0 { vec![] } else { unsafe { core::slice::from_raw_parts(b.ptr, b.len) }.to_vec() }
}

/// A trace packet as a C packet.
fn packet(sy: &mut Syms, j: &Value) -> Pkt {
    let mut k = Pkt { bufs: vec![], p: PqtPacket::ZERO };
    k.p.opcode = opcode(j["op"].as_str().unwrap());
    if let Some(b) = j.get("block") {
        k.p.block = b.as_u64().unwrap() as u16;
    }
    if let Some(p) = j.get("payload") {
        let v = sy.value(p);
        k.p.payload = span(&mut k, v);
    }
    if let Some(t) = j.get("tag") {
        let v = sy.value(t);
        k.p.tag = span(&mut k, v);
    }
    if let Some(c) = j.get("code") {
        k.p.error_code = c.as_u64().unwrap() as u16;
    }
    if let Some(m) = j.get("message") {
        k.p.error_message = span(&mut k, m.as_str().unwrap().as_bytes().to_vec());
    }
    if let Some(f) = j.get("filename") {
        k.p.filename = span(&mut k, f.as_str().unwrap().as_bytes().to_vec());
    }
    if let Some(m) = j.get("mode") {
        k.p.mode = span(&mut k, m.as_str().unwrap().as_bytes().to_vec());
    }
    if let Some(os) = j.get("options").and_then(|o| o.as_array()) {
        for (i, o) in os.iter().enumerate() {
            let n = span(&mut k, o[0].as_str().unwrap().as_bytes().to_vec());
            let v = span(&mut k, o[1].as_str().unwrap().as_bytes().to_vec());
            k.p.options[i] = PqtOption { name: n, value: v };
        }
        k.p.option_count = os.len() as u16;
    }
    k
}

/// Does `got` match the trace's expected packet `j`?  Spans compare by content.
fn matches(sy: &mut Syms, got: &PqtPacket, j: &Value) -> bool {
    let want = packet(sy, j);
    let w = &want.p;
    let mut ok = got.opcode == w.opcode;
    if j.get("block").is_some() {
        ok &= got.block == w.block;
    }
    if j.get("payload").is_some() {
        ok &= bytes(got.payload) == bytes(w.payload);
    }
    if j.get("tag").is_some() {
        ok &= bytes(got.tag) == bytes(w.tag);
    }
    if j.get("code").is_some() {
        ok &= got.error_code == w.error_code;
    }
    if j.get("message").is_some() {
        ok &= bytes(got.error_message) == bytes(w.error_message);
    }
    if j.get("filename").is_some() {
        ok &= bytes(got.filename) == bytes(w.filename) && bytes(got.mode) == bytes(w.mode);
    }
    if j.get("options").is_some() {
        ok &= got.option_count == w.option_count
            && (0..w.option_count as usize).all(|i| {
                bytes(got.options[i].name) == bytes(w.options[i].name) && bytes(got.options[i].value) == bytes(w.options[i].value)
            });
    }
    ok
}

fn status(s: &str) -> PqtStatus {
    match s {
        "OK" => PQT_OK,
        "E_STATE" => PQT_E_STATE,
        "E_INVALID_ARGUMENT" => PQT_E_INVALID_ARGUMENT,
        _ => panic!("status {s}"),
    }
}

fn verdict(s: &str) -> PqtIntegVerdict {
    match s {
        "PASS" => PQT_INTEG_PASS,
        "DROP" => PQT_INTEG_DROP,
        "ABORT" => PQT_INTEG_ABORT,
        _ => panic!("verdict {s}"),
    }
}

/// Run one trace: one bit per step (init first), and whether the MAC terms were distinct.
fn run(t: &Value) -> (Vec<bool>, bool) {
    let defs = t["symbols"].as_object().unwrap();
    let mut sy = Syms { id: t["id"].as_str().unwrap().to_string(), defs, cache: HashMap::new() };
    let setup = &t["setup"];
    let key = |sy: &mut Syms, v: &Value| -> [u8; 32] { sy.value(v).try_into().expect("32-octet key") };
    let kd = key(&mut sy, &setup["keys"]["data_key"]);
    let ka = key(&mut sy, &setup["keys"]["ack_key"]);
    let m = setup["auth_failure_max"].as_u64().unwrap() as u8;
    // A setup above the PQT-PAR-07 ceiling is refused (SL-CRY-M002): bit 0 checks the refusal, and the
    // steps run from init at the ceiling.
    let (st, i, _) = Inst::init(provider(), kd, ka, m);
    let (mut bits, i) = if m > crate::logic::PQT_PAR_07 {
        let refused = st == PQT_E_INVALID_ARGUMENT && i.is_none();
        (vec![refused], Inst::init(provider(), kd, ka, crate::logic::PQT_PAR_07).1)
    } else {
        (vec![st == PQT_OK], i)
    };
    let i = i.expect("init");
    for step in t["steps"].as_array().unwrap() {
        let (inp, out) = (&step["in"], &step["out"]);
        let want_status = status(step.get("status").and_then(|s| s.as_str()).unwrap_or("OK"));
        let ok = match inp["op"].as_str().unwrap() {
            "wrap" => {
                let k = packet(&mut sy, &inp["packet"]);
                let (s, w) = i.wrap(&k.p);
                s == want_status && out.get("packet").is_none_or(|j| matches(&mut sy, &w, j))
            }
            "unwrap" => {
                let k = packet(&mut sy, &inp["packet"]);
                let (s, v, p) = i.unwrap(&k.p);
                s == want_status
                    && out.get("verdict").is_none_or(|x| v == verdict(x.as_str().unwrap()))
                    && out.get("packet").is_none_or(|j| matches(&mut sy, &p, j))
            }
            "malformed" => {
                let (s, v) = i.malformed();
                s == want_status && out.get("verdict").is_none_or(|x| v == verdict(x.as_str().unwrap()))
            }
            o => panic!("step {o}"),
        };
        bits.push(ok);
    }
    // stand-in check: MAC terms with different (key, message) have different values
    let mut seen: HashMap<[u8; 32], (Vec<u8>, Vec<u8>)> = HashMap::new();
    let mut distinct = true;
    for (_, d) in defs.iter() {
        if let Some(term) = d.get("term").and_then(|x| x.as_str()).filter(|x| x.trim_start().starts_with("MAC(")) {
            let km = sy.mac_parts(term);
            let v = standin_mac(&km.0, &[&km.1]);
            if let Some(prev) = seen.insert(v, km.clone()) {
                distinct &= prev == km;
            }
        }
    }
    (bits, distinct)
}

#[test]
fn integrity_traces() {
    // PQT_CORPUS overrides the corpus location, so a copy of this folder (mutants.sh) can run it.
    let dir = std::env::var("PQT_CORPUS").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../../pq-tftp/traces/corpus").to_string());
    let mut files: Vec<_> = std::fs::read_dir(&dir).expect("trace corpus").map(|e| e.unwrap().path()).collect();
    files.sort();
    let (mut judged, mut wrong) = (0, vec![]);
    for f in files {
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        if !name.starts_with("pqt-tr-f4-") || !name.ends_with(".json") {
            continue;
        }
        let t: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        if t["subject"] != "integrity" {
            continue;
        }
        let (bits, distinct) = run(&t);
        let all = bits.iter().all(|b| *b);
        let right = distinct && if t["verdict"] == "accept" { all } else { !all };
        let s: String = bits.iter().map(|b| if *b { '1' } else { '0' }).collect();
        println!("{:16} {:8} {:12} {}", t["id"].as_str().unwrap(), t["verdict"].as_str().unwrap(), s, if right { "right" } else { "WRONG" });
        judged += 1;
        if !right {
            wrong.push(t["id"].as_str().unwrap().to_string());
        }
    }
    assert_eq!(judged, 6, "expected the corpus's six integrity traces");
    assert!(wrong.is_empty(), "traces judged wrongly: {wrong:?}");
}
