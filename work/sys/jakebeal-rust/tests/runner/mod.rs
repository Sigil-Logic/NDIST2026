//! The trace runner: drives every trace of `pq-tftp/traces/corpus` through the
//! subject it names (traces/README.md) and compares each step's outputs with
//! the step's `out` under the corpus's matching rules.  An `accept` trace
//! conforms when every step matches; a `reject` trace when some step does not.
//!
//! Symbolic values are evaluated to concrete octets with the same provider the
//! parts use, so a term and the value a part computes are equal exactly when
//! the Dolev-Yao reading says they are, up to collisions of the primitives
//! (ASSUMPTIONS.md A-01).  Fresh values are derived exactly as the Python
//! runner derives them, so the two runners see the same octets.

#![allow(dead_code)]

use std::collections::HashMap;
use std::rc::Rc;

use serde_json::{Map, Value};

use pqtftp::acceptance::{self as f5, AcceptResult, DeviceState, FwHeader};
use pqtftp::codec::{self as f2, DecodeError, Limits, Packet};
use pqtftp::common::{BuildParams, Endpoint, FEATURE_NAMES, Outcome, PqtError};
use pqtftp::crypto::{CryptoOps, KEM_SK_LEN, RefCrypto, lp};
use pqtftp::endpoint::{KeySource, PqEndpoint};
use pqtftp::handshake::{self as f3, HsAction, TrustAnchors, XferKeys};
use pqtftp::integrity::Integ;
use pqtftp::transfer::{self as f1, Action, Agreed, Direction, Event, EventKind, Role, XferConfig};
use pqtftp::update::{self as f6, Bcr, Copy36, Span, UpdateAction, UpdateEvent};

/// Fresh values longer than this stand for themselves without being
/// allocated: F6-023 uses chunks of 2^32 - 2 octets.
const LAZY_LEN: u64 = 1 << 20;

// --- Octets -----------------------------------------------------------------

/// An octet string, or `len` octets whose content is free (`key`: the fresh
/// symbol it stands for, equal only to itself).
#[derive(Debug, Clone)]
pub enum Oct {
    Bytes(Vec<u8>),
    Blank { len: u64, key: Option<String> },
}

impl Oct {
    fn len(&self) -> u64 {
        match self {
            Oct::Bytes(b) => b.len() as u64,
            Oct::Blank { len, .. } => *len,
        }
    }

    fn bytes(self) -> Vec<u8> {
        match self {
            Oct::Bytes(b) => b,
            Oct::Blank { len, .. } if len <= LAZY_LEN => vec![0; len as usize],
            Oct::Blank { len, .. } => panic!("{len} octets needed as real octets"),
        }
    }
}

impl Span for Oct {
    fn span_len(&self) -> u64 {
        self.len()
    }
}

fn latin1(s: &str) -> Vec<u8> {
    s.chars().map(|c| c as u32 as u8).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

// --- Terms ------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Term {
    Str(Vec<u8>),
    Num(u64),
    Sym(String),
    Call(String, Vec<Term>),
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Str(Vec<u8>),
    Num(u64),
    Id(String),
    Open,
    Close,
    Comma,
}

fn tokenize(s: &str) -> Vec<Tok> {
    let c: Vec<char> = s.chars().collect();
    let (mut i, mut out) = (0, Vec::new());
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if ch == '"' {
            let mut v = Vec::new();
            i += 1;
            while c[i] != '"' {
                if c[i] == '\\' {
                    i += 1;
                }
                v.push(c[i] as u32 as u8);
                i += 1;
            }
            i += 1;
            out.push(Tok::Str(v));
        } else if ch.is_ascii_digit() {
            let start = i;
            while i < c.len() && c[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let t: String = c[start..i].iter().collect();
            let n = match t.strip_prefix("0x") {
                Some(h) => u64::from_str_radix(h, 16).unwrap(),
                None => t.parse().unwrap(),
            };
            out.push(Tok::Num(n));
        } else if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            out.push(Tok::Id(c[start..i].iter().collect()));
        } else {
            out.push(match ch {
                '(' => Tok::Open,
                ')' => Tok::Close,
                ',' => Tok::Comma,
                _ => panic!("bad term {s:?}"),
            });
            i += 1;
        }
    }
    out
}

fn parse_term(s: &str) -> Term {
    fn expr(t: &[Tok], i: &mut usize) -> Term {
        let tok = t[*i].clone();
        *i += 1;
        match tok {
            Tok::Str(v) => Term::Str(v),
            Tok::Num(n) => Term::Num(n),
            Tok::Id(name) if t.get(*i) == Some(&Tok::Open) => {
                *i += 1;
                let mut args = Vec::new();
                if t[*i] != Tok::Close {
                    loop {
                        args.push(expr(t, i));
                        if t[*i] == Tok::Comma {
                            *i += 1;
                        } else {
                            break;
                        }
                    }
                }
                assert_eq!(t[*i], Tok::Close);
                *i += 1;
                Term::Call(name, args)
            }
            Tok::Id(name) => Term::Sym(name),
            other => panic!("unexpected {other:?}"),
        }
    }
    let toks = tokenize(s);
    let mut i = 0;
    let t = expr(&toks, &mut i);
    assert_eq!(i, toks.len(), "trailing input in {s:?}");
    t
}

enum TV {
    Num(u64),
    Oct(Oct),
}

impl TV {
    fn num(&self) -> u64 {
        match self {
            TV::Num(n) => *n,
            TV::Oct(_) => panic!("number expected"),
        }
    }
    fn oct(self) -> Vec<u8> {
        match self {
            TV::Oct(o) => o.bytes(),
            TV::Num(_) => panic!("octets expected"),
        }
    }
}

/// The symbols of one trace, evaluated to octets.
pub struct Env {
    tid: String,
    defs: Map<String, Value>,
    step: HashMap<String, Vec<u8>>,
    cache: HashMap<String, Oct>,
    ops: RefCrypto,
}

impl Env {
    fn new(t: &Value) -> Env {
        Env {
            tid: t["id"].as_str().unwrap().to_string(),
            defs: t.get("symbols").and_then(Value::as_object).cloned().unwrap_or_default(),
            step: HashMap::new(),
            cache: HashMap::new(),
            ops: RefCrypto::new(),
        }
    }

    /// HEADER and PAYLOAD for one step; terms over them are evaluated afresh.
    fn for_step(&mut self, syms: Vec<(&str, Vec<u8>)>) {
        self.step = syms.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        self.cache.clear();
    }

    fn sym(&mut self, name: &str) -> Oct {
        if let Some(v) = self.step.get(name) {
            return Oct::Bytes(v.clone());
        }
        if let Some(v) = self.cache.get(name) {
            return v.clone();
        }
        let d = self.defs.get(name).unwrap_or_else(|| panic!("undefined symbol {name}")).clone();
        let want_len = d.get("len").and_then(Value::as_u64);
        let v = if d.get("fresh").is_some() {
            let n = want_len.unwrap();
            if n > LAZY_LEN {
                Oct::Blank { len: n, key: Some(name.to_string()) }
            } else {
                let seed = format!("{}/{}", self.tid, name).into_bytes();
                let mut out = Vec::new();
                let mut k: u32 = 0;
                while (out.len() as u64) < n {
                    let mut m = seed.clone();
                    m.extend(k.to_be_bytes());
                    out.extend(self.ops.hash(&m));
                    k += 1;
                }
                out.truncate(n as usize);
                Oct::Bytes(out)
            }
        } else {
            let t = parse_term(d["term"].as_str().unwrap());
            Oct::Bytes(self.eval(&t, want_len).oct())
        };
        if let Some(n) = want_len {
            assert_eq!(v.len(), n, "length of symbol {name}");
        }
        self.cache.insert(name.to_string(), v.clone());
        v
    }

    fn eval(&mut self, t: &Term, want_len: Option<u64>) -> TV {
        let (f, args) = match t {
            Term::Str(s) => return TV::Oct(Oct::Bytes(s.clone())),
            Term::Num(n) => return TV::Num(*n),
            Term::Sym(s) => return TV::Oct(self.sym(s)),
            Term::Call(f, a) => (f.as_str(), a),
        };
        let mut ev: Vec<TV> = args.iter().map(|a| self.eval(a, None)).collect();
        let cat = |ev: Vec<TV>| ev.into_iter().flat_map(TV::oct).collect::<Vec<u8>>();
        let mut rest = ev.split_off(ev.len().min(1));
        let first = ev.pop();
        let out = match f {
            "be16" => (first.unwrap().num() as u16).to_be_bytes().to_vec(),
            "be32" => (first.unwrap().num() as u32).to_be_bytes().to_vec(),
            "u8" => vec![first.unwrap().num() as u8],
            "CAT" => cat(first.into_iter().chain(rest).collect()),
            "LP" => lp(&first.unwrap().oct()),
            "TRUNC" => {
                let n = first.unwrap().num() as usize;
                let mut v = rest.remove(0).oct();
                v.truncate(n);
                v
            }
            "HEX" => hex(&first.unwrap().oct()).into_bytes(),
            "H" => self.ops.hash(&cat(first.into_iter().chain(rest).collect())).to_vec(),
            "KDF" => {
                let k = first.unwrap().oct();
                let label = rest.remove(0).oct();
                self.ops.kdf(&k, &label, &cat(rest)).to_vec()
            }
            "MAC" => {
                let k = first.unwrap().oct();
                self.ops.mac(&k, &cat(rest)).to_vec()
            }
            "PK" => {
                let sk = first.unwrap().oct();
                let kem = match want_len {
                    Some(n) => n == 1184,
                    None => sk.len() == KEM_SK_LEN,
                };
                if kem { RefCrypto::kem_public_key(&sk) } else { RefCrypto::sig_public_key(&sk) }
            }
            "KEM_CT" | "KEM_SS" => {
                let pk = first.unwrap().oct();
                let (ct, ss) = self.ops.kem_encaps(&pk, &rest.remove(0).oct()).unwrap();
                if f == "KEM_CT" { ct } else { ss.to_vec() }
            }
            "KEM_DEC" => {
                let sk = first.unwrap().oct();
                RefCrypto::kem_decaps_with(&sk, &rest.remove(0).oct()).unwrap().to_vec()
            }
            "SIG" => {
                let sk = first.unwrap().oct();
                RefCrypto::sign(&sk, &cat(rest))
            }
            "FWHEADER" => {
                let class = first.unwrap().oct();
                let (v, e, n) = (rest[0].num() as u32, rest[1].num() as u32, rest[2].num() as u32);
                let digest = rest.remove(3).oct();
                f5::make_header(&class, v, e, n, &digest)
            }
            _ => panic!("unknown term function {f}"),
        };
        TV::Oct(Oct::Bytes(out))
    }

    /// An input octet string.
    fn value(&mut self, v: &Value) -> Oct {
        match v {
            Value::String(s) => match s.strip_prefix("hex:") {
                Some(h) => Oct::Bytes(unhex(h)),
                None => Oct::Bytes(latin1(s)),
            },
            Value::Object(o) if o.contains_key("sym") => self.sym(o["sym"].as_str().unwrap()),
            Value::Object(o) if o.contains_key("len") => {
                let n = o["len"].as_u64().unwrap();
                if n > LAZY_LEN { Oct::Blank { len: n, key: None } } else { Oct::Bytes(vec![0; n as usize]) }
            }
            _ => panic!("bad value {v}"),
        }
    }

    fn bytes(&mut self, v: &Value) -> Vec<u8> {
        self.value(v).bytes()
    }
}

// --- Inputs -----------------------------------------------------------------

fn u(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(0)
}

fn st<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn obj<'a>(v: &'a Value, k: &str) -> &'a Value {
    static NULL: Value = Value::Null;
    v.get(k).unwrap_or(&NULL)
}

fn ep_map(t: &Value) -> HashMap<String, Endpoint> {
    let mut m = HashMap::new();
    if let Some(eps) = t.get("endpoints").and_then(Value::as_object) {
        for (name, s) in eps {
            m.insert(name.clone(), Endpoint::parse(s.as_str().unwrap()).unwrap());
        }
    }
    m
}

fn packet_in(env: &mut Env, p: &Value) -> Packet {
    let mut pk = Packet::new(f2::op_by_name(st(p, "op")).expect("opcode"));
    if let Some(s) = p.get("filename").and_then(Value::as_str) {
        pk.filename = latin1(s);
    }
    if let Some(s) = p.get("mode").and_then(Value::as_str) {
        pk.mode = latin1(s);
    }
    if let Some(opts) = p.get("options").and_then(Value::as_array) {
        pk.options = opts
            .iter()
            .map(|o| (latin1(o[0].as_str().unwrap()), env.bytes(&o[1])))
            .collect();
    }
    pk.block = u(p, "block") as u16;
    if let Some(v) = p.get("payload") {
        pk.payload = env.bytes(v);
    }
    if let Some(v) = p.get("tag").or_else(|| p.get("confirm")) {
        pk.tag = env.bytes(v);
    }
    pk.error_code = u(p, "code") as u16;
    if let Some(s) = p.get("message").and_then(Value::as_str) {
        pk.error_message = latin1(s);
    }
    pk.hs_version = u(p, "version") as u8;
    pk.hs_suite = u(p, "suite") as u8;
    if let Some(v) = p.get("nonce") {
        pk.hs_nonce = env.bytes(v);
    }
    if let Some(v) = p.get("ct") {
        pk.kem_ciphertext = env.bytes(v);
    }
    if let Some(v) = p.get("sid") {
        pk.session_id = env.bytes(v);
    }
    pk
}

fn build_in(b: &Value) -> BuildParams {
    let mut p = BuildParams::zeroed();
    for f in b.get("features").and_then(Value::as_array).into_iter().flatten() {
        let name = f.as_str().unwrap();
        p.features |= FEATURE_NAMES.iter().find(|(n, _)| *n == name).expect("feature").1;
    }
    p.blksize_max = u(b, "blksize_max") as u16;
    p.max_options = u(b, "max_options") as u16;
    p.tsize_max = u(b, "tsize_max") as u32;
    p.timeout_min_s = u(b, "timeout_min_s") as u8;
    p.timeout_max_s = u(b, "timeout_max_s") as u8;
    p.retransmit_max = u(b, "retransmit_max") as u8;
    p.auth_failure_max = u(b, "auth_failure_max") as u8;
    p.session_table_max = u(b, "session_table_max") as u16;
    p
}

fn xfer_config_in(c: &Value) -> XferConfig {
    XferConfig {
        role: if st(c, "role") == "RESPONDER" { Role::Responder } else { Role::Initiator },
        direction: if st(c, "direction") == "WRITE" { Direction::Write } else { Direction::Read },
        pq_required: u(c, "pq_required") == 1,
        retransmit_max: u(c, "retransmit_max") as u8,
        blksize_max: u(c, "blksize_max") as u16,
        tsize_max: u(c, "tsize_max") as u32,
        rto_initial_ms: u(c, "rto_initial_ms") as u32,
        rto_min_ms: u(c, "rto_min_ms") as u32,
        rto_max_ms: u(c, "rto_max_ms") as u32,
        dally_ms: u(c, "dally_ms") as u32,
    }
}

fn facts_in(f: &Value) -> f1::RequestFacts {
    f1::RequestFacts {
        file_exists: u(f, "file_exists") == 1,
        file_permitted: u(f, "file_permitted") == 1,
        resource_protected: u(f, "resource_protected") == 1,
        session_valid: u(f, "session_valid") == 1,
        file_size: u(f, "file_size") as u32,
        space_available: u(f, "space_available") as u32,
    }
}

fn agreed_in(env: &mut Env, a: &Value) -> Agreed {
    let mut g = Agreed::zeroed();
    g.blksize = u(a, "blksize") as u16;
    g.timeout_s = u(a, "timeout_s") as u8;
    g.tsize_known = u(a, "tsize_known") as u8;
    g.tsize = u(a, "tsize") as u32;
    g.pq = u(a, "pq") as u8;
    for name in a.get("accepted").and_then(Value::as_array).into_iter().flatten() {
        g.accepted |= f1::ACCEPTED_NAMES.iter().find(|(_, n)| *n == name.as_str().unwrap()).unwrap().0;
    }
    if let Some(v) = a.get("session_id") {
        g.session_id = env.bytes(v).try_into().unwrap();
    }
    if let Some(v) = a.get("xfer_nonce") {
        g.xfer_nonce = env.bytes(v).try_into().unwrap();
    }
    g
}

fn slot_in(v: Option<&Value>) -> u8 {
    match v {
        Some(Value::String(s)) if s == "NONE" => f6::SLOT_NONE,
        Some(v) => v.as_u64().unwrap() as u8,
        None => 0,
    }
}

fn pair(r: &Value, k: &str) -> [u32; 2] {
    match r.get(k).and_then(Value::as_array) {
        Some(a) => [a[0].as_u64().unwrap() as u32, a[1].as_u64().unwrap() as u32],
        None => [0, 0],
    }
}

fn record_in(r: &Value) -> Bcr {
    let valid = pair(r, "slot_valid");
    Bcr {
        seq: u(r, "seq") as u32,
        active_slot: u(r, "active_slot") as u8,
        pending_slot: slot_in(r.get("pending_slot")),
        trials_left: u(r, "trials_left") as u8,
        slot_version: pair(r, "slot_version"),
        slot_epoch: pair(r, "slot_epoch"),
        slot_valid: [valid[0] as u8, valid[1] as u8],
        rollback_floor: u(r, "rollback_floor") as u32,
        ..Bcr::default()
    }
}

fn copy_in(c: &Value) -> Copy36 {
    if let Some(s) = c.as_str() {
        return unhex(&s[4..]).try_into().unwrap();
    }
    let mut b = f6::bcr_encode(&record_in(&c["record"]));
    if c.get("corrupt") == Some(&Value::Bool(true)) {
        for x in &mut b[32..] {
            *x ^= 0xFF;
        }
    }
    b
}

fn anchors_in(env: &mut Env, a: &Value) -> TrustAnchors {
    let mut t = TrustAnchors::default();
    if let Some(v) = a.get("server_kem_pk") {
        t.server_kem_pk = env.bytes(v);
    }
    if let Some(v) = a.get("vendor_sig_vk") {
        t.vendor_sig_vk = env.bytes(v);
    }
    t
}

fn keys_in(env: &mut Env, k: &Value) -> XferKeys {
    XferKeys {
        data_key: env.bytes(&k["data_key"]).try_into().unwrap(),
        ack_key: env.bytes(&k["ack_key"]).try_into().unwrap(),
    }
}

// --- Outputs: JSON-shaped values with octets kept as octets ---------------------

#[derive(Debug, Clone)]
pub enum V {
    Int(i64),
    Str(String),
    Oct(Oct),
    List(Vec<V>),
    Obj(Vec<(String, V)>),
    Bool(bool),
}

fn o(pairs: Vec<(&str, V)>) -> V {
    V::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn int(x: impl Into<i64>) -> V {
    V::Int(x.into())
}

fn s(x: &str) -> V {
    V::Str(x.to_string())
}

fn b(x: &[u8]) -> V {
    V::Oct(Oct::Bytes(x.to_vec()))
}

fn push(v: &mut V, k: &str, x: V) {
    if let V::Obj(p) = v {
        p.push((k.to_string(), x));
    }
}

fn packet_out(p: &Packet) -> V {
    let mut v = o(vec![("op", s(f2::op_name(p.opcode).unwrap()))]);
    let op = p.opcode;
    if op == f2::RRQ || op == f2::WRQ {
        push(&mut v, "filename", b(&p.filename));
        push(&mut v, "mode", b(&p.mode));
    }
    if matches!(op, f2::RRQ | f2::WRQ | f2::OACK) {
        let opts = p.options.iter().map(|(k, x)| V::List(vec![b(k), b(x)])).collect();
        push(&mut v, "options", V::List(opts));
    }
    if matches!(op, f2::DATA | f2::ACK | f2::ADATA | f2::AACK) {
        push(&mut v, "block", int(p.block));
    }
    if matches!(op, f2::DATA | f2::ADATA) {
        push(&mut v, "payload", b(&p.payload));
    }
    if matches!(op, f2::ADATA | f2::AACK) {
        push(&mut v, "tag", b(&p.tag));
    }
    if op == f2::ERROR {
        push(&mut v, "code", int(p.error_code));
        push(&mut v, "message", b(&p.error_message));
    }
    if matches!(op, f2::KEMINIT | f2::KEMREPLY) {
        push(&mut v, "version", int(p.hs_version));
        push(&mut v, "suite", int(p.hs_suite));
    }
    if op == f2::KEMINIT {
        push(&mut v, "nonce", b(&p.hs_nonce));
        push(&mut v, "ct", b(&p.kem_ciphertext));
    }
    if op == f2::KEMREPLY {
        push(&mut v, "sid", b(&p.session_id));
        push(&mut v, "confirm", b(&p.tag));
    }
    v
}

fn agreed_out(a: &Agreed) -> V {
    let accepted = f1::ACCEPTED_NAMES.iter().filter(|(bit, _)| a.accepted & bit != 0).map(|(_, n)| s(n)).collect();
    o(vec![
        ("blksize", int(a.blksize)),
        ("timeout_s", int(a.timeout_s)),
        ("tsize_known", int(a.tsize_known)),
        ("tsize", int(a.tsize)),
        ("pq", int(a.pq)),
        ("accepted", V::List(accepted)),
        ("session_id", b(&a.session_id)),
        ("xfer_nonce", b(&a.xfer_nonce)),
    ])
}

fn record_out(r: &Bcr) -> V {
    let pair = |x: [u32; 2]| V::List(vec![int(x[0]), int(x[1])]);
    o(vec![
        ("seq", int(r.seq)),
        ("active_slot", int(r.active_slot)),
        ("pending_slot", if r.pending_slot == f6::SLOT_NONE { s("NONE") } else { int(r.pending_slot) }),
        ("trials_left", int(r.trials_left)),
        ("slot_version", pair(r.slot_version)),
        ("slot_epoch", pair(r.slot_epoch)),
        ("slot_valid", pair([r.slot_valid[0] as u32, r.slot_valid[1] as u32])),
        ("rollback_floor", int(r.rollback_floor)),
    ])
}

fn header_out(h: &FwHeader) -> V {
    let class = h.device_class;
    let end = class.iter().rposition(|&c| c != 0).map_or(0, |i| i + 1);
    o(vec![
        ("format", int(h.format)),
        ("suite", int(h.sig_suite)),
        ("device_class", b(&class[..end])),
        ("version", int(h.version)),
        ("security_epoch", int(h.security_epoch)),
        ("payload_len", int(h.payload_len)),
        ("digest", b(&h.payload_digest)),
    ])
}

// --- Matching ---------------------------------------------------------------

fn show(v: &V) -> String {
    let s = match v {
        V::Oct(Oct::Bytes(x)) if x.len() > 24 => format!("<{} octets {}...>", x.len(), hex(&x[..8])),
        V::Oct(Oct::Bytes(x)) => format!("hex:{}", hex(x)),
        V::Oct(Oct::Blank { len, .. }) => format!("<{len} octets>"),
        other => format!("{other:?}"),
    };
    s.chars().take(160).collect()
}

fn short(v: &Value) -> String {
    v.to_string().chars().take(160).collect()
}

/// Ok unless `act` fails `exp`; a field `exp` omits is unconstrained.
fn matches(env: &mut Env, exp: &Value, act: &V, path: &str) -> Result<(), String> {
    let fail = |why: &str| Err(format!("{path}: {why}: expected {}, got {}", short(exp), show(act)));
    match exp {
        Value::Object(m) if (m.contains_key("sym") || m.contains_key("len")) && !matches!(act, V::Obj(_)) => {
            let V::Oct(a) = act else { return fail("not octets") };
            if let Some(n) = m.get("len").and_then(Value::as_u64)
                && a.len() != n {
                    return fail("length");
                }
            if let Some(name) = m.get("sym").and_then(Value::as_str) {
                let want = env.sym(name);
                let equal = match (&want, a) {
                    (Oct::Bytes(w), Oct::Bytes(x)) => w == x,
                    (Oct::Blank { len: l1, key: Some(k1) }, Oct::Blank { len: l2, key: Some(k2) }) => {
                        l1 == l2 && k1 == k2
                    }
                    _ => false,
                };
                if !equal {
                    return fail("value");
                }
            }
            Ok(())
        }
        Value::Object(m) => {
            let V::Obj(fields) = act else { return fail("not an object") };
            for (k, e) in m {
                let Some((_, a)) = fields.iter().find(|(n, _)| n == k) else {
                    return fail(&format!("no field {k}"));
                };
                if k == "accepted" {
                    let want: std::collections::BTreeSet<&str> =
                        e.as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
                    let V::List(got) = a else { return fail("accepted") };
                    let got: std::collections::BTreeSet<&str> =
                        got.iter().map(|x| if let V::Str(s) = x { s.as_str() } else { "" }).collect();
                    if want != got {
                        return fail("accepted set");
                    }
                    continue;
                }
                matches(env, e, a, &format!("{path}.{k}"))?;
            }
            Ok(())
        }
        Value::Array(es) => {
            let V::List(acts) = act else { return fail("not a list") };
            if acts.len() != es.len() {
                return fail("list length");
            }
            for (i, (e, a)) in es.iter().zip(acts).enumerate() {
                matches(env, e, a, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        Value::String(e) => match act {
            V::Oct(Oct::Bytes(x)) => {
                let want = match e.strip_prefix("hex:") {
                    Some(h) => unhex(h),
                    None => latin1(e),
                };
                if *x == want { Ok(()) } else { fail("octets") }
            }
            V::Str(x) if x == e => Ok(()),
            _ => fail("value"),
        },
        Value::Number(n) => match act {
            V::Int(x) if n.as_i64() == Some(*x) => Ok(()),
            _ => fail("value"),
        },
        Value::Bool(e) => match act {
            V::Bool(x) if x == e => Ok(()),
            _ => fail("value"),
        },
        Value::Null => fail("null expected"),
    }
}

// --- Subjects ---------------------------------------------------------------

type Out = Result<V, PqtError>;

trait Subject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out;
}

fn ops() -> Rc<dyn CryptoOps> {
    Rc::new(RefCrypto::new())
}

struct Names {
    eps: HashMap<String, Endpoint>,
}

impl Names {
    fn ep(&self, i: &Value, k: &str) -> Endpoint {
        self.eps[st(i, k)].clone()
    }
    fn name(&self, e: &Endpoint) -> V {
        let n = self.eps.iter().find(|(_, v)| *v == e).map(|(k, _)| k.clone());
        V::Str(n.unwrap_or_else(|| format!("{}:{}", e.addr, e.port)))
    }
}

struct EndpointSubject {
    ep: PqEndpoint<'static>,
    names: Names,
}

impl EndpointSubject {
    fn new(t: &Value, env: &mut Env, pq: bool) -> EndpointSubject {
        let setup = obj(t, "setup");
        let keys = if pq { KeySource::Fixed(keys_in(env, &setup["keys"])) } else { KeySource::None };
        let ep = PqEndpoint::new(
            xfer_config_in(obj(setup, "config")),
            build_in(obj(setup, "build")),
            Some(ops()),
            keys,
            u(setup, "auth_failure_max") as u8,
        );
        EndpointSubject { ep, names: Names { eps: ep_map(t) } }
    }

    fn action_out(&self, a: &Action) -> V {
        match a {
            Action::Send { dest, packet } => {
                o(vec![("action", s("SEND")), ("dest", self.names.name(dest)), ("packet", packet_out(packet))])
            }
            Action::SetTimer { ms, generation } => {
                o(vec![("action", s("SET_TIMER")), ("ms", int(*ms)), ("generation", int(*generation))])
            }
            Action::CancelTimer => o(vec![("action", s("CANCEL_TIMER"))]),
            Action::BindPeer { dest } => o(vec![("action", s("BIND_PEER")), ("dest", self.names.name(dest))]),
            Action::Negotiated { agreed } => o(vec![("action", s("NEGOTIATED")), ("agreed", agreed_out(agreed))]),
            Action::RequestData { block } => o(vec![("action", s("REQUEST_DATA")), ("block", int(*block))]),
            Action::Deliver { block, data } => {
                o(vec![("action", s("DELIVER")), ("block", int(*block)), ("data", b(data))])
            }
            Action::Done { outcome, error_code } => o(vec![
                ("action", s("DONE")),
                ("outcome", s(outcome.name())),
                ("error_code", int(*error_code)),
            ]),
        }
    }
}

impl Subject for EndpointSubject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out {
        let now = u(i, "now_ms") as u32;
        let acts = match st(i, "event") {
            "START" => {
                let req = packet_in(env, &i["request"]);
                self.ep.start_initiator(&self.names.ep(i, "server"), &req, now)?
            }
            "REQUEST" => {
                let req = packet_in(env, &i["packet"]);
                self.ep.handle_request(&self.names.ep(i, "source"), &req, &facts_in(obj(i, "facts")), now)?
            }
            "PACKET" => {
                let p = packet_in(env, &i["packet"]);
                self.ep.datagram(now, &self.names.ep(i, "source"), Ok(p))?
            }
            "MALFORMED" => {
                let e = DecodeError::from_name(i.get("decode_error").and_then(Value::as_str).unwrap_or("EMPTY")).unwrap();
                self.ep.datagram(now, &self.names.ep(i, "source"), Err(e))?
            }
            ev => {
                let code = u(i, "error_code") as u16;
                let kind = match ev {
                    "TIMER" => EventKind::Timer { generation: u(i, "generation") as u32 },
                    "DATA_READY" => EventKind::DataReady {
                        block: u(i, "block") as u16,
                        data: i.get("data").map(|d| env.bytes(d)).unwrap_or_default(),
                    },
                    "SOURCE_ERROR" => EventKind::SourceError { code },
                    "SINK_ERROR" => EventKind::SinkError { code },
                    "CANCEL" => EventKind::Cancel { code },
                    _ => panic!("event {ev}"),
                };
                self.ep.step(&Event::new(now, kind))?
            }
        };
        Ok(V::List(acts.iter().map(|a| self.action_out(a)).collect()))
    }
}

struct DecodeSubject;

impl Subject for DecodeSubject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out {
        let l = obj(i, "limits");
        let lim = Limits {
            max_payload: u(l, "max_payload") as u16,
            max_options: u(l, "max_options") as u16,
            pq_enabled: u(l, "pq_enabled") == 1,
        };
        Ok(match f2::decode(&env.bytes(&i["datagram"]), &lim) {
            Ok(p) => o(vec![("error", s("OK")), ("packet", packet_out(&p))]),
            Err(e) => o(vec![("error", s(e.name()))]),
        })
    }
}

struct EncodeSubject;

impl Subject for EncodeSubject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out {
        let p = packet_in(env, &i["packet"]);
        Ok(o(vec![("datagram", b(&f2::encode(&p)?))]))
    }
}

struct RequestDecideSubject {
    build: BuildParams,
}

impl Subject for RequestDecideSubject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out {
        let p = packet_in(env, &i["packet"]);
        Ok(match f1::request_decide(&p, &self.build, &facts_in(obj(i, "facts")))? {
            f1::Decision::Proceed { send_oack, agreed } => o(vec![
                ("verdict", s("PROCEED")),
                ("send_oack", int(send_oack as u8)),
                ("agreed", agreed_out(&agreed)),
            ]),
            f1::Decision::Refuse { error_code } => o(vec![("verdict", s("REFUSE")), ("error_code", int(error_code))]),
        })
    }
}

struct OackCheckSubject {
    cfg: XferConfig,
}

impl Subject for OackCheckSubject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out {
        let req = packet_in(env, &i["request"]);
        let oack = packet_in(env, &i["oack"]);
        Ok(match f1::oack_check(&req, &oack, &self.cfg) {
            Some(a) => o(vec![("verdict", s("ACCEPT")), ("agreed", agreed_out(&a))]),
            None => o(vec![("verdict", s("REJECT"))]),
        })
    }
}

struct HsInitiatorSubject {
    cfg: f3::HsConfig,
    anchors: TrustAnchors,
    names: Names,
    hs: Option<f3::HsInitiator>,
}

impl Subject for HsInitiatorSubject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out {
        if st(i, "op") == "keys" {
            let hs = self.hs.as_ref().ok_or(PqtError::State)?;
            let req = packet_in(env, &i["request"]);
            let k = hs.transfer_keys(&req, &agreed_in(env, &i["agreed"]))?;
            return Ok(o(vec![("data_key", b(&k.data_key)), ("ack_key", b(&k.ack_key))]));
        }
        let now = u(i, "now_ms") as u32;
        let acts = if st(i, "event") == "START" {
            let (e, n) = (env.bytes(&i["kem_entropy"]), env.bytes(&i["nonce"]));
            let (hs, acts) = f3::HsInitiator::start(&self.cfg, ops(), &self.anchors, &self.names.ep(i, "server"), &e, &n, now)?;
            self.hs = Some(hs);
            acts
        } else {
            let hs = self.hs.as_mut().ok_or(PqtError::State)?;
            let source = || self.names.eps.get(st(i, "source")).cloned().unwrap_or(Endpoint::new("?", 0));
            let kind = match st(i, "event") {
                "PACKET" => EventKind::Packet { source: source(), packet: packet_in(env, &i["packet"]) },
                "MALFORMED" => EventKind::Malformed { source: source(), decode_error: DecodeError::Empty },
                "TIMER" => EventKind::Timer { generation: u(i, "generation") as u32 },
                "CANCEL" => EventKind::Cancel { code: u(i, "error_code") as u16 },
                ev => panic!("event {ev}"),
            };
            hs.step(&Event::new(now, kind))?
        };
        Ok(V::List(
            acts.iter()
                .map(|a| match a {
                    HsAction::Send { dest, packet } => {
                        o(vec![("action", s("SEND")), ("dest", self.names.name(dest)), ("packet", packet_out(packet))])
                    }
                    HsAction::SetTimer { ms, generation } => {
                        o(vec![("action", s("SET_TIMER")), ("ms", int(*ms)), ("generation", int(*generation))])
                    }
                    HsAction::CancelTimer => o(vec![("action", s("CANCEL_TIMER"))]),
                    HsAction::Established { session_id } => {
                        o(vec![("action", s("ESTABLISHED")), ("session_id", b(session_id))])
                    }
                    HsAction::Failed { outcome, error_code } => o(vec![
                        ("action", s("FAILED")),
                        ("outcome", s(outcome.name())),
                        ("error_code", int(*error_code)),
                    ]),
                    HsAction::None => o(vec![("action", s("NONE"))]),
                })
                .collect(),
        ))
    }
}

struct HsResponderSubject {
    r: Result<f3::HsResponder, PqtError>,
    names: Names,
}

impl Subject for HsResponderSubject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out {
        let r = self.r.as_mut().map_err(|e| *e)?;
        let now = u(i, "now_ms") as u32;
        match st(i, "op") {
            "handle" => {
                let p = packet_in(env, &i["packet"]);
                Ok(match r.handle(now, &self.names.ep(i, "source"), &p)? {
                    HsAction::Send { dest, packet } => o(vec![("dest", self.names.name(&dest)), ("packet", packet_out(&packet))]),
                    _ => o(vec![("refused", V::Bool(true))]),
                })
            }
            "lookup" => Ok(o(vec![("live", int(r.lookup(now, &env.bytes(&i["sid"]))? as u8))])),
            "expire" => Ok(o(vec![("wiped", int(r.expire(now)?))])),
            "keys" => {
                let sid = env.bytes(&i["sid"]);
                let req = packet_in(env, &i["request"]);
                let k = r.transfer_keys(now, &sid, &req, &agreed_in(env, &i["agreed"]))?;
                Ok(o(vec![("data_key", b(&k.data_key)), ("ack_key", b(&k.ack_key))]))
            }
            op => panic!("op {op}"),
        }
    }
}

struct IntegritySubject {
    g: Integ,
}

impl Subject for IntegritySubject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out {
        match st(i, "op") {
            "wrap" => Ok(o(vec![("packet", packet_out(&self.g.wrap(&packet_in(env, &i["packet"]))?))])),
            "unwrap" => {
                let (v, plain) = self.g.unwrap(&packet_in(env, &i["packet"]))?;
                let mut out = o(vec![("verdict", s(v.name()))]);
                if let Some(p) = plain {
                    push(&mut out, "packet", packet_out(&p));
                }
                Ok(out)
            }
            _ => Ok(o(vec![("verdict", s(self.g.note_malformed()?.name()))])),
        }
    }
}

struct AcceptanceSubject {
    anchors: TrustAnchors,
    device: DeviceState,
}

impl AcceptanceSubject {
    fn image(&self, env: &mut Env, im: &Value) -> Vec<u8> {
        env.for_step(vec![]);
        let payload = env.bytes(&im["payload"]);
        env.for_step(vec![("PAYLOAD", payload.clone())]);
        let h = &im["header"];
        let mut header = latin1(st(h, "magic"));
        header.extend([u(h, "format") as u8, u(h, "suite") as u8]);
        header.extend((u(h, "reserved") as u16).to_be_bytes());
        header.extend(f5::device_class(&latin1(st(h, "device_class"))));
        for k in ["version", "security_epoch", "payload_len"] {
            header.extend((u(h, k) as u32).to_be_bytes());
        }
        header.extend(env.bytes(&h["digest"]));
        env.for_step(vec![("PAYLOAD", payload.clone()), ("HEADER", header.clone())]);
        let mut img = header;
        img.extend(payload);
        img.extend(env.bytes(&im["signature"]));
        if let Some(x) = im.get("extra") {
            img.extend(env.bytes(x));
        }
        if let Some(n) = im.get("truncate").and_then(Value::as_u64) {
            img.truncate(n as usize);
        }
        img
    }
}

impl Subject for AcceptanceSubject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out {
        let img = self.image(env, &i["image"]);
        let chunks: Vec<&[u8]> = match i.get("split").unwrap_or(&Value::String("whole".into())) {
            Value::String(w) if w == "whole" => vec![&img[..]],
            Value::String(w) if w == "octets" => img.chunks(1).collect(),
            Value::Array(ns) => {
                let mut pos = 0;
                ns.iter()
                    .map(|n| {
                        let n = n.as_u64().unwrap() as usize;
                        let c = &img[pos..pos + n];
                        pos += n;
                        c
                    })
                    .collect()
            }
            other => panic!("split {other}"),
        };
        let r = f5::judge(ops(), &self.anchors, &self.device, &chunks, u(i, "transfer_completed") == 1)?;
        let mut out = o(vec![("verdict", s(r.verdict.name())), ("header_valid", int(r.header_valid as u8))]);
        if r.header_valid {
            push(&mut out, "header", header_out(&r.header));
        }
        Ok(out)
    }
}

struct BcrSubject;

impl Subject for BcrSubject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out {
        if st(i, "op") == "encode" {
            return Ok(o(vec![("octets", b(&f6::bcr_encode(&record_in(&i["record"]))))]));
        }
        let octets: Copy36 = env.bytes(&i["octets"]).try_into().map_err(|_| PqtError::InvalidArgument)?;
        let (rec, valid) = f6::bcr_decode(&octets);
        Ok(o(vec![("valid", int(valid as u8)), ("record", record_out(&rec))]))
    }
}

struct BootSelectSubject;

impl Subject for BootSelectSubject {
    fn step(&mut self, _env: &mut Env, i: &Value) -> Out {
        let d = f6::boot_select(&copy_in(&i["copy0"]), &copy_in(&i["copy1"]));
        let slot = if d.boot_slot == f6::SLOT_NONE { s("NONE") } else { int(d.boot_slot) };
        let mut out = o(vec![("boot_slot", slot), ("write_first", int(d.write_first as u8))]);
        if d.write_first {
            push(&mut out, "write_copy", int(d.write_copy));
            push(&mut out, "record", record_out(&f6::bcr_decode(&d.record).0));
        }
        Ok(out)
    }
}

struct UpdateAgentSubject {
    u: f6::UpdateAgent,
}

impl Subject for UpdateAgentSubject {
    fn step(&mut self, env: &mut Env, i: &Value) -> Out {
        let ev: UpdateEvent<Oct> = match st(i, "event") {
            "START" => UpdateEvent::Start {
                copy0: copy_in(&i["copy0"]),
                copy1: copy_in(&i["copy1"]),
                booted_slot: u(i, "booted_slot") as u8,
            },
            "HEALTH_OK" => UpdateEvent::HealthOk,
            "INSTALL_BEGIN" => UpdateEvent::InstallBegin { image_len: u(i, "image_len") as u32 },
            "CHUNK" => UpdateEvent::Chunk { offset: u(i, "offset") as u32, data: env.value(&i["data"]) },
            "INSTALL_END" => UpdateEvent::InstallEnd { outcome: Outcome::from_name(st(i, "outcome")).unwrap() },
            "VERDICT" => {
                let h = obj(i, "header");
                UpdateEvent::Verdict(AcceptResult {
                    verdict: f5::Verdict::from_name(st(i, "verdict")).unwrap(),
                    header_valid: true,
                    header: FwHeader {
                        version: u(h, "version") as u32,
                        security_epoch: u(h, "security_epoch") as u32,
                        ..FwHeader::default()
                    },
                })
            }
            "STORAGE_DONE" => UpdateEvent::StorageDone { ok: u(i, "storage_ok") == 1 },
            "CANCEL" => UpdateEvent::Cancel,
            ev => panic!("event {ev}"),
        };
        let acts = self.u.step(ev)?;
        Ok(V::List(
            acts.into_iter()
                .map(|a| match a {
                    UpdateAction::WriteBcr { write_copy, record } => o(vec![
                        ("action", s("WRITE_BCR")),
                        ("write_copy", int(write_copy)),
                        ("record", record_out(&record)),
                    ]),
                    UpdateAction::EraseSlot { slot } => o(vec![("action", s("ERASE_SLOT")), ("slot", int(slot))]),
                    UpdateAction::WriteSlot { slot, offset, data } => o(vec![
                        ("action", s("WRITE_SLOT")),
                        ("slot", int(slot)),
                        ("offset", int(offset)),
                        ("data", V::Oct(data)),
                    ]),
                    UpdateAction::Readback { slot, length } => {
                        o(vec![("action", s("READBACK")), ("slot", int(slot)), ("length", int(length))])
                    }
                    UpdateAction::Reboot => o(vec![("action", s("REBOOT"))]),
                    UpdateAction::Report { status, reason } => {
                        let mut v = o(vec![("action", s("REPORT")), ("status", s(status.name()))]);
                        if let Some(r) = reason {
                            push(&mut v, "reason", s(r.name()));
                        }
                        v
                    }
                })
                .collect(),
        ))
    }
}

fn make_subject(t: &Value, env: &mut Env) -> Box<dyn Subject> {
    let setup = obj(t, "setup");
    let names = || Names { eps: ep_map(t) };
    match st(t, "subject") {
        "endpoint" => Box::new(EndpointSubject::new(t, env, false)),
        "pq_endpoint" => Box::new(EndpointSubject::new(t, env, true)),
        "decode" => Box::new(DecodeSubject),
        "encode" => Box::new(EncodeSubject),
        "request_decide" => Box::new(RequestDecideSubject { build: build_in(obj(setup, "build")) }),
        "oack_check" => Box::new(OackCheckSubject { cfg: xfer_config_in(obj(setup, "config")) }),
        "hs_initiator" => {
            let c = obj(setup, "config");
            Box::new(HsInitiatorSubject {
                cfg: f3::HsConfig {
                    retransmit_max: u(c, "retransmit_max") as u8,
                    auth_failure_max: u(c, "auth_failure_max") as u8,
                    rto_initial_ms: u(c, "rto_initial_ms") as u32,
                    rto_max_ms: u(c, "rto_max_ms") as u32,
                },
                anchors: anchors_in(env, obj(setup, "anchors")),
                names: names(),
                hs: None,
            })
        }
        "hs_responder" => {
            let c = obj(setup, "config");
            let sk = env.bytes(&setup["server_sk"]);
            let pk = env.bytes(&setup["server_pk"]);
            let cfg = f3::HsRespConfig {
                table_max: u(c, "table_max") as u16,
                refuse_when_full: u(c, "refuse_when_full") == 1,
                session_lifetime_ms: u(c, "session_lifetime_ms") as u32,
            };
            let ops: Rc<dyn CryptoOps> = Rc::new(RefCrypto::with_kem_sk(&sk));
            Box::new(HsResponderSubject {
                r: f3::HsResponder::new(&cfg, ops, &pk, &build_in(obj(setup, "build"))),
                names: names(),
            })
        }
        "integrity" => {
            let keys = keys_in(env, &setup["keys"]);
            Box::new(IntegritySubject { g: Integ::new(ops(), &keys, u(setup, "auth_failure_max") as u8) })
        }
        "acceptance" => {
            let d = obj(setup, "device");
            Box::new(AcceptanceSubject {
                anchors: anchors_in(env, obj(setup, "anchors")),
                device: DeviceState {
                    device_class: f5::device_class(&latin1(st(d, "device_class"))),
                    active_version: u(d, "active_version") as u32,
                    rollback_floor: u(d, "rollback_floor") as u32,
                    image_max: u(d, "image_max") as u32,
                },
            })
        }
        "bcr" => Box::new(BcrSubject),
        "boot_select" => Box::new(BootSelectSubject),
        "update_agent" => {
            let c = obj(setup, "config");
            Box::new(UpdateAgentSubject {
                u: f6::UpdateAgent::new(&f6::UpdateConfig {
                    slot_capacity: u(c, "slot_capacity") as u32,
                    trial_boots: u(c, "trial_boots") as u8,
                }),
            })
        }
        other => panic!("subject {other}"),
    }
}

// --- Running ----------------------------------------------------------------

/// (conforms, where it first diverged).
pub fn run_trace(t: &Value) -> (bool, String) {
    let mut env = Env::new(t);
    let mut subject = make_subject(t, &mut env);
    let accept = st(t, "verdict") == "accept";
    for (n, step) in t["steps"].as_array().unwrap().iter().enumerate() {
        let want_status = step.get("status").and_then(Value::as_str).unwrap_or("OK");
        let (status, out) = match subject.step(&mut env, &step["in"]) {
            Ok(v) => ("OK", v),
            Err(e) => (e.name(), if step["out"].is_array() { V::List(vec![]) } else { V::Obj(vec![]) }),
        };
        let r = if status != want_status {
            Err(format!("status: expected {want_status}, got {status}"))
        } else {
            matches(&mut env, &step["out"], &out, "out")
        };
        if let Err(why) = r {
            return (!accept, format!("step {}: {why}", n + 1));
        }
    }
    (accept, "every step matches".into())
}

pub fn default_corpus() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../pq-tftp/traces/corpus")
}

fn glob_match(p: &[u8], s: &[u8]) -> bool {
    match (p.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob_match(&p[1..], s) || (!s.is_empty() && glob_match(p, &s[1..])),
        (Some(b'?'), Some(_)) => glob_match(&p[1..], &s[1..]),
        (Some(a), Some(c)) if a == c => glob_match(&p[1..], &s[1..]),
        _ => false,
    }
}

/// Run the corpus; 0 when every trace conforms.  Arguments: `-v`,
/// `--corpus DIR`, and trace ids or globs.
pub fn main(args: Vec<String>) -> i32 {
    let (mut verbose, mut corpus, mut pats) = (false, default_corpus(), Vec::new());
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-v" | "--verbose" => verbose = true,
            "--corpus" => corpus = it.next().expect("--corpus DIR").into(),
            _ => pats.push(a.to_lowercase()),
        }
    }
    let mut files: Vec<_> = std::fs::read_dir(&corpus)
        .unwrap_or_else(|e| panic!("{}: {e}", corpus.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let mut per_part: std::collections::BTreeMap<String, (u32, u32)> = Default::default();
    let mut failures = 0;
    for f in files {
        let stem = f.file_stem().unwrap().to_string_lossy().to_string();
        if !pats.is_empty() && !pats.iter().any(|p| glob_match(p.as_bytes(), stem.as_bytes())) {
            continue;
        }
        let t: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
        let (ok, detail) = match std::panic::catch_unwind(|| run_trace(&t)) {
            Ok(r) => r,
            Err(_) => (false, "CRASH (panic)".into()),
        };
        let part = per_part.entry(st(&t, "part").to_string()).or_default();
        if ok { part.0 += 1 } else { part.1 += 1; failures += 1 }
        if verbose || !ok {
            println!("{} {} [{}] {}", if ok { "ok  " } else { "FAIL" }, st(&t, "id"), st(&t, "verdict"), st(&t, "title"));
            println!("       {detail}");
        }
    }
    println!();
    let (mut ok_all, mut all) = (0, 0);
    for (part, (ok, bad)) in &per_part {
        println!("  {part}: {ok}/{} conform", ok + bad);
        ok_all += ok;
        all += ok + bad;
    }
    println!("  all: {ok_all}/{all} conform");
    if failures == 0 { 0 } else { 1 }
}
