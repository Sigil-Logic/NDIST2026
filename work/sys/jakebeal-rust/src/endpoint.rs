//! One endpoint of a transfer as a driver runs it (07-c-api.md §8): the TID
//! check before the machine, and, in an authenticated transfer, F4 between the
//! machine and the network.
//!
//! This is the composition the trace subjects `endpoint` and `pq_endpoint`
//! drive.  It is not a part; it is the glue every driver has.

use std::rc::Rc;

use crate::codec::{DecodeError, Packet};
use crate::common::{BuildParams, Endpoint, PqtError, Result};
use crate::crypto::CryptoOps;
use crate::handshake::XferKeys;
use crate::integrity::{Integ, Verdict};
use crate::transfer::{
    Action, Agreed, Decision, Event, EventKind, RequestFacts, TidClass, Xfer, XferConfig, error_packet,
    request_decide,
};

/// F3's key derivation for one transfer, called at negotiation.
pub type DeriveKeys<'a> = Box<dyn FnMut(&Agreed) -> Result<XferKeys> + 'a>;

/// Where an authenticated transfer's keys come from.
pub enum KeySource<'a> {
    /// A base endpoint: F4 is never keyed.
    None,
    /// Keys known in advance (a trace's `setup.keys`).
    Fixed(XferKeys),
    /// F3's transfer_keys, called at negotiation, as a real driver does.
    Derive(DeriveKeys<'a>),
}

pub struct PqEndpoint<'a> {
    cfg: XferConfig,
    build: BuildParams,
    ops: Option<Rc<dyn CryptoOps>>,
    keys: KeySource<'a>,
    auth_failure_max: u8,
    machine: Option<Xfer>,
    integ: Option<Integ>,
    /// F4 returned ABORT, or was wiped at DONE: nothing more is wrapped.
    integ_done: bool,
}

impl<'a> PqEndpoint<'a> {
    pub fn new(
        cfg: XferConfig,
        build: BuildParams,
        ops: Option<Rc<dyn CryptoOps>>,
        keys: KeySource<'a>,
        auth_failure_max: u8,
    ) -> PqEndpoint<'a> {
        PqEndpoint { cfg, build, ops, keys, auth_failure_max, machine: None, integ: None, integ_done: false }
    }

    pub fn machine(&self) -> Option<&Xfer> {
        self.machine.as_ref()
    }

    pub fn start_initiator(&mut self, server: &Endpoint, request: &Packet, now_ms: u32) -> Result<Vec<Action>> {
        let (m, acts) = Xfer::start_initiator(&self.cfg, server, request, now_ms, &self.build)?;
        self.machine = Some(m);
        self.perform(acts)
    }

    /// Responder: the request decision, then the machine, or the refusal.
    pub fn handle_request(
        &mut self,
        source: &Endpoint,
        request: &Packet,
        facts: &RequestFacts,
        now_ms: u32,
    ) -> Result<Vec<Action>> {
        match request_decide(request, &self.build, facts)? {
            Decision::Refuse { error_code } => {
                Ok(vec![Action::Send { dest: source.clone(), packet: error_packet(error_code) }])
            }
            Decision::Proceed { send_oack, agreed } => {
                if agreed.pq == 1 {
                    self.key(&agreed)?;
                }
                let (m, acts) = Xfer::start_responder(&self.cfg, source, &agreed, send_oack, now_ms, &self.build)?;
                self.machine = Some(m);
                self.perform(acts)
            }
        }
    }

    /// A datagram from `source`, decoded or not.
    pub fn datagram(
        &mut self,
        now_ms: u32,
        source: &Endpoint,
        decoded: std::result::Result<Packet, DecodeError>,
    ) -> Result<Vec<Action>> {
        let m = self.machine.as_ref().ok_or(PqtError::State)?;
        let (cls, reply) = m.tid_check(source)?;
        if cls == TidClass::Foreign {
            return Ok(reply.into_iter().collect());
        }
        let kind = match (self.integ.as_mut(), self.integ_done) {
            (Some(g), false) => {
                let (verdict, plain) = match &decoded {
                    Ok(p) => g.unwrap(p)?,
                    Err(_) => (g.note_malformed()?, None),
                };
                match verdict {
                    Verdict::Drop => return Ok(vec![]),
                    Verdict::Abort => {
                        self.integ_done = true;
                        EventKind::Cancel { code: 2 }
                    }
                    Verdict::Pass => EventKind::Packet { source: source.clone(), packet: plain.unwrap() },
                }
            }
            _ => match decoded {
                Ok(packet) => EventKind::Packet { source: source.clone(), packet },
                Err(decode_error) => EventKind::Malformed { source: source.clone(), decode_error },
            },
        };
        self.step(&Event::new(now_ms, kind))
    }

    pub fn step(&mut self, ev: &Event) -> Result<Vec<Action>> {
        let acts = self.machine.as_mut().ok_or(PqtError::State)?.step(ev)?;
        self.perform(acts)
    }

    /// Key F4 for this transfer.
    fn key(&mut self, agreed: &Agreed) -> Result<()> {
        if self.integ.is_some() {
            return Ok(());
        }
        let keys = match &mut self.keys {
            KeySource::None => return Ok(()),
            KeySource::Fixed(k) => k.clone(),
            KeySource::Derive(f) => f(agreed)?,
        };
        let ops = self.ops.clone().ok_or(PqtError::InvalidArgument)?;
        self.integ = Some(Integ::new(ops, &keys, self.auth_failure_max));
        Ok(())
    }

    /// Wrap each SEND once F4 is keyed and live; key F4 at a NEGOTIATED with
    /// pq 1, before any later SEND in the list; wipe it at DONE.
    fn perform(&mut self, acts: Vec<Action>) -> Result<Vec<Action>> {
        let mut out = Vec::with_capacity(acts.len());
        for a in acts {
            if let Action::Negotiated { agreed } = &a
                && agreed.pq == 1 {
                    self.key(agreed)?;
                }
            let a = match (a, self.integ.as_ref(), self.integ_done) {
                (Action::Send { dest, packet }, Some(g), false) => Action::Send { dest, packet: g.wrap(&packet)? },
                (a, _, _) => a,
            };
            if matches!(a, Action::Done { .. }) && !self.integ_done
                && let Some(g) = self.integ.as_mut() {
                    g.wipe(); // PQT-REQ-311: F4's keys at DONE
                    self.integ_done = true;
                }
            out.push(a);
        }
        Ok(out)
    }
}
