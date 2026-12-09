//! The SAW harness: the F4 logic (src/logic.rs, included unchanged) with a provider whose
//! operations SAW replaces by assumed specifications in terms of the model's uninterpreted `mac`
//! (f4.saw).  Each `pub fn` below calls one logic function; f4.saw proves it equal to the model.
#![allow(dead_code)]

#[path = "../src/logic.rs"]
pub mod logic;

use logic::{Out, Provider, State};

/// A stand-in provider.  The bodies are never run in a proof: f4.saw overrides every method.
pub struct SawMac;

impl Provider for SawMac {
    type Payload = [u8];
    #[inline(never)]
    fn mac_data(&self, _k: &[u8; 32], _b: u16, _p: &[u8], _out: &mut [u8; 32]) -> bool {
        true
    }
    #[inline(never)]
    fn mac_ack(&self, _k: &[u8; 32], _b: u16, _out: &mut [u8; 32]) -> bool {
        true
    }
    #[inline(never)]
    fn verify_data(&self, _k: &[u8; 32], _b: u16, _p: &[u8], _t: &[u8]) -> u8 {
        0
    }
    #[inline(never)]
    fn verify_ack(&self, _k: &[u8; 32], _b: u16, _t: &[u8]) -> u8 {
        0
    }
    #[inline(never)]
    fn wipe(&self, _k: &mut [u8; 32]) {}
}

pub fn init(kd: &[u8; 32], ka: &[u8; 32], m: u8) -> (u8, State) {
    logic::init(kd, ka, m)
}

pub fn wrap(s: &State, op: u16, block: u16, payload: &[u8]) -> Out {
    logic::wrap(&SawMac, s, op, block, payload)
}

pub fn unwrap(s: &mut State, op: u16, block: u16, payload: &[u8], tag: &[u8]) -> Out {
    logic::unwrap(&SawMac, s, op, block, payload, tag)
}

pub fn note_malformed(s: &mut State) -> Out {
    logic::note_malformed(s)
}

pub fn wipe(s: &mut State) {
    logic::wipe(&SawMac, s)
}
