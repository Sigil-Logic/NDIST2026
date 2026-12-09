//! Run the PQ-TFTP trace corpus against the Rust implementation.
//!
//!     cargo run --release --example run_traces -- [-v] [--corpus DIR] [ID-or-glob ...]

#[path = "../tests/runner/mod.rs"]
mod runner;

fn main() {
    std::process::exit(runner::main(std::env::args().skip(1).collect()));
}
