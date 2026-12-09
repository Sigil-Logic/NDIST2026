//! `cargo test` runs the whole trace corpus: every trace must conform.

mod runner;

#[test]
fn every_trace_in_the_corpus_conforms() {
    assert_eq!(runner::main(vec![]), 0, "some traces do not conform; run the run_traces example with -v");
}
