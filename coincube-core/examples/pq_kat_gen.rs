//! CDSK-78: regenerate or re-check `docs/testdata/pq_envelope_v2_kat.json`.
//!
//! ```text
//! cargo run -p coincube-core --features pq-kat --release --example pq_kat_gen            # write
//! cargo run -p coincube-core --features pq-kat --release --example pq_kat_gen -- --check # re-sign all, compare
//! ```
//!
//! Every SLH-DSA signature is recomputed in deterministic mode, so a write
//! from an unchanged tree reproduces the committed file byte for byte.
// The fixture's `serde_json::json!` literal nests deeper than the default limit.
#![recursion_limit = "256"]

#[path = "../tests/pq_support/mod.rs"]
mod pq_support;

use pq_support::kat::{self, Signatures};

fn main() {
    let check = std::env::args().any(|a| a == "--check");
    let built = kat::build(&Signatures::Fresh);
    let mut text = serde_json::to_string_pretty(&built.json).expect("serialize fixture");
    text.push('\n');
    if check {
        let current = std::fs::read_to_string(kat::FIXTURE_PATH).expect("read fixture");
        if current != text {
            eprintln!("{} differs from freshly signed vectors", kat::FIXTURE_PATH);
            std::process::exit(1);
        }
        println!(
            "{}: all vectors and signatures reproduce",
            kat::FIXTURE_PATH
        );
    } else {
        std::fs::write(kat::FIXTURE_PATH, text).expect("write fixture");
        println!("wrote {}", kat::FIXTURE_PATH);
    }
}
