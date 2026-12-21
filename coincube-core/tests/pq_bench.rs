//! Opt-in benchmark harness for the Option B post-quantum candidates
//! (`docs/BENCH-pq-envelope-v2.md`, CDSK-78).
//!
//! ```text
//! cargo test -p coincube-core --features pq-kat --release pq_bench -- --ignored --nocapture
//! ```
//!
//! It prints the Markdown tables the report records. Per operation it
//! measures wall-clock latency, peak heap growth (a counting global
//! allocator local to this test binary) and peak stack depth (a painted
//! region below the caller's frame on a dedicated thread).
//!
//! Only SLH-DSA-SHA2-256s can be measured today: it is the one candidate with
//! an implementation in the locked dependency graph (the test-only reference
//! code in `tests/pq_kat/slh.rs`). The KEM candidates are listed with their
//! specified sizes and marked unmeasured until a pinned implementation can be
//! added behind this same feature.
#![cfg(feature = "pq-kat")]

#[path = "pq_kat/slh.rs"]
mod slh;

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Counts live heap bytes and their high-water mark for this test binary.
struct CountingAllocator;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is forwarded unchanged to `System`, which upholds the
// `GlobalAlloc` contract; the counters are bookkeeping only.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: `ptr` came from `alloc` above with this same layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

const STACK_SIZE: usize = 32 << 20;
/// Stack bytes painted below the measuring frame.
const PAINT: usize = 8 << 20;
/// Unpainted gap that keeps the measuring frame itself out of the region.
const GAP: usize = 4096;
const FILL: u8 = 0xa5;

struct Sample {
    elapsed: Duration,
    heap: usize,
    stack: usize,
}

/// Runs `op` once and reports its latency, peak heap growth and peak stack
/// depth. Must run on a thread whose stack is at least `STACK_SIZE`.
#[inline(never)]
fn measure<R>(op: impl FnOnce() -> R) -> (R, Sample) {
    let anchor = 0u8;
    let top = black_box(&anchor as *const u8 as usize) - GAP;
    let bottom = top - PAINT;
    for address in bottom..top {
        // SAFETY: `[bottom, top)` lies inside this thread's own stack
        // mapping (the thread was spawned with `STACK_SIZE`, far larger than
        // `PAINT + GAP`) and strictly below every live frame, so no Rust
        // object occupies it. Volatile writes keep the fill from being elided.
        unsafe { std::ptr::write_volatile(address as *mut u8, FILL) };
    }
    let baseline = LIVE.load(Ordering::Relaxed);
    PEAK.store(baseline, Ordering::Relaxed);
    let start = Instant::now();
    let out = black_box(op());
    let elapsed = start.elapsed();
    let heap = PEAK.load(Ordering::Relaxed) - baseline;
    let lowest_touched = (bottom..top).find(|address| {
        // SAFETY: same region as above; it was fully initialized by the fill.
        unsafe { std::ptr::read_volatile(*address as *const u8) != FILL }
    });
    // Depth is counted from the measuring frame, so it includes the gap.
    let stack = lowest_touched.map_or(GAP, |address| top - address + GAP);
    (
        out,
        Sample {
            elapsed,
            heap,
            stack,
        },
    )
}

struct Summary {
    median: Duration,
    min: Duration,
    max: Duration,
    heap: usize,
    stack: usize,
}

fn summarize(mut samples: Vec<Sample>) -> Summary {
    samples.sort_by_key(|sample| sample.elapsed);
    Summary {
        median: samples[samples.len() / 2].elapsed,
        min: samples[0].elapsed,
        max: samples[samples.len() - 1].elapsed,
        heap: samples.iter().map(|s| s.heap).max().unwrap_or(0),
        stack: samples.iter().map(|s| s.stack).max().unwrap_or(0),
    }
}

fn row(operation: &str, runs: usize, summary: &Summary) {
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    println!(
        "| {} | {} | {:.3} | {:.3} | {:.3} | {} | {} |",
        operation,
        runs,
        ms(summary.median),
        ms(summary.min),
        ms(summary.max),
        summary.heap,
        summary.stack
    );
}

fn bench_slh() {
    const KEYGEN_RUNS: usize = 10;
    const SIGN_RUNS: usize = 10;
    const VERIFY_RUNS: usize = 100;
    // A message the size of a signing-rail unsigned blob with a small PSBT.
    let message = vec![0x5au8; 512];

    let mut keys = None;
    let keygen = summarize(
        (0..KEYGEN_RUNS)
            .map(|i| {
                let seed = [i as u8 + 1; slh::N];
                let (pair, sample) = measure(|| slh::KeyPair::from_seeds(&seed, &seed, &seed));
                keys = Some(pair);
                sample
            })
            .collect(),
    );
    let keys = keys.expect("at least one key generation ran");
    let public = keys.public();

    let mut signature = Vec::new();
    let sign = summarize(
        (0..SIGN_RUNS)
            .map(|_| {
                let (sig, sample) = measure(|| keys.sign(&message));
                signature = sig;
                sample
            })
            .collect(),
    );
    let verify = summarize(
        (0..VERIFY_RUNS)
            .map(|_| {
                let (ok, sample) = measure(|| slh::verify(&public, &message, &signature));
                assert!(ok, "benchmark signature must verify");
                sample
            })
            .collect(),
    );

    println!("### SLH-DSA-SHA2-256s (test-only reference implementation)\n");
    println!(
        "Public key {} B, secret key {} B, signature {} B.\n",
        slh::PUBLIC_KEY_LEN,
        slh::SECRET_KEY_LEN,
        signature.len()
    );
    println!("| Operation | Runs | Median ms | Min ms | Max ms | Peak heap B | Peak stack B |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
    row("keygen", KEYGEN_RUNS, &keygen);
    row("sign (deterministic, 512 B message)", SIGN_RUNS, &sign);
    row("verify", VERIFY_RUNS, &verify);
    println!();
}

/// KEM parameter sets the report must cover. Sizes are the constants of each
/// parameter set's specification; nothing here is measured.
const KEM_CANDIDATES: [(&str, &str, usize, usize, usize); 4] = [
    (
        "mceliece6960119f",
        "primary candidate",
        1_047_319,
        13_948,
        194,
    ),
    ("mceliece348864f", "primary candidate", 261_120, 6_492, 96),
    (
        "mceliece8192128",
        "current spec profile 0001",
        1_357_824,
        14_120,
        208,
    ),
    (
        "FrodoKEM-1344",
        "fallback candidate",
        21_520,
        43_088,
        21_632,
    ),
];

fn list_unmeasured_kems() {
    println!("### KEM candidates (sizes from the specifications; NOT MEASURED)\n");
    println!("| Parameter set | Role | Public key B | Secret key B | Ciphertext B | Latency, heap, stack |");
    println!("| --- | --- | ---: | ---: | ---: | --- |");
    for (name, role, public, secret, ciphertext) in KEM_CANDIDATES {
        println!(
            "| {} | {} | {} | {} | {} | not measured: no implementation in the locked dependency graph |",
            name, role, public, secret, ciphertext
        );
    }
    println!();
}

#[test]
#[ignore = "benchmark; run with --release -- --ignored --nocapture"]
fn pq_bench_report() {
    println!("\n## pq_bench output\n");
    println!(
        "Host: {} {}, {} logical CPUs, {} build.\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::thread::available_parallelism().map_or(0, usize::from),
        if cfg!(debug_assertions) {
            "UNOPTIMIZED (numbers are not reportable)"
        } else {
            "optimized"
        }
    );
    std::thread::Builder::new()
        .stack_size(STACK_SIZE)
        .spawn(bench_slh)
        .expect("spawn the measuring thread")
        .join()
        .expect("benchmark thread panicked");
    list_unmeasured_kems();
}
