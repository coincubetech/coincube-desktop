//! Opt-in benchmark harness for the Option B post-quantum candidates
//! (`docs/BENCH-pq-envelope-v2.md`, CDSK-78).
//!
//! ```text
//! cargo test -p coincube-core --features pq-kat --release pq_bench -- --ignored --nocapture
//! ```
//!
//! It prints the Markdown tables the report records. Per operation it
//! measures wall-clock latency, peak heap growth (a counting global
//! allocator local to this test binary) and peak stack depth (the operation
//! runs on a thread whose stack is a buffer this harness owns and paints).
//!
//! Every implementation measured is the test-only reference code under
//! `tests/pq_kat/`: SLH-DSA-SHA2-256s (`slh.rs`), Classic McEliece
//! `mceliece8192128`, `mceliece6960119f` and `mceliece348864f`
//! (`mceliece.rs`), and the FrodoKEM-1344 fallback (`frodo.rs`). The feature
//! adds no dependency, so these are pinned by the commit itself.
#![cfg(feature = "pq-kat")]

#[path = "pq_kat/frodo.rs"]
#[allow(dead_code)]
mod frodo;
#[path = "pq_kat/keccak.rs"]
#[allow(dead_code)]
mod keccak;
#[path = "pq_kat/mceliece.rs"]
#[allow(dead_code)]
mod mceliece;
#[path = "pq_kat/slh.rs"]
mod slh;

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha512};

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

/// Runs a closure on a thread whose stack is a heap buffer owned by the
/// caller. The buffer is filled with a marker before the thread starts and
/// read after the thread has been joined, so the stack depth is measured
/// without ever touching memory outside a live allocation and without
/// probing past a guard page.
#[cfg(unix)]
mod painted_stack {
    use std::alloc::{alloc, dealloc, Layout};
    use std::ffi::c_void;
    use std::os::raw::c_int;
    use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

    const STACK_SIZE: usize = 8 << 20;
    /// Covers every page size in use (4, 16 and 64 KiB); `pthread_attr_setstack`
    /// wants a page-aligned stack on some platforms.
    const STACK_ALIGN: usize = 64 << 10;
    /// Bytes at the low end that must stay untouched: there is no guard page
    /// under a caller-supplied stack, so near-exhaustion is a hard failure.
    const RESERVE: usize = 64 << 10;
    const FILL: u8 = 0xa5;

    /// Opaque storage at least as large and as aligned as any supported
    /// platform's `pthread_attr_t` (64 bytes on 64-bit macOS and Linux).
    #[repr(C, align(16))]
    struct Attr([u8; 256]);

    /// `pthread_t`: a pointer on macOS, an unsigned long on Linux.
    type Thread = usize;

    extern "C" {
        fn pthread_attr_init(attr: *mut Attr) -> c_int;
        fn pthread_attr_setstack(attr: *mut Attr, stack: *mut c_void, size: usize) -> c_int;
        fn pthread_attr_destroy(attr: *mut Attr) -> c_int;
        fn pthread_create(
            thread: *mut Thread,
            attr: *const Attr,
            start: extern "C" fn(*mut c_void) -> *mut c_void,
            arg: *mut c_void,
        ) -> c_int;
        fn pthread_join(thread: Thread, value: *mut *mut c_void) -> c_int;
    }

    struct Job<F, R> {
        op: Option<F>,
        result: Option<std::thread::Result<R>>,
    }

    extern "C" fn trampoline<F: FnOnce() -> R, R>(arg: *mut c_void) -> *mut c_void {
        // SAFETY: `arg` is the `Job<F, R>` that `run` keeps alive, and does
        // not touch, until `pthread_join` has returned.
        let job = unsafe { &mut *arg.cast::<Job<F, R>>() };
        if let Some(op) = job.op.take() {
            // A panic must not unwind into the C frames below this one.
            job.result = Some(catch_unwind(AssertUnwindSafe(op)));
        }
        std::ptr::null_mut()
    }

    /// Runs `op` to completion on a painted stack and returns its result with
    /// the deepest stack use in bytes, counted from the top of that stack
    /// (so it includes the thread's own start-up frames).
    pub fn run<F: FnOnce() -> R + Send, R: Send>(op: F) -> (R, Option<usize>) {
        let layout = Layout::from_size_align(STACK_SIZE, STACK_ALIGN).expect("valid stack layout");
        // SAFETY: `layout` has a nonzero size.
        let base = unsafe { alloc(layout) };
        assert!(!base.is_null(), "stack allocation failed");
        // SAFETY: `base` points to `STACK_SIZE` writable bytes just allocated.
        unsafe { std::ptr::write_bytes(base, FILL, STACK_SIZE) };

        let mut job = Job {
            op: Some(op),
            result: None,
        };
        let mut attr = Attr([0; 256]);
        let mut thread: Thread = 0;
        // SAFETY: `attr` is large and aligned enough for `pthread_attr_t`;
        // the stack range is one live allocation that nothing else uses
        // until the thread has been joined; `job` outlives the thread because
        // this function joins before returning (it aborts if it cannot), which
        // is also why `op` may borrow from the caller without being `'static`.
        unsafe {
            assert_eq!(pthread_attr_init(&mut attr), 0, "pthread_attr_init");
            assert_eq!(
                pthread_attr_setstack(&mut attr, base.cast(), STACK_SIZE),
                0,
                "pthread_attr_setstack"
            );
            let created = pthread_create(
                &mut thread,
                &attr,
                trampoline::<F, R>,
                (&mut job as *mut Job<F, R>).cast(),
            );
            pthread_attr_destroy(&mut attr);
            assert_eq!(created, 0, "pthread_create");
            if pthread_join(thread, std::ptr::null_mut()) != 0 {
                std::process::abort();
            }
        }
        // SAFETY: the thread has exited, so the allocation is exclusively
        // ours again, and every byte of it was initialized by the fill.
        let untouched = unsafe { std::slice::from_raw_parts(base, STACK_SIZE) }
            .iter()
            .take_while(|byte| **byte == FILL)
            .count();
        // SAFETY: `base` came from `alloc` with this same layout, and no
        // reference into it is live.
        unsafe { dealloc(base, layout) };
        assert!(untouched >= RESERVE, "the benchmark stack was exhausted");
        match job.result.expect("the benchmark thread ran") {
            Ok(result) => (result, Some(STACK_SIZE - untouched)),
            Err(panic) => resume_unwind(panic),
        }
    }
}

/// Platforms without POSIX threads run the operation on an ordinary thread
/// and report no stack figure.
#[cfg(not(unix))]
mod painted_stack {
    pub fn run<F: FnOnce() -> R + Send, R: Send>(op: F) -> (R, Option<usize>) {
        let result = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(8 << 20)
                .spawn_scoped(scope, op)
                .expect("spawn the measuring thread")
                .join()
        });
        match result {
            Ok(result) => (result, None),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }
}

struct Sample {
    elapsed: Duration,
    heap: usize,
    stack: Option<usize>,
}

/// Runs `op` once and reports its latency, peak heap growth and peak stack
/// depth. Thread creation and stack painting are outside the timed region.
fn measure<R: Send>(op: impl FnOnce() -> R + Send) -> (R, Sample) {
    static MEASURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = MEASURE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let ((out, elapsed, heap), stack) = painted_stack::run(move || {
        let baseline = LIVE.load(Ordering::Relaxed);
        PEAK.store(baseline, Ordering::Relaxed);
        let start = Instant::now();
        let out = black_box(op());
        let elapsed = start.elapsed();
        let heap = PEAK.load(Ordering::Relaxed).saturating_sub(baseline);
        (out, elapsed, heap)
    });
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
    stack: Option<usize>,
}

fn summarize(mut samples: Vec<Sample>) -> Summary {
    samples.sort_by_key(|sample| sample.elapsed);
    Summary {
        median: samples[samples.len() / 2].elapsed,
        min: samples[0].elapsed,
        max: samples[samples.len() - 1].elapsed,
        heap: samples.iter().map(|s| s.heap).max().unwrap_or(0),
        stack: samples.iter().filter_map(|s| s.stack).max(),
    }
}

const TABLE_HEAD: &str =
    "| Operation | Runs | Median ms | Min ms | Max ms | Peak heap B | Peak stack B |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: |";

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
        summary
            .stack
            .map_or_else(|| "n/a".to_string(), |stack| stack.to_string())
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

    println!("### SLH-DSA-SHA2-256s\n");
    println!(
        "Public key {} B, secret key {} B, signature {} B.\n",
        slh::PUBLIC_KEY_LEN,
        slh::SECRET_KEY_LEN,
        signature.len()
    );
    println!("{TABLE_HEAD}");
    row("keygen", KEYGEN_RUNS, &keygen);
    row("sign (deterministic, 512 B message)", SIGN_RUNS, &sign);
    row("verify", VERIFY_RUNS, &verify);
    println!();
}

/// A reproducible byte stream standing in for the operating system's RNG.
fn stream(label: &str, run: usize) -> keccak::Shake {
    let mut shake = keccak::Shake::shake256();
    shake
        .absorb(label.as_bytes())
        .absorb(&(run as u64).to_be_bytes());
    shake
}

fn bench_mceliece(params: &mceliece::Params, role: &str, keygen_runs: usize) {
    const KEM_RUNS: usize = 20;
    let mut keys = None;
    let mut attempts = Vec::new();
    let keygen = summarize(
        (0..keygen_runs)
            .map(|run| {
                let mut delta = [0u8; 32];
                stream(params.name, run).squeeze(&mut delta);
                let (pair, sample) = measure(|| params.seeded_keygen(&delta));
                attempts.push(pair.attempts);
                keys = Some(pair);
                sample
            })
            .collect(),
    );
    let keys = keys.expect("at least one key generation ran");

    let mut sealed = None;
    let encaps = summarize(
        (0..KEM_RUNS)
            .map(|run| {
                let mut random = stream("encaps", run);
                let (out, sample) =
                    measure(|| params.encaps(&keys.public_key, &mut |buf| random.squeeze(buf)));
                sealed = Some(out);
                sample
            })
            .collect(),
    );
    let sealed = sealed.expect("at least one encapsulation ran");
    let decaps = summarize(
        (0..KEM_RUNS)
            .map(|_| {
                let (secret, sample) =
                    measure(|| params.decaps(&keys.secret_key, &sealed.ciphertext));
                assert_eq!(secret, sealed.shared_secret, "benchmark round trip");
                sample
            })
            .collect(),
    );
    // What a binding verifier does with a received public key (section 3.1).
    let hash = summarize(
        (0..KEM_RUNS)
            .map(|_| measure(|| Sha512::digest(&keys.public_key)).1)
            .collect(),
    );

    println!("### {} ({})\n", params.name, role);
    println!(
        "Public key {} B, secret key {} B, ciphertext {} B, shared secret {} B.",
        keys.public_key.len(),
        keys.secret_key.len(),
        sealed.ciphertext.len(),
        sealed.shared_secret.len()
    );
    println!(
        "Seeds tried per key generation over {} runs: min {}, max {}, mean {:.2} (each run in order: {:?}).\n",
        keygen_runs,
        attempts.iter().min().expect("runs"),
        attempts.iter().max().expect("runs"),
        attempts.iter().sum::<u32>() as f64 / keygen_runs as f64,
        attempts
    );
    println!("{TABLE_HEAD}");
    row("seeded keygen (all retries)", keygen_runs, &keygen);
    row("encaps", KEM_RUNS, &encaps);
    row("decaps", KEM_RUNS, &decaps);
    row("SHA-512 of the public key", KEM_RUNS, &hash);
    println!();
}

fn bench_frodo(params: &frodo::Params) {
    const RUNS: usize = 20;
    let mut keys = None;
    let keygen = summarize(
        (0..RUNS)
            .map(|run| {
                let mut seed = vec![0u8; params.keygen_seed_len()];
                stream(params.name, run).squeeze(&mut seed);
                let (pair, sample) = measure(|| params.keygen(&seed));
                keys = Some(pair);
                sample
            })
            .collect(),
    );
    let (public_key, secret_key) = keys.expect("at least one key generation ran");
    let mut sealed = None;
    let encaps = summarize(
        (0..RUNS)
            .map(|run| {
                let mut mu = vec![0u8; params.encaps_seed_len()];
                stream("mu", run).squeeze(&mut mu);
                let (out, sample) = measure(|| params.encaps(&public_key, &mu));
                sealed = Some(out);
                sample
            })
            .collect(),
    );
    let (ciphertext, shared_secret) = sealed.expect("at least one encapsulation ran");
    let decaps = summarize(
        (0..RUNS)
            .map(|_| {
                let (secret, sample) = measure(|| params.decaps(&secret_key, &ciphertext));
                assert_eq!(secret, shared_secret, "benchmark round trip");
                sample
            })
            .collect(),
    );

    println!("### {} (fallback candidate)\n", params.name);
    println!(
        "Public key {} B, secret key {} B, ciphertext {} B, shared secret {} B.\n",
        public_key.len(),
        secret_key.len(),
        ciphertext.len(),
        shared_secret.len()
    );
    println!("{TABLE_HEAD}");
    row("keygen", RUNS, &keygen);
    row("encaps", RUNS, &encaps);
    row("decaps", RUNS, &decaps);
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
    bench_slh();
    bench_mceliece(&mceliece::MCELIECE_6960119F, "candidate", 10);
    bench_mceliece(&mceliece::MCELIECE_348864F, "candidate", 10);
    bench_mceliece(
        &mceliece::MCELIECE_8192128,
        "spec KEM profile 0001, non-f",
        16,
    );
    bench_frodo(&frodo::FRODO_1344_SHAKE);
    bench_frodo(&frodo::FRODO_1344_AES);
}

/// The stack probe sees a frame of known size and separates it from a
/// shallow call, and the heap counter sees an allocation of known size.
#[test]
fn pq_bench_probes_measure_known_usage() {
    #[inline(never)]
    fn deep() -> u8 {
        let mut frame = [0u8; 256 << 10];
        for (i, byte) in frame.iter_mut().enumerate() {
            *byte = i as u8;
        }
        black_box(&mut frame);
        frame[frame.len() - 1]
    }
    let (_, shallow) = measure(|| black_box(1u8));
    let (_, with_frame) = measure(deep);
    let (_, with_heap) = measure(|| black_box(vec![1u8; 1 << 20]).len());
    assert!(shallow.heap < 64 << 10, "shallow heap {}", shallow.heap);
    assert!(with_heap.heap >= 1 << 20, "heap {}", with_heap.heap);
    if let (Some(shallow), Some(deep)) = (shallow.stack, with_frame.stack) {
        assert!(shallow < 64 << 10, "shallow stack {}", shallow);
        // The frame alone is 256 KiB; the two calls share start-up frames.
        assert!(deep >= 256 << 10, "deep stack {}", deep);
        assert!(deep >= shallow + (192 << 10), "deep stack {}", deep);
    }
}
