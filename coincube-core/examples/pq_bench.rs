//! CDSK-78 opt-in benchmark harness for the post-quantum envelope v2 candidate.
//!
//! ```text
//! cargo run -p coincube-core --features pq-kat --release --example pq_bench [-- --iterations N]
//! ```
//!
//! Prints a Markdown report: target hardware, then per operation the latency
//! (median/min/max over N runs after one warm-up), peak heap above the
//! pre-operation baseline (counting global allocator) and peak stack (the
//! smallest thread stack, found by binary search in child processes, on
//! which the operation completes without overflowing). Sizes are exact
//! encoded lengths. KEM rows without a pinned implementation are reported
//! as not measured rather than estimated. Inputs are synthetic.
//! See docs/PQ_ENVELOPE_V2_BENCHMARKS.md.
// The fixture's `serde_json::json!` literal nests deeper than the default limit.
#![recursion_limit = "256"]

#[path = "../tests/pq_support/mod.rs"]
mod pq_support;

use pq_support::envelope::{self, *};
use pq_support::kat::{self, Signatures};
use pq_support::slh_dsa;
use std::alloc::{GlobalAlloc, Layout, System};
use std::convert::TryInto;
use std::hint::black_box;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwards the caller's layout contract to the system allocator.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: `p` was allocated by `alloc` above with this layout.
        unsafe { System.dealloc(p, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Fixed synthetic inputs for every measured operation.
struct Inputs {
    built: kat::Built,
    desktop_seeds: [u8; 96],
    desktop_sk: [u8; 128],
    desktop_pk: [u8; 64],
    binding_msg: Vec<u8>,
    binding_sig: Vec<u8>,
    rail_hdr: Header,
    psbt: Vec<u8>,
    custody_hdr: Header,
    owner_sk: [u8; 128],
    descriptor: Vec<u8>,
}

fn hexf(fx: &serde_json::Value, ptr: &str) -> Vec<u8> {
    pq_support::codec::from_hex(fx.pointer(ptr).and_then(|v| v.as_str()).expect(ptr)).expect(ptr)
}

fn inputs() -> Inputs {
    let text = std::fs::read_to_string(kat::FIXTURE_PATH).expect("read KAT fixture");
    let fx: serde_json::Value = serde_json::from_str(&text).expect("fixture JSON");
    let built = kat::build(&Signatures::VerifiedFrom(&fx));
    let desktop_sk: [u8; 128] = hexf(&fx, "/keys/desktop-qa/slh_secret_key")
        .try_into()
        .unwrap();
    let desktop_pk: [u8; 64] = hexf(&fx, "/keys/desktop-qa/slh_public_key")
        .try_into()
        .unwrap();
    let rail_hdr = open_header(&built, true);
    let custody_hdr = open_header(&built, false);
    Inputs {
        desktop_seeds: hexf(&fx, "/keys/desktop-qa/slh_seeds").try_into().unwrap(),
        desktop_sk,
        desktop_pk,
        binding_msg: binding_slh_message(&hexf(&fx, "/bindings/desktop-qa/B")),
        binding_sig: hexf(&fx, "/bindings/desktop-qa/slh_signature"),
        rail_hdr,
        psbt: hexf(&fx, "/rail_envelope/plaintext"),
        custody_hdr,
        owner_sk: hexf(&fx, "/keys/owner-qa/slh_secret_key")
            .try_into()
            .unwrap(),
        descriptor: hexf(&fx, "/custody_envelope/plaintext"),
        built,
    }
}

fn open_ctx<'a>(b: &kat::Built, rail: bool, decaps: KemDecaps<'a>) -> OpenContext<'a> {
    let (s, r) = if rail {
        (kat::DESKTOP, kat::SIGNER)
    } else {
        (kat::OWNER, kat::OWNER)
    };
    OpenContext {
        trusted_n: b.n,
        cube_id: kat::CUBE_ID,
        outer_scheme_id: None,
        sender: b.pin(s),
        recipient: b.pin(r),
        expected_t: if rail { b.t } else { [0u8; 64] },
        last_sequence: 0,
        rail_key: Some(b.rail_key.clone()),
        custody: Some(CustodyOpenKeys {
            secp_sk: b.owner_secp_sk,
            decaps,
        }),
    }
}

fn open_header(b: &kat::Built, rail: bool) -> Header {
    let decaps = kat::kem_decaps_stand_in(b.kem_ct, b.ss_pq);
    let ctx = open_ctx(b, rail, &decaps);
    let blob = if rail { &b.rail_blob } else { &b.custody_blob };
    envelope::open(blob, &ctx).expect("fixture opens").header
}

const OPS: &[(&str, &str)] = &[
    (
        "slh_keygen",
        "SLH-DSA-SHA2-256s keygen_internal from 96-byte seed",
    ),
    (
        "slh_sign",
        "SLH-DSA-SHA2-256s deterministic sign (binding record)",
    ),
    ("slh_verify", "SLH-DSA-SHA2-256s verify (binding record)"),
    ("rail_seal", "SIGNING_PSK_V2 seal incl. SLH sign (PSBT)"),
    ("rail_open", "SIGNING_PSK_V2 open incl. SLH verify"),
    (
        "custody_seal_ex_kem",
        "CUSTODY seal excl. McEliece encaps, incl. ECDH + SLH sign",
    ),
    (
        "custody_open_ex_kem",
        "CUSTODY open excl. McEliece decaps, incl. ECDH + SLH verify",
    ),
    (
        "stack_calibration_256k",
        "Harness self-check: touches a 256 KiB stack array",
    ),
];

#[inline(never)]
fn stack_calibration() {
    let a = [0x5au8; 256 * 1024];
    black_box(&a);
}

fn run_op(name: &str, i: &Inputs) {
    match name {
        "slh_keygen" => {
            black_box(slh_dsa::keygen_from_seeds(black_box(&i.desktop_seeds)));
        }
        "slh_sign" => {
            black_box(slh_dsa::sign_deterministic(
                black_box(&i.binding_msg),
                &i.desktop_sk,
            ));
        }
        "slh_verify" => {
            assert!(slh_dsa::verify(
                black_box(&i.binding_msg),
                &i.binding_sig,
                &i.desktop_pk
            ));
        }
        "rail_seal" => {
            let sign = slh_signer(&i.desktop_sk);
            let t = rail_seal(
                &i.rail_hdr,
                &i.built.rail_key,
                &[7u8; 12],
                black_box(&i.psbt),
                &sign,
            );
            black_box(t.blob);
        }
        "rail_open" => {
            let decaps = kat::kem_decaps_stand_in(i.built.kem_ct, i.built.ss_pq);
            let ctx = open_ctx(&i.built, true, &decaps);
            black_box(envelope::open(black_box(&i.built.rail_blob), &ctx).expect("opens"));
        }
        "custody_seal_ex_kem" => {
            let sign = slh_signer(&i.owner_sk);
            let inputs = CustodyInputs {
                kem_ct: i.built.kem_ct,
                ss_pq: i.built.ss_pq,
                ephemeral_sk: secret_key(&[0x42; 32]),
                nonce: [9u8; 12],
            };
            let pk = public_key(&owner_secp_pk(i));
            let t = custody_seal(
                &i.custody_hdr,
                &pk,
                &inputs,
                black_box(&i.descriptor),
                &sign,
            );
            black_box(t.blob);
        }
        "custody_open_ex_kem" => {
            let decaps = kat::kem_decaps_stand_in(i.built.kem_ct, i.built.ss_pq);
            let ctx = open_ctx(&i.built, false, &decaps);
            black_box(envelope::open(black_box(&i.built.custody_blob), &ctx).expect("opens"));
        }
        "stack_calibration_256k" => stack_calibration(),
        "noop" => {}
        other => panic!("unknown op {}", other),
    }
}

fn owner_secp_pk(i: &Inputs) -> Vec<u8> {
    let secp = miniscript::bitcoin::secp256k1::Secp256k1::signing_only();
    miniscript::bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &i.built.owner_secp_sk)
        .serialize()
        .to_vec()
}

fn sh(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unavailable".to_string())
}

fn hardware() -> Vec<(&'static str, String)> {
    let mut v = vec![
        (
            "OS",
            format!("{} {}", sh("uname", &["-s"]), sh("uname", &["-r"])),
        ),
        ("Arch", sh("uname", &["-m"])),
    ];
    if cfg!(target_os = "macos") {
        // Allowlisted fields only: never copy serial numbers or UUIDs into a
        // checked-in report.
        let profile = sh("system_profiler", &["SPHardwareDataType"]);
        for key in [
            "Model Name",
            "Model Identifier",
            "Chip",
            "Total Number of Cores",
            "Memory",
        ] {
            let value = profile
                .lines()
                .filter_map(|l| l.trim().strip_prefix(key)?.strip_prefix(':'))
                .map(|v| v.trim().to_string())
                .next()
                .unwrap_or_else(|| "unavailable".into());
            v.push((key, value));
        }
        v.push(("macOS", sh("sw_vers", &["-productVersion"])));
    } else {
        v.push((
            "CPU",
            sh(
                "sh",
                &["-c", "grep -m1 'model name' /proc/cpuinfo | cut -d: -f2"],
            ),
        ));
        v.push(("Logical CPUs", sh("nproc", &[])));
    }
    v.push(("Page size", sh("getconf", &["PAGESIZE"])));
    v.push(("Load at start (uptime)", sh("uptime", &[])));
    v.push(("rustc", sh("rustc", &["--version"])));
    v.push((
        "Profile",
        if cfg!(debug_assertions) {
            "debug (NOT representative)".into()
        } else {
            "release".into()
        },
    ));
    v
}

fn measure(name: &str, i: &Inputs, iterations: usize) -> (Duration, Duration, Duration, usize) {
    run_op(name, i); // warm-up
    let mut times = Vec::with_capacity(iterations);
    let mut peak_heap = 0usize;
    for _ in 0..iterations {
        let base = CURRENT.load(Ordering::Relaxed);
        PEAK.store(base, Ordering::Relaxed);
        let t = Instant::now();
        run_op(name, i);
        times.push(t.elapsed());
        peak_heap = peak_heap.max(PEAK.load(Ordering::Relaxed).saturating_sub(base));
    }
    times.sort();
    (
        times[times.len() / 2],
        times[0],
        times[times.len() - 1],
        peak_heap,
    )
}

/// Fixed stack for probe threads.
const PROBE_STACK: usize = 2 * 1024 * 1024;
/// Upper bound of the ballast search, in 1 KiB levels.
const MAX_BALLAST: usize = 2000;

/// Consume `levels` recursion frames of at least 1 KiB each, then run `f`.
/// The second `black_box` keeps each pad live so the call is not a tail call.
#[inline(never)]
fn ballast(levels: usize, f: &dyn Fn()) {
    if levels == 0 {
        f();
        return;
    }
    let pad = [0xa5u8; 1024];
    black_box(&pad);
    ballast(levels - 1, f);
    black_box(&pad);
}

/// Child-process mode: on a `PROBE_STACK` thread, consume `levels` of
/// ballast and run `op` once. Overflow hits the guard page and aborts the
/// child, which the parent observes as failure.
fn stack_probe(op: &str, levels: usize) -> ! {
    let i = inputs();
    let op = op.to_string();
    let ok = std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(PROBE_STACK)
            .spawn_scoped(s, || ballast(levels, &|| run_op(&op, &i)))
            .expect("spawn")
            .join()
            .is_ok()
    });
    std::process::exit(if ok { 0 } else { 2 });
}

fn probe_ok(op: &str, levels: usize) -> bool {
    let exe = std::env::current_exe().expect("current exe");
    Command::new(exe)
        .args(["--stack-probe", op, &levels.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Largest ballast (levels) with which `op` still completes.
fn max_ballast(op: &str) -> Option<usize> {
    if !probe_ok(op, 0) {
        return None;
    }
    let (mut lo, mut hi) = (0usize, MAX_BALLAST);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if probe_ok(op, mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Some(lo)
}

/// Stack measurement calibrated against a no-op and the 256 KiB array.
struct StackCal {
    noop_levels: usize,
    bytes_per_level: f64,
}

fn calibrate_stack() -> Option<StackCal> {
    let noop = max_ballast("noop")?;
    let cal = max_ballast("stack_calibration_256k")?;
    let delta = noop.checked_sub(cal).filter(|d| *d > 0)?;
    Some(StackCal {
        noop_levels: noop,
        bytes_per_level: (256.0 * 1024.0) / delta as f64,
    })
}

/// Peak stack of `op` beyond a no-op, in bytes (resolution: one level).
fn peak_stack(op: &str, cal: &StackCal) -> Option<usize> {
    let levels = max_ballast(op)?;
    Some((cal.noop_levels.saturating_sub(levels) as f64 * cal.bytes_per_level).round() as usize)
}

fn fmt_d(d: Duration) -> String {
    let us = d.as_secs_f64() * 1e6;
    if us >= 1000.0 {
        format!("{:.2} ms", us / 1000.0)
    } else {
        format!("{:.1} µs", us)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 4 && args[1] == "--stack-probe" {
        stack_probe(&args[2], args[3].parse().expect("stack bytes"));
    }
    let iterations = args
        .iter()
        .position(|a| a == "--iterations")
        .and_then(|p| args.get(p + 1))
        .map(|s| s.parse().expect("iterations"))
        .unwrap_or(10usize);
    let skip_stack = args.iter().any(|a| a == "--no-stack");

    let i = inputs();

    println!("## Target hardware\n");
    println!("| Field | Value |\n| --- | --- |");
    for (k, v) in hardware() {
        println!("| {} | {} |", k, v);
    }
    println!(
        "\nIterations per operation: {} (after one warm-up). Single thread.\n",
        iterations
    );

    let cal = if skip_stack { None } else { calibrate_stack() };
    if let Some(c) = &cal {
        println!(
            "Stack calibration: no-op tolerates {} ballast levels; 256 KiB array => {:.1} bytes/level.\n",
            c.noop_levels, c.bytes_per_level
        );
    }

    println!("## SLH-DSA-SHA2-256s and envelope operations (measured)\n");
    println!("| Operation | Median | Min | Max | Peak heap (bytes) | Peak stack (bytes) |");
    println!("| --- | --- | --- | --- | --- | --- |");
    for (op, desc) in OPS {
        let (med, min, max, heap) = measure(op, &i, iterations);
        let stack = match &cal {
            None => "not measured".to_string(),
            Some(c) => peak_stack(op, c)
                .map(|b| format!("{} (±{:.0})", b, c.bytes_per_level))
                .unwrap_or_else(|| "probe failed".into()),
        };
        println!(
            "| `{}` — {} | {} | {} | {} | {} | {} |",
            op,
            desc,
            fmt_d(med),
            fmt_d(min),
            fmt_d(max),
            heap,
            stack
        );
    }

    println!("\n## Encoded sizes (exact, from the KAT fixture)\n");
    println!("| Object | Bytes |\n| --- | --- |");
    let sizes = [
        ("SLH-DSA-SHA2-256s public key", slh_dsa::PUBLIC_KEY_BYTES),
        ("SLH-DSA-SHA2-256s secret key", slh_dsa::SECRET_KEY_BYTES),
        ("SLH-DSA-SHA2-256s signature", slh_dsa::SIGNATURE_BYTES),
        (
            "Rail binding bundle (desktop-qa)",
            i.built.bundle(kat::DESKTOP).len(),
        ),
        (
            "Custody binding bundle (owner-qa, 8192128 key length)",
            i.built.bundle(kat::OWNER).len(),
        ),
        ("Signed capability record CS", i.built.cs_initiator.len()),
        (
            "Rail envelope blob (synthetic PSBT)",
            i.built.rail_blob.len(),
        ),
        (
            "Custody envelope blob (synthetic descriptor)",
            i.built.custody_blob.len(),
        ),
    ];
    for (k, v) in sizes {
        println!("| {} | {} |", k, v);
    }

    println!("\n## KEM parameter sets (sizes from the specifications; NOT measured)\n");
    println!("No pinned Classic McEliece or FrodoKEM implementation is linked into this");
    println!("harness, so latency, heap and stack are not reported for these rows.\n");
    println!("| Parameter set | Role | Public key | Secret key | Ciphertext | Shared secret | Latency / heap / stack |");
    println!("| --- | --- | --- | --- | --- | --- | --- |");
    for (name, role, pk, sk, ct) in KEMS {
        println!(
            "| {} | {} | {} | {} | {} | 32 | not measured |",
            name, role, pk, sk, ct
        );
    }
}

/// (name, role, public key, secret key, ciphertext) in bytes.
const KEMS: &[(&str, &str, usize, usize, usize)] = &[
    (
        "mceliece6960119f",
        "benchmark candidate",
        1_047_319,
        13_948,
        194,
    ),
    ("mceliece348864f", "benchmark candidate", 261_120, 6_492, 96),
    (
        "mceliece8192128",
        "CDSK-52 profile 0001",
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
