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
//! encoded lengths. Classic McEliece and FrodoKEM-1344 are measured with
//! the test-only oracles in `tests/pq_support/{mceliece,frodo}.rs`, which
//! are round-trip checked but not NIST-KAT checked and are not candidate
//! implementations. Inputs are synthetic.
//! See docs/PQ_ENVELOPE_V2_BENCHMARKS.md.
// The fixture's `serde_json::json!` literal nests deeper than the default limit.
#![recursion_limit = "256"]

#[path = "../tests/pq_support/mod.rs"]
mod pq_support;

use pq_support::codec::synthetic;
use pq_support::envelope::{self, *};
use pq_support::kat::{self, Signatures};
use pq_support::{frodo, mceliece, slh_dsa};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::convert::TryInto;
use std::hint::black_box;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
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
        other => run_kem_op(other),
    }
}

/// Classic McEliece parameter sets measured with the test-only oracle.
const MCELIECE: &[(&mceliece::Params, &str)] = &[
    (&mceliece::MCELIECE6960119F, "benchmark candidate"),
    (&mceliece::MCELIECE348864F, "benchmark candidate"),
    (&mceliece::MCELIECE8192128, "CDSK-52 KEM profile 0001"),
];
const FRODO: &str = "frodokem1344";

/// A KEM key pair and one ciphertext with its session key, built once per
/// process (outside every measurement).
struct KemFixture {
    pk: Vec<u8>,
    sk: Vec<u8>,
    ct: Vec<u8>,
    ss: [u8; 32],
    attempts: usize,
}

fn mceliece_delta(p: &mceliece::Params) -> [u8; 32] {
    synthetic(&format!("bench-{}-delta", p.name), 32)
        .try_into()
        .unwrap()
}

fn frodo_rand() -> [u8; frodo::KEYGEN_RAND_BYTES] {
    synthetic("bench-frodo1344-keygen", frodo::KEYGEN_RAND_BYTES)
        .try_into()
        .unwrap()
}

fn frodo_mu() -> [u8; frodo::MU_BYTES] {
    synthetic("bench-frodo1344-mu", frodo::MU_BYTES)
        .try_into()
        .unwrap()
}

fn kem_fixture(kem: &str) -> &'static KemFixture {
    static CACHE: OnceLock<Mutex<HashMap<String, &'static KemFixture>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(f) = cache.lock().unwrap().get(kem) {
        return f;
    }
    let fx = if kem == FRODO {
        let (pk, sk) = frodo::keygen(&frodo_rand());
        let (ct, ss) = frodo::encaps(&pk, &frodo_mu());
        KemFixture {
            pk,
            sk,
            ct,
            ss,
            attempts: 1,
        }
    } else {
        let p = mceliece_params(kem);
        let kp = mceliece::keygen(p, &mceliece_delta(p));
        let (ct, ss) = mceliece::encaps(p, &kp.pk, b"bench");
        KemFixture {
            pk: kp.pk,
            sk: kp.sk,
            ct,
            ss,
            attempts: kp.attempts,
        }
    };
    let leaked: &'static KemFixture = Box::leak(Box::new(fx));
    cache.lock().unwrap().insert(kem.to_string(), leaked);
    leaked
}

fn mceliece_params(name: &str) -> &'static mceliece::Params {
    MCELIECE
        .iter()
        .map(|(p, _)| *p)
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("unknown op {}", name))
}

/// `<kem>_keygen`, `<kem>_encaps` or `<kem>_decaps`. Key material is built
/// (once, unmeasured) before the timed or probed call.
fn run_kem_op(op: &str) {
    let (kem, action) = op
        .rsplit_once('_')
        .unwrap_or_else(|| panic!("unknown op {}", op));
    if kem == FRODO {
        match action {
            "keygen" => {
                black_box(frodo::keygen(black_box(&frodo_rand())));
            }
            "encaps" => {
                let f = kem_fixture(kem);
                let (ct, ss) = frodo::encaps(black_box(&f.pk), &frodo_mu());
                assert_eq!(ss, f.ss);
                black_box(ct);
            }
            "decaps" => {
                let f = kem_fixture(kem);
                assert_eq!(frodo::decaps(&f.sk, black_box(&f.ct)), f.ss);
            }
            _ => panic!("unknown op {}", op),
        }
        return;
    }
    let p = mceliece_params(kem);
    match action {
        "keygen" => {
            black_box(mceliece::keygen(p, black_box(&mceliece_delta(p))));
        }
        "encaps" => {
            let f = kem_fixture(kem);
            let (ct, ss) = mceliece::encaps(p, black_box(&f.pk), b"bench");
            assert_eq!(ss, f.ss);
            black_box(ct);
        }
        "decaps" => {
            let f = kem_fixture(kem);
            assert_eq!(mceliece::decaps(p, &f.sk, black_box(&f.ct)), f.ss);
        }
        _ => panic!("unknown op {}", op),
    }
}

/// Build the key material an op needs, so a stack probe measures only the op.
fn prepare(op: &str) {
    if let Some((kem, action)) = op.rsplit_once('_') {
        if action != "keygen" && (kem == FRODO || MCELIECE.iter().any(|(p, _)| p.name == kem)) {
            kem_fixture(kem);
        }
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
    prepare(op);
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
    print_header();
    for (op, desc) in OPS {
        print_row(op, desc, &i, iterations, cal.as_ref());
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

    println!("\n## Classic McEliece (measured with the test-only oracle)\n");
    println!("Portable transcription (`tests/pq_support/mceliece.rs`), round-trip checked");
    println!("on every encaps/decaps run, not checked against NIST KAT files.\n");
    println!("| Parameter set | Role | Public key | Secret key | Ciphertext | Shared secret | Keygen attempts (fixed seed) |");
    println!("| --- | --- | --- | --- | --- | --- | --- |");
    for (p, role) in MCELIECE {
        let f = kem_fixture(p.name);
        assert_eq!(f.pk.len(), p.public_key_bytes());
        assert_eq!(f.sk.len(), p.secret_key_bytes());
        assert_eq!(f.ct.len(), p.ciphertext_bytes());
        println!(
            "| {} | {} | {} | {} | {} | 32 | {} |",
            p.name,
            role,
            f.pk.len(),
            f.sk.len(),
            f.ct.len(),
            f.attempts
        );
    }
    println!();
    print_header();
    for (p, _) in MCELIECE {
        for action in ["keygen", "encaps", "decaps"] {
            let op = format!("{}_{}", p.name, action);
            print_row(
                &op,
                &format!("{} {}", p.name, action),
                &i,
                iterations,
                cal.as_ref(),
            );
        }
    }

    println!("\n## Fallback candidate: FrodoKEM-1344-SHAKE (measured with the test-only oracle)\n");
    let f = kem_fixture(FRODO);
    assert_eq!(f.pk.len(), frodo::PUBLIC_KEY_BYTES);
    assert_eq!(f.sk.len(), frodo::SECRET_KEY_BYTES);
    assert_eq!(f.ct.len(), frodo::CIPHERTEXT_BYTES);
    println!("| Parameter set | Public key | Secret key | Ciphertext | Shared secret |");
    println!("| --- | --- | --- | --- | --- |");
    println!(
        "| FrodoKEM-1344 | {} | {} | {} | {} |\n",
        f.pk.len(),
        f.sk.len(),
        f.ct.len(),
        frodo::SHARED_SECRET_BYTES
    );
    print_header();
    for action in ["keygen", "encaps", "decaps"] {
        let op = format!("{}_{}", FRODO, action);
        print_row(
            &op,
            &format!("FrodoKEM-1344 {}", action),
            &i,
            iterations,
            cal.as_ref(),
        );
    }
}

fn print_header() {
    println!("| Operation | Median | Min | Max | Peak heap (bytes) | Peak stack (bytes) |");
    println!("| --- | --- | --- | --- | --- | --- |");
}

fn print_row(op: &str, desc: &str, i: &Inputs, iterations: usize, cal: Option<&StackCal>) {
    let (med, min, max, heap) = measure(op, i, iterations);
    let stack = match cal {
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
