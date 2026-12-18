//! Test-only transcription of FrodoKEM-1344-SHAKE (the CDSK-52 fallback
//! candidate) for the CDSK-78 benchmark harness.
//!
//! **Benchmark oracle, not a candidate implementation.** It follows the
//! FrodoKEM specification's structure (row-wise `A` generation with SHAKE128,
//! CDF error sampling, `B = AS + E`, Fujisaki-Okamoto re-encryption check and
//! implicit rejection) with the 1344 parameter set's dimensions and lengths.
//! It has **not** been checked against the official KAT files (unavailable
//! offline here); matrix packing is plain big-endian `u16`. Round trips are
//! checked by the `pq_kat` tests and by `pq_bench`.
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake256};
use std::convert::TryInto;

pub const N: usize = 1344;
pub const NBAR: usize = 8;
/// Extracted bits per matrix entry.
const B: usize = 4;
const LEN_SEED_A: usize = 16;
const LEN_SEED_SE: usize = 64;
/// Length of the key-generation randomness `s || seedSE || z`.
pub const KEYGEN_RAND_BYTES: usize = LEN_S + LEN_SEED_SE + LEN_SEED_A;
pub const MU_BYTES: usize = LEN_MU;
const LEN_S: usize = 32;
const LEN_PKH: usize = 32;
const LEN_K: usize = 32;
const LEN_MU: usize = B * NBAR * NBAR / 8;
pub const SHARED_SECRET_BYTES: usize = 32;
const CDF: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

pub const PUBLIC_KEY_BYTES: usize = LEN_SEED_A + 2 * N * NBAR;
pub const CIPHERTEXT_BYTES: usize = 2 * N * NBAR + 2 * NBAR * NBAR;
pub const SECRET_KEY_BYTES: usize = LEN_S + PUBLIC_KEY_BYTES + 2 * N * NBAR + LEN_PKH;

fn shake256(parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = vec![0u8; out_len];
    h.finalize_xof().read(&mut out);
    out
}

/// Row `i` of `A` (n entries, mod 2^16).
fn a_row(seed_a: &[u8], i: usize, row: &mut [u16]) {
    let mut h = Shake128::default();
    h.update(&(i as u16).to_le_bytes());
    h.update(seed_a);
    let mut bytes = vec![0u8; 2 * N];
    h.finalize_xof().read(&mut bytes);
    for (r, c) in row.iter_mut().zip(bytes.chunks(2)) {
        *r = u16::from_le_bytes([c[0], c[1]]);
    }
}

fn sample(r: u16) -> u16 {
    let t = r >> 1;
    let mut e: u16 = 0;
    for &c in &CDF[..CDF.len() - 1] {
        e += (c.wrapping_sub(t) >> 15) & 1;
    }
    let sign = (r & 1).wrapping_neg();
    (e ^ sign).wrapping_add(r & 1)
}

fn samples(seed_se: &[u8], domain: u8, count: usize) -> Vec<u16> {
    shake256(&[&[domain], seed_se], 2 * count)
        .chunks(2)
        .map(|c| sample(u16::from_le_bytes([c[0], c[1]])))
        .collect()
}

fn pack(v: &[u16]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_be_bytes()).collect()
}

fn unpack(b: &[u8]) -> Vec<u16> {
    b.chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

/// `B = A S + E` with `st` = S^T (NBAR x N); returns N x NBAR row-major.
fn as_plus_e(seed_a: &[u8], st: &[u16], e: &[u16]) -> Vec<u16> {
    let mut out = e.to_vec();
    let mut row = vec![0u16; N];
    for i in 0..N {
        a_row(seed_a, i, &mut row);
        for k in 0..NBAR {
            let s = &st[k * N..(k + 1) * N];
            let mut acc = 0u16;
            for (a, b) in row.iter().zip(s) {
                acc = acc.wrapping_add(a.wrapping_mul(*b));
            }
            out[i * NBAR + k] = out[i * NBAR + k].wrapping_add(acc);
        }
    }
    out
}

/// `B' = S' A + E'` (NBAR x N row-major).
fn sa_plus_e(seed_a: &[u8], sp: &[u16], e: &[u16]) -> Vec<u16> {
    let mut out = e.to_vec();
    let mut row = vec![0u16; N];
    for i in 0..N {
        a_row(seed_a, i, &mut row);
        for k in 0..NBAR {
            let s = sp[k * N + i];
            let o = &mut out[k * N..(k + 1) * N];
            for (d, a) in o.iter_mut().zip(&row) {
                *d = d.wrapping_add(s.wrapping_mul(*a));
            }
        }
    }
    out
}

/// `S' B + E''` with `b` N x NBAR; returns NBAR x NBAR.
fn sb_plus_e(sp: &[u16], b: &[u16], e: &[u16]) -> Vec<u16> {
    let mut out = e.to_vec();
    for i in 0..NBAR {
        for j in 0..NBAR {
            let mut acc = 0u16;
            for k in 0..N {
                acc = acc.wrapping_add(sp[i * N + k].wrapping_mul(b[k * NBAR + j]));
            }
            out[i * NBAR + j] = out[i * NBAR + j].wrapping_add(acc);
        }
    }
    out
}

fn encode(mu: &[u8]) -> Vec<u16> {
    (0..NBAR * NBAR)
        .map(|i| {
            let v = (mu[i / 2] >> (4 * (i % 2))) & 0xf;
            (v as u16) << (16 - B)
        })
        .collect()
}

fn decode(m: &[u16]) -> Vec<u8> {
    let mut mu = vec![0u8; LEN_MU];
    for (i, &x) in m.iter().enumerate() {
        let v = ((x.wrapping_add(1 << (16 - B - 1))) >> (16 - B)) as u8 & 0xf;
        mu[i / 2] |= v << (4 * (i % 2));
    }
    mu
}

/// Key generation from synthetic randomness `s || seedSE || z`.
pub fn keygen(rand: &[u8; KEYGEN_RAND_BYTES]) -> (Vec<u8>, Vec<u8>) {
    let s = &rand[..LEN_S];
    let seed_se = &rand[LEN_S..LEN_S + LEN_SEED_SE];
    let z = &rand[LEN_S + LEN_SEED_SE..];
    let seed_a = shake256(&[z], LEN_SEED_A);
    let r = samples(seed_se, 0x5f, 2 * N * NBAR);
    let (st, e) = r.split_at(N * NBAR);
    let b = as_plus_e(&seed_a, st, e);
    let mut pk = seed_a.clone();
    pk.extend_from_slice(&pack(&b));
    let pkh = shake256(&[&pk], LEN_PKH);
    let mut sk = s.to_vec();
    sk.extend_from_slice(&pk);
    for v in st {
        sk.extend_from_slice(&v.to_le_bytes());
    }
    sk.extend_from_slice(&pkh);
    debug_assert_eq!(pk.len(), PUBLIC_KEY_BYTES);
    debug_assert_eq!(sk.len(), SECRET_KEY_BYTES);
    (pk, sk)
}

/// Deterministic part of encapsulation: (c1 || c2, k).
fn encrypt(pk: &[u8], pkh: &[u8], mu: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let seed_a = &pk[..LEN_SEED_A];
    let b = unpack(&pk[LEN_SEED_A..]);
    let g = shake256(&[pkh, mu], LEN_SEED_SE + LEN_K);
    let (seed_se, k) = g.split_at(LEN_SEED_SE);
    let r = samples(seed_se, 0x96, 2 * NBAR * N + NBAR * NBAR);
    let (sp, rest) = r.split_at(NBAR * N);
    let (ep, epp) = rest.split_at(NBAR * N);
    let bp = sa_plus_e(seed_a, sp, ep);
    let v = sb_plus_e(sp, &b, epp);
    let c: Vec<u16> = v
        .iter()
        .zip(encode(mu))
        .map(|(a, b)| a.wrapping_add(b))
        .collect();
    let mut ct = pack(&bp);
    ct.extend_from_slice(&pack(&c));
    (ct, k.to_vec())
}

/// `Encaps(pk)` with a 32-byte synthetic `mu`.
pub fn encaps(pk: &[u8], mu: &[u8; LEN_MU]) -> (Vec<u8>, [u8; 32]) {
    let pkh = shake256(&[pk], LEN_PKH);
    let (ct, k) = encrypt(pk, &pkh, mu);
    let ss = shake256(&[&ct, &k], SHARED_SECRET_BYTES);
    (ct, ss.try_into().unwrap())
}

/// `Decaps(sk, ct)` with re-encryption check and implicit rejection.
pub fn decaps(sk: &[u8], ct: &[u8]) -> [u8; 32] {
    let s = &sk[..LEN_S];
    let pk = &sk[LEN_S..LEN_S + PUBLIC_KEY_BYTES];
    let st_bytes = &sk[LEN_S + PUBLIC_KEY_BYTES..LEN_S + PUBLIC_KEY_BYTES + 2 * N * NBAR];
    let pkh = &sk[sk.len() - LEN_PKH..];
    let st: Vec<u16> = st_bytes
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let bp = unpack(&ct[..2 * N * NBAR]);
    let c = unpack(&ct[2 * N * NBAR..]);
    // M = C - B' S
    let mut m = c.clone();
    for i in 0..NBAR {
        for j in 0..NBAR {
            let mut acc = 0u16;
            for k in 0..N {
                acc = acc.wrapping_add(bp[i * N + k].wrapping_mul(st[j * N + k]));
            }
            m[i * NBAR + j] = m[i * NBAR + j].wrapping_sub(acc);
        }
    }
    let mu = decode(&m);
    let (ct2, k) = encrypt(pk, pkh, &mu);
    let ok = ct2 == ct;
    let tail: &[u8] = if ok { &k } else { s };
    shake256(&[ct, tail], SHARED_SECRET_BYTES)
        .try_into()
        .unwrap()
}
