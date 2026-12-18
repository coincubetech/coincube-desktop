//! Test-only transcription of Classic McEliece (round-4 specification,
//! non-"pc" variants) for the CDSK-78 benchmark harness.
//!
//! **Benchmark oracle, not a candidate implementation.** It follows the
//! structure of the round-4 reference code (seeded key generation from
//! `SHAKE256(64 || delta)`, Goppa polynomial by minimal polynomial over
//! `GF(2^m)[y]/F(y)`, field ordering by sorting, constant-time-style
//! systematic / semi-systematic Gaussian elimination, fixed-weight error
//! vectors, Berlekamp-Massey decoding and implicit rejection), and its key,
//! ciphertext and shared-secret lengths are the specification's. It has
//! **not** been checked against the NIST KAT files, which are not available
//! offline here, and the Benes control-bit layout is this file's own. Every
//! round trip is checked by the `pq_kat` tests and by `pq_bench`.
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use std::convert::TryInto;

/// One Classic McEliece parameter set.
pub struct Params {
    pub name: &'static str,
    /// Field degree: `GF(2^m)`.
    pub m: usize,
    /// Code length.
    pub n: usize,
    /// Error weight / Goppa polynomial degree.
    pub t: usize,
    /// Field modulus `f(z)` including the `z^m` term.
    pub field_poly: u32,
    /// `F(y) = y^t + sum(coef * y^exp)`, listed as (exp, coef).
    pub f_terms: &'static [(usize, u16)],
    /// Semi-systematic ("f") key generation with mu = 32, nu = 64.
    pub semi_systematic: bool,
}

pub const MCELIECE348864F: Params = Params {
    name: "mceliece348864f",
    m: 12,
    n: 3488,
    t: 64,
    field_poly: (1 << 12) | (1 << 3) | 1,
    // y^64 + y^3 + y + z
    f_terms: &[(3, 1), (1, 1), (0, 2)],
    semi_systematic: true,
};

pub const MCELIECE6960119F: Params = Params {
    name: "mceliece6960119f",
    m: 13,
    n: 6960,
    t: 119,
    field_poly: (1 << 13) | (1 << 4) | (1 << 3) | (1 << 1) | 1,
    // y^119 + y^8 + 1
    f_terms: &[(8, 1), (0, 1)],
    semi_systematic: true,
};

pub const MCELIECE8192128: Params = Params {
    name: "mceliece8192128",
    m: 13,
    n: 8192,
    t: 128,
    field_poly: (1 << 13) | (1 << 4) | (1 << 3) | (1 << 1) | 1,
    // y^128 + y^7 + y^2 + y + 1
    f_terms: &[(7, 1), (2, 1), (1, 1), (0, 1)],
    semi_systematic: false,
};

type Gf = u16;

impl Params {
    pub fn q(&self) -> usize {
        1 << self.m
    }
    pub fn mt(&self) -> usize {
        self.m * self.t
    }
    pub fn k(&self) -> usize {
        self.n - self.mt()
    }
    pub fn pk_row_bytes(&self) -> usize {
        self.k().div_ceil(8)
    }
    pub fn public_key_bytes(&self) -> usize {
        self.mt() * self.pk_row_bytes()
    }
    fn cond_bytes(&self) -> usize {
        ((2 * self.m - 1) << (self.m - 1)) / 8
    }
    pub fn secret_key_bytes(&self) -> usize {
        32 + 8 + 2 * self.t + self.cond_bytes() + self.n / 8
    }
    pub fn ciphertext_bytes(&self) -> usize {
        self.mt().div_ceil(8)
    }
    fn mask(&self) -> Gf {
        ((1u32 << self.m) - 1) as Gf
    }

    fn gf_mul(&self, a: Gf, b: Gf) -> Gf {
        let (a, b) = (a as u32, b as u32);
        let mut tmp = 0u32;
        for i in 0..self.m {
            tmp ^= a * (b & (1 << i));
        }
        for i in (self.m..2 * self.m - 1).rev() {
            let bit = (tmp >> i) & 1;
            tmp ^= (self.field_poly << (i - self.m)) & bit.wrapping_neg();
        }
        tmp as Gf
    }

    fn gf_sq(&self, a: Gf) -> Gf {
        self.gf_mul(a, a)
    }

    /// `a^(2^m - 2)`, i.e. the inverse for a != 0 (0 maps to 0).
    fn gf_inv(&self, a: Gf) -> Gf {
        let mut r = a;
        for _ in 1..self.m - 1 {
            r = self.gf_mul(self.gf_sq(r), a);
        }
        self.gf_sq(r)
    }

    /// Product in `GF(2^m)[y]/F(y)`.
    fn poly_mul(&self, a: &[Gf], b: &[Gf]) -> Vec<Gf> {
        let t = self.t;
        let mut prod = vec![0 as Gf; 2 * t - 1];
        for i in 0..t {
            for j in 0..t {
                prod[i + j] ^= self.gf_mul(a[i], b[j]);
            }
        }
        for i in (t..2 * t - 1).rev() {
            for &(e, c) in self.f_terms {
                prod[i - t + e] ^= self.gf_mul(prod[i], c);
            }
        }
        prod.truncate(t);
        prod
    }

    /// Minimal polynomial of `f` (low `t` coefficients of the monic result).
    fn genpoly(&self, f: &[Gf]) -> Option<Vec<Gf>> {
        let t = self.t;
        let mut mat = vec![vec![0 as Gf; t]; t + 1];
        mat[0][0] = 1;
        mat[1].copy_from_slice(f);
        for j in 2..=t {
            mat[j] = self.poly_mul(&mat[j - 1], f);
        }
        for j in 0..t {
            for k in j + 1..t {
                let mask = if mat[j][j] == 0 { Gf::MAX } else { 0 };
                for c in mat.iter_mut().skip(j) {
                    c[j] ^= c[k] & mask;
                }
            }
            if mat[j][j] == 0 {
                return None;
            }
            let inv = self.gf_inv(mat[j][j]);
            for c in mat.iter_mut().skip(j) {
                c[j] = self.gf_mul(c[j], inv);
            }
            for k in 0..t {
                if k != j {
                    let tk = mat[j][k];
                    for c in mat.iter_mut().skip(j) {
                        c[k] ^= self.gf_mul(c[j], tk);
                    }
                }
            }
        }
        Some(mat[t].clone())
    }

    /// Evaluate the degree-`t` polynomial `f` (with `f[t]` present) at `a`.
    fn eval(&self, f: &[Gf], a: Gf) -> Gf {
        let mut r = f[f.len() - 1];
        for &c in f[..f.len() - 1].iter().rev() {
            r = self.gf_mul(r, a) ^ c;
        }
        r
    }

    fn bitrev(&self, a: Gf) -> Gf {
        a.reverse_bits() >> (16 - self.m)
    }

    fn monic(&self, g: &[Gf]) -> Vec<Gf> {
        let mut v = g.to_vec();
        v.push(1);
        v
    }
}

fn shake256(parts: &[&[u8]], out_len: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = vec![0u8; out_len];
    h.finalize_xof().read(&mut out);
    out
}

fn get_bit(row: &[u64], i: usize) -> u64 {
    (row[i / 64] >> (i % 64)) & 1
}

/// 64 bits of `row` starting at bit `start` (zero past the end).
fn get64(row: &[u64], start: usize) -> u64 {
    let (w, s) = (start / 64, start % 64);
    if s == 0 {
        row[w]
    } else {
        (row[w] >> s) | (row.get(w + 1).copied().unwrap_or(0) << (64 - s))
    }
}

fn set64(row: &mut [u64], start: usize, v: u64) {
    let (w, s) = (start / 64, start % 64);
    if s == 0 {
        row[w] = v;
    } else {
        let low = (1u64 << s) - 1;
        row[w] = (row[w] & low) | (v << s);
        row[w + 1] = (row[w + 1] & !low) | (v >> (64 - s));
    }
}

/// Generated key pair plus the number of seeded attempts it took.
pub struct KeyPair {
    pub pk: Vec<u8>,
    pub sk: Vec<u8>,
    pub attempts: usize,
}

/// `SeededKeyGen(delta)`, retrying with the derived next seed on failure.
pub fn keygen(p: &Params, delta: &[u8; 32]) -> KeyPair {
    let (n, q, t) = (p.n, p.q(), p.t);
    let mut seed = *delta;
    let mut attempts = 0;
    loop {
        attempts += 1;
        let e = shake256(&[&[64u8], &seed], n / 8 + 4 * q + 2 * t + 32);
        let this_delta = seed;
        seed = e[e.len() - 32..].try_into().unwrap();
        let s_bits = &e[..n / 8];
        let perm_bytes = &e[n / 8..n / 8 + 4 * q];
        let f_bytes = &e[n / 8 + 4 * q..n / 8 + 4 * q + 2 * t];
        let f: Vec<Gf> = f_bytes
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]) & p.mask())
            .collect();
        let Some(g) = p.genpoly(&f) else { continue };
        let perm: Vec<u32> = perm_bytes
            .chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        let Some((pk, pi, pivots)) = pk_gen(p, &g, &perm) else {
            continue;
        };
        let mut sk = Vec::with_capacity(p.secret_key_bytes());
        sk.extend_from_slice(&this_delta);
        sk.extend_from_slice(&pivots.to_le_bytes());
        for &c in &g {
            sk.extend_from_slice(&c.to_le_bytes());
        }
        sk.extend_from_slice(&control_bits(&pi));
        sk.extend_from_slice(s_bits);
        debug_assert_eq!(sk.len(), p.secret_key_bytes());
        return KeyPair { pk, sk, attempts };
    }
}

/// Public-key generation: returns (pk, updated pi, pivot mask).
fn pk_gen(p: &Params, g: &[Gf], perm: &[u32]) -> Option<(Vec<u8>, Vec<Gf>, u64)> {
    let (n, q, t, m, mt) = (p.n, p.q(), p.t, p.m, p.mt());
    let mut buf: Vec<u64> = perm
        .iter()
        .enumerate()
        .map(|(i, &v)| ((v as u64) << 31) | i as u64)
        .collect();
    buf.sort_unstable();
    if buf.windows(2).any(|w| (w[0] >> 31) == (w[1] >> 31)) {
        return None;
    }
    let mut pi: Vec<Gf> = buf.iter().map(|&b| (b as Gf) & p.mask()).collect();
    debug_assert_eq!(pi.len(), q);
    let l: Vec<Gf> = pi[..n].iter().map(|&x| p.bitrev(x)).collect();

    let gm = p.monic(g);
    let mut inv: Vec<Gf> = l.iter().map(|&a| p.gf_inv(p.eval(&gm, a))).collect();
    let words = n.div_ceil(64);
    let mut mat = vec![0u64; mt * words];
    for i in 0..t {
        for (j, v) in inv.iter().enumerate() {
            for k in 0..m {
                let bit = ((*v >> k) & 1) as u64;
                mat[(i * m + k) * words + j / 64] |= bit << (j % 64);
            }
        }
        for (v, &a) in inv.iter_mut().zip(&l) {
            *v = p.gf_mul(*v, a);
        }
    }

    let mut pivots = if p.semi_systematic { 0 } else { u64::MAX };
    let mut pivot_row = vec![0u64; words];
    for row in 0..mt {
        if p.semi_systematic && row == mt - 32 {
            pivots = mov_columns(&mut mat, words, mt, &mut pi)?;
        }
        let (w, b) = (row / 64, row % 64);
        for k in row + 1..mt {
            let mask = (((mat[row * words + w] ^ mat[k * words + w]) >> b) & 1).wrapping_neg();
            let (head, tail) = mat.split_at_mut(k * words);
            for (d, s) in head[row * words..(row + 1) * words]
                .iter_mut()
                .zip(&tail[..words])
            {
                *d ^= s & mask;
            }
        }
        if (mat[row * words + w] >> b) & 1 == 0 {
            return None;
        }
        pivot_row.copy_from_slice(&mat[row * words..(row + 1) * words]);
        for k in 0..mt {
            if k != row {
                let mask = ((mat[k * words + w] >> b) & 1).wrapping_neg();
                for (d, s) in mat[k * words..(k + 1) * words].iter_mut().zip(&pivot_row) {
                    *d ^= s & mask;
                }
            }
        }
    }

    let row_bytes = p.pk_row_bytes();
    let mut pk = Vec::with_capacity(p.public_key_bytes());
    for i in 0..mt {
        let row = &mat[i * words..(i + 1) * words];
        let mut out = Vec::with_capacity(row_bytes + 8);
        let mut col = mt;
        while out.len() < row_bytes {
            out.extend_from_slice(&get64(row, col).to_le_bytes());
            col += 64;
        }
        out.truncate(row_bytes);
        // Clear bits past column n in the final byte.
        let extra = row_bytes * 8 - p.k();
        if extra > 0 {
            *out.last_mut().unwrap() &= 0xff >> extra;
        }
        pk.extend_from_slice(&out);
    }
    Some((pk, pi, pivots))
}

/// Semi-systematic pivoting (mu = 32, nu = 64) on the last 32 rows.
fn mov_columns(mat: &mut [u64], words: usize, mt: usize, pi: &mut [Gf]) -> Option<u64> {
    let r0 = mt - 32;
    let mut buf = [0u64; 32];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = get64(&mat[(r0 + i) * words..(r0 + i + 1) * words], r0);
    }
    let mut ctz = [0usize; 32];
    let mut pivots = 0u64;
    for i in 0..32 {
        let mut t = buf[i];
        for b in &buf[i + 1..] {
            t |= b;
        }
        if t == 0 {
            return None;
        }
        let s = t.trailing_zeros() as usize;
        ctz[i] = s;
        pivots |= 1 << s;
        for j in i + 1..32 {
            let mask = ((buf[i] >> s) & 1).wrapping_sub(1);
            buf[i] ^= buf[j] & mask;
        }
        for j in i + 1..32 {
            let mask = ((buf[j] >> s) & 1).wrapping_neg();
            buf[j] ^= buf[i] & mask;
        }
    }
    for (j, &c) in ctz.iter().enumerate() {
        pi.swap(r0 + j, r0 + c);
    }
    for i in 0..mt {
        let row = &mut mat[i * words..(i + 1) * words];
        let mut t = get64(row, r0);
        for (j, &c) in ctz.iter().enumerate() {
            let d = ((t >> j) ^ (t >> c)) & 1;
            t ^= d << c;
            t ^= d << j;
        }
        set64(row, r0, t);
    }
    Some(pivots)
}

/// Benes control bits for `pi` (output `i` takes input `pi[i]`), packed
/// LSB-first: first-stage bits, upper subnetwork, lower subnetwork,
/// last-stage bits, recursively. `(2m - 1) * 2^(m-1)` bits in total.
fn control_bits(pi: &[Gf]) -> Vec<u8> {
    let p: Vec<u32> = pi.iter().map(|&x| x as u32).collect();
    let mut bits = Vec::new();
    route(&p, &mut bits);
    let mut out = vec![0u8; bits.len() / 8];
    for (i, b) in bits.iter().enumerate() {
        out[i / 8] |= (*b as u8) << (i % 8);
    }
    out
}

fn route(p: &[u32], bits: &mut Vec<bool>) {
    let s = p.len();
    if s == 2 {
        bits.push(p[0] == 1);
        return;
    }
    let mut inv = vec![0usize; s];
    for (j, &x) in p.iter().enumerate() {
        inv[x as usize] = j;
    }
    // side[x]: 0 = upper subnetwork, 1 = lower.
    let mut side = vec![u8::MAX; s];
    for start in 0..s {
        if side[start] != u8::MAX {
            continue;
        }
        let mut x = start;
        loop {
            side[x] = 0;
            side[x ^ 1] = 1;
            let j = inv[x ^ 1];
            let y = p[j ^ 1] as usize;
            if side[y] != u8::MAX {
                break;
            }
            x = y;
        }
    }
    for i in 0..s / 2 {
        bits.push(side[2 * i] == 1);
    }
    let mut upper = vec![0u32; s / 2];
    let mut lower = vec![0u32; s / 2];
    for j in 0..s / 2 {
        let (a, b) = (p[2 * j] as usize, p[2 * j + 1] as usize);
        let (u, l) = if side[a] == 0 { (a, b) } else { (b, a) };
        upper[j] = (u >> 1) as u32;
        lower[j] = (l >> 1) as u32;
    }
    route(&upper, bits);
    route(&lower, bits);
    for j in 0..s / 2 {
        bits.push(side[p[2 * j] as usize] == 1);
    }
}

/// Apply the network encoded by `cb` (starting at bit `*idx`) to `a`.
fn apply(a: &[Gf], cb: &[u8], idx: &mut usize) -> Vec<Gf> {
    let mut next = || {
        let b = (cb[*idx / 8] >> (*idx % 8)) & 1 == 1;
        *idx += 1;
        b
    };
    let s = a.len();
    if s == 2 {
        return if next() { vec![a[1], a[0]] } else { a.to_vec() };
    }
    let mut upper = Vec::with_capacity(s / 2);
    let mut lower = Vec::with_capacity(s / 2);
    for i in 0..s / 2 {
        let (x, y) = (a[2 * i], a[2 * i + 1]);
        if next() {
            upper.push(y);
            lower.push(x);
        } else {
            upper.push(x);
            lower.push(y);
        }
    }
    let upper = apply(&upper, cb, idx);
    let lower = apply(&lower, cb, idx);
    let mut out = vec![0; s];
    for j in 0..s / 2 {
        let b = (cb[*idx / 8] >> (*idx % 8)) & 1 == 1;
        *idx += 1;
        let (u, l) = (upper[j], lower[j]);
        if b {
            out[2 * j] = l;
            out[2 * j + 1] = u;
        } else {
            out[2 * j] = u;
            out[2 * j + 1] = l;
        }
    }
    out
}

/// Fixed-weight error vector as `n` bits in `u64` words; `rng` supplies bytes.
fn fixed_weight(p: &Params, rng: &mut impl XofReader) -> Vec<u64> {
    let (n, t) = (p.n, p.t);
    let tau = if n == p.q() { t } else { 2 * t };
    loop {
        let mut bytes = vec![0u8; 2 * tau];
        rng.read(&mut bytes);
        let ind: Vec<usize> = bytes
            .chunks(2)
            .map(|c| (u16::from_le_bytes([c[0], c[1]]) & p.mask()) as usize)
            .filter(|&v| v < n)
            .take(t)
            .collect();
        if ind.len() < t {
            continue;
        }
        let mut sorted = ind.clone();
        sorted.sort_unstable();
        if sorted.windows(2).any(|w| w[0] == w[1]) {
            continue;
        }
        let mut e = vec![0u64; n.div_ceil(64)];
        for i in ind {
            e[i / 64] |= 1 << (i % 64);
        }
        return e;
    }
}

fn bits_to_bytes(v: &[u64], nbits: usize) -> Vec<u8> {
    let mut out: Vec<u8> = v.iter().flat_map(|w| w.to_le_bytes()).collect();
    out.truncate(nbits.div_ceil(8));
    out
}

fn bytes_to_words(b: &[u8]) -> Vec<u64> {
    b.chunks(8)
        .map(|c| {
            let mut w = [0u8; 8];
            w[..c.len()].copy_from_slice(c);
            u64::from_le_bytes(w)
        })
        .collect()
}

/// `Encap(pk)`: returns (ciphertext, 32-byte session key). `rng_seed` makes
/// the synthetic error vector reproducible.
pub fn encaps(p: &Params, pk: &[u8], rng_seed: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut h = Shake256::default();
    h.update(b"coincube-pq-bench-mceliece-encaps");
    h.update(rng_seed);
    let mut rng = h.finalize_xof();
    let e = fixed_weight(p, &mut rng);
    let mt = p.mt();
    let row_bytes = p.pk_row_bytes();
    let tail: Vec<u64> = (0..p.k().div_ceil(64))
        .map(|w| get64(&e, mt + 64 * w))
        .collect();
    let mut c = vec![0u8; p.ciphertext_bytes()];
    for i in 0..mt {
        let row = bytes_to_words(&pk[i * row_bytes..(i + 1) * row_bytes]);
        let mut acc = 0u64;
        for (a, b) in row.iter().zip(&tail) {
            acc ^= a & b;
        }
        let bit = (acc.count_ones() as u64 & 1) ^ get_bit(&e, i);
        c[i / 8] |= (bit as u8) << (i % 8);
    }
    let e_bytes = bits_to_bytes(&e, p.n);
    let k = shake256(&[&[1u8], &e_bytes, &c], 32);
    (c, k.try_into().unwrap())
}

fn synd(p: &Params, g: &[Gf], l: &[Gf], r: &[u64]) -> Vec<Gf> {
    let mut out = vec![0 as Gf; 2 * p.t];
    for (i, &a) in l.iter().enumerate() {
        let c = (get_bit(r, i) as Gf).wrapping_neg();
        let e = p.eval(g, a);
        let mut e_inv = p.gf_inv(p.gf_mul(e, e));
        for o in out.iter_mut() {
            *o ^= e_inv & c;
            e_inv = p.gf_mul(e_inv, a);
        }
    }
    out
}

/// Berlekamp-Massey; returns the reversed locator (roots at the error positions).
fn bm(p: &Params, s: &[Gf]) -> Vec<Gf> {
    let t = p.t;
    let mut c = vec![0 as Gf; t + 1];
    let mut b = vec![0 as Gf; t + 1];
    c[0] = 1;
    b[1] = 1;
    let mut bb: Gf = 1;
    let mut len = 0usize;
    for n in 0..2 * t {
        let mut d: Gf = 0;
        for i in 0..=n.min(t) {
            d ^= p.gf_mul(c[i], s[n - i]);
        }
        if d != 0 {
            let f = p.gf_mul(d, p.gf_inv(bb));
            let prev = c.clone();
            for (ci, bi) in c.iter_mut().zip(&b) {
                *ci ^= p.gf_mul(f, *bi);
            }
            if 2 * len <= n {
                len = n + 1 - len;
                b = prev;
                bb = d;
            }
        }
        b.rotate_right(1);
        b[0] = 0;
    }
    c.reverse();
    c
}

/// `Decap(c, sk)` with implicit rejection.
pub fn decaps(p: &Params, sk: &[u8], c: &[u8]) -> [u8; 32] {
    let (n, t, mt) = (p.n, p.t, p.mt());
    let g_off = 40;
    let cb_off = g_off + 2 * t;
    let s_off = cb_off + p.cond_bytes();
    let g: Vec<Gf> = sk[g_off..cb_off]
        .chunks(2)
        .map(|x| u16::from_le_bytes([x[0], x[1]]))
        .collect();
    let gm = p.monic(&g);
    let identity: Vec<Gf> = (0..p.q() as u32).map(|x| x as Gf).collect();
    let mut idx = 0;
    let pi = apply(&identity, &sk[cb_off..s_off], &mut idx);
    let l: Vec<Gf> = pi[..n].iter().map(|&x| p.bitrev(x)).collect();

    let mut r = vec![0u64; n.div_ceil(64)];
    for i in 0..mt {
        r[i / 64] |= (((c[i / 8] >> (i % 8)) & 1) as u64) << (i % 64);
    }
    let s = synd(p, &gm, &l, &r);
    let locator = bm(p, &s);
    let mut e = vec![0u64; n.div_ceil(64)];
    let mut w = 0usize;
    for (i, &a) in l.iter().enumerate() {
        let z = (p.eval(&locator, a) == 0) as u64;
        e[i / 64] |= z << (i % 64);
        w += z as usize;
    }
    let s_cmp = synd(p, &gm, &l, &e);
    let ok = w == t && s == s_cmp;
    let e_bytes = bits_to_bytes(&e, n);
    let (b, x): (u8, &[u8]) = if ok {
        (1, &e_bytes)
    } else {
        (0, &sk[s_off..s_off + n / 8])
    };
    shake256(&[&[b], x, c], 32).try_into().unwrap()
}
