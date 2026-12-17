//! SLH-DSA-SHA2-256s (FIPS 205), pure mode, for CDSK-78 fixtures only.
//!
//! This is a straight transcription of the FIPS 205 algorithms used to
//! produce and check the synthetic `pq_envelope_v2` known-answer vectors. It
//! is compiled only into the opt-in `pq-kat` test and example targets, never
//! into the `coincube-core` library. It is not constant-time hardened, does
//! not zeroize, and is not a candidate production implementation: production
//! use needs a separately pinned, independently reviewed library.
//!
//! Its key generation and deterministic signatures were cross-checked against
//! OpenSSL 3.5's SLH-DSA provider (see `contrib/pq_kat/openssl_slh_crosscheck.sh`).

use sha2::{Digest, Sha256, Sha512};
use std::convert::TryInto;

/// Security parameter (bytes).
pub const N: usize = 32;
/// Total hypertree height.
pub const H: usize = 64;
/// Hypertree layers.
pub const D: usize = 8;
/// XMSS tree height (H / D).
pub const HP: usize = 8;
/// FORS tree height.
pub const A: usize = 14;
/// FORS trees.
pub const K: usize = 22;
/// Winternitz log2(w).
pub const LG_W: usize = 4;
const W: u32 = 1 << LG_W;
const LEN1: usize = 8 * N / LG_W; // 64
const LEN2: usize = 3;
const LEN: usize = LEN1 + LEN2; // 67
/// Message digest length (bytes).
const M: usize = 47;
const MD_BYTES: usize = (K * A).div_ceil(8); // 39
const TREE_BYTES: usize = (H - H / D).div_ceil(8); // 7
const LEAF_BYTES: usize = (H / D).div_ceil(8); // 1

pub const PUBLIC_KEY_BYTES: usize = 2 * N;
pub const SECRET_KEY_BYTES: usize = 4 * N;
pub const SIGNATURE_BYTES: usize = N + K * (A + 1) * N + (H + D * LEN) * N;
const FORS_SIG_BYTES: usize = K * (A + 1) * N;
const XMSS_SIG_BYTES: usize = (LEN + HP) * N;

const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

#[derive(Clone, Copy, Default)]
struct Adrs([u8; 32]);

impl Adrs {
    fn set_layer(&mut self, l: u32) {
        self.0[0..4].copy_from_slice(&l.to_be_bytes());
    }
    fn set_tree(&mut self, t: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&t.to_be_bytes());
    }
    fn set_type_and_clear(&mut self, ty: u32) {
        self.0[16..20].copy_from_slice(&ty.to_be_bytes());
        self.0[20..32].fill(0);
    }
    fn set_key_pair(&mut self, i: u32) {
        self.0[20..24].copy_from_slice(&i.to_be_bytes());
    }
    fn key_pair(&self) -> u32 {
        u32::from_be_bytes(self.0[20..24].try_into().unwrap())
    }
    fn set_chain(&mut self, i: u32) {
        self.0[24..28].copy_from_slice(&i.to_be_bytes());
    }
    fn set_tree_height(&mut self, z: u32) {
        self.0[24..28].copy_from_slice(&z.to_be_bytes());
    }
    fn set_hash(&mut self, i: u32) {
        self.0[28..32].copy_from_slice(&i.to_be_bytes());
    }
    fn set_tree_index(&mut self, i: u32) {
        self.0[28..32].copy_from_slice(&i.to_be_bytes());
    }
    fn tree_index(&self) -> u32 {
        u32::from_be_bytes(self.0[28..32].try_into().unwrap())
    }
    /// ADRSc: layer (1) || tree (8) || type (1) || last 12 bytes.
    fn compressed(&self) -> [u8; 22] {
        let mut c = [0u8; 22];
        c[0] = self.0[3];
        c[1..9].copy_from_slice(&self.0[8..16]);
        c[9] = self.0[19];
        c[10..22].copy_from_slice(&self.0[20..32]);
        c
    }
}

/// Hash context with SHA-256/SHA-512 states pre-absorbed with
/// `PK.seed || toByte(0, 64 - n)` and `PK.seed || toByte(0, 128 - n)`.
/// Absorbing a full first block once is an exact optimisation of FIPS 205
/// section 11.2.2; it changes no output.
struct Ctx {
    pk_seed: [u8; N],
    sha256_seeded: Sha256,
    sha512_seeded: Sha512,
}

impl Ctx {
    fn new(pk_seed: &[u8; N]) -> Self {
        let mut s256 = Sha256::new();
        s256.update(pk_seed);
        s256.update([0u8; 64 - N]);
        let mut s512 = Sha512::new();
        s512.update(pk_seed);
        s512.update([0u8; 128 - N]);
        Ctx {
            pk_seed: *pk_seed,
            sha256_seeded: s256,
            sha512_seeded: s512,
        }
    }

    /// F and PRF (SHA-256 for n = 32).
    fn f(&self, adrs: &Adrs, m1: &[u8]) -> [u8; N] {
        let mut h = self.sha256_seeded.clone();
        h.update(adrs.compressed());
        h.update(m1);
        h.finalize().into()
    }

    /// H and T_l (SHA-512 for n = 32), truncated to n bytes.
    fn h(&self, adrs: &Adrs, parts: &[&[u8]]) -> [u8; N] {
        let mut h = self.sha512_seeded.clone();
        h.update(adrs.compressed());
        for p in parts {
            h.update(p);
        }
        let out = h.finalize();
        out[..N].try_into().unwrap()
    }
}

fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).expect("any HMAC key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// MGF1-SHA-512(seed, len).
fn mgf1_sha512(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 64);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut h = Sha512::new();
        h.update(seed);
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// H_msg(R, PK.seed, PK.root, M') for n = 32.
fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], msg: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha512::new();
    h.update(r);
    h.update(pk_seed);
    h.update(pk_root);
    for p in msg {
        h.update(p);
    }
    let inner = h.finalize();
    let mut seed = Vec::with_capacity(2 * N + 64);
    seed.extend_from_slice(r);
    seed.extend_from_slice(pk_seed);
    seed.extend_from_slice(&inner);
    mgf1_sha512(&seed, M)
}

/// FIPS 205 Algorithm 4, base_2b.
fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let mut out = Vec::with_capacity(out_len);
    let mut inp = 0usize;
    let mut bits = 0usize;
    let mut total: u64 = 0;
    for _ in 0..out_len {
        while bits < b {
            total = (total << 8) | u64::from(x[inp]);
            inp += 1;
            bits += 8;
        }
        bits -= b;
        out.push(((total >> bits) & ((1u64 << b) - 1)) as u32);
    }
    out
}

fn chain(ctx: &Ctx, x: &[u8; N], i: u32, s: u32, adrs: &mut Adrs) -> [u8; N] {
    let mut tmp = *x;
    for j in i..i + s {
        adrs.set_hash(j);
        tmp = ctx.f(adrs, &tmp);
    }
    tmp
}

fn wots_sk(ctx: &Ctx, sk_seed: &[u8; N], adrs: &Adrs, chain_i: u32) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.set_key_pair(adrs.key_pair());
    sk_adrs.set_chain(chain_i);
    ctx.f(&sk_adrs, sk_seed)
}

fn wots_pk_compress(ctx: &Ctx, adrs: &Adrs, tmp: &[[u8; N]]) -> [u8; N] {
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair(adrs.key_pair());
    let parts: Vec<&[u8]> = tmp.iter().map(|t| t.as_slice()).collect();
    ctx.h(&pk_adrs, &parts)
}

fn wots_pk_gen(ctx: &Ctx, sk_seed: &[u8; N], adrs: &mut Adrs) -> [u8; N] {
    let mut tmp = [[0u8; N]; LEN];
    for (i, t) in tmp.iter_mut().enumerate() {
        let sk = wots_sk(ctx, sk_seed, adrs, i as u32);
        adrs.set_chain(i as u32);
        *t = chain(ctx, &sk, 0, W - 1, adrs);
    }
    wots_pk_compress(ctx, adrs, &tmp)
}

fn wots_msg(m: &[u8; N]) -> Vec<u32> {
    let mut msg = base_2b(m, LG_W, LEN1);
    let mut csum: u32 = msg.iter().map(|v| W - 1 - v).sum();
    csum <<= (8 - ((LEN2 * LG_W) % 8)) % 8;
    let csum_bytes = csum.to_be_bytes();
    let nbytes = (LEN2 * LG_W).div_ceil(8);
    msg.extend(base_2b(&csum_bytes[4 - nbytes..], LG_W, LEN2));
    msg
}

fn wots_sign(ctx: &Ctx, m: &[u8; N], sk_seed: &[u8; N], adrs: &mut Adrs, out: &mut Vec<u8>) {
    let msg = wots_msg(m);
    for (i, &mi) in msg.iter().enumerate() {
        let sk = wots_sk(ctx, sk_seed, adrs, i as u32);
        adrs.set_chain(i as u32);
        out.extend_from_slice(&chain(ctx, &sk, 0, mi, adrs));
    }
}

fn wots_pk_from_sig(ctx: &Ctx, sig: &[u8], m: &[u8; N], adrs: &mut Adrs) -> [u8; N] {
    let msg = wots_msg(m);
    let mut tmp = [[0u8; N]; LEN];
    for (i, &mi) in msg.iter().enumerate() {
        adrs.set_chain(i as u32);
        let s: [u8; N] = sig[i * N..(i + 1) * N].try_into().unwrap();
        tmp[i] = chain(ctx, &s, mi, W - 1 - mi, adrs);
    }
    wots_pk_compress(ctx, adrs, &tmp)
}

fn xmss_node(ctx: &Ctx, sk_seed: &[u8; N], i: u32, z: u32, adrs: &mut Adrs) -> [u8; N] {
    if z == 0 {
        adrs.set_type_and_clear(WOTS_HASH);
        adrs.set_key_pair(i);
        wots_pk_gen(ctx, sk_seed, adrs)
    } else {
        let l = xmss_node(ctx, sk_seed, 2 * i, z - 1, adrs);
        let r = xmss_node(ctx, sk_seed, 2 * i + 1, z - 1, adrs);
        adrs.set_type_and_clear(TREE);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        ctx.h(adrs, &[&l, &r])
    }
}

fn xmss_sign(
    ctx: &Ctx,
    m: &[u8; N],
    sk_seed: &[u8; N],
    idx: u32,
    adrs: &mut Adrs,
    out: &mut Vec<u8>,
) {
    let mut auth = Vec::with_capacity(HP * N);
    for j in 0..HP as u32 {
        let k = (idx >> j) ^ 1;
        auth.extend_from_slice(&xmss_node(ctx, sk_seed, k, j, adrs));
    }
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair(idx);
    wots_sign(ctx, m, sk_seed, adrs, out);
    out.extend_from_slice(&auth);
}

fn xmss_pk_from_sig(ctx: &Ctx, idx: u32, sig: &[u8], m: &[u8; N], adrs: &mut Adrs) -> [u8; N] {
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair(idx);
    let mut node = wots_pk_from_sig(ctx, &sig[..LEN * N], m, adrs);
    let auth = &sig[LEN * N..];
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_index(idx);
    for k in 0..HP {
        adrs.set_tree_height(k as u32 + 1);
        let a = &auth[k * N..(k + 1) * N];
        if (idx >> k) & 1 == 0 {
            adrs.set_tree_index(adrs.tree_index() / 2);
            node = ctx.h(adrs, &[&node, a]);
        } else {
            adrs.set_tree_index((adrs.tree_index() - 1) / 2);
            node = ctx.h(adrs, &[a, &node]);
        }
    }
    node
}

fn ht_sign(
    ctx: &Ctx,
    m: &[u8; N],
    sk_seed: &[u8; N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    out: &mut Vec<u8>,
) {
    let mut adrs = Adrs::default();
    adrs.set_tree(idx_tree);
    let start = out.len();
    xmss_sign(ctx, m, sk_seed, idx_leaf, &mut adrs, out);
    let mut root = xmss_pk_from_sig(ctx, idx_leaf, &out[start..], m, &mut adrs);
    for j in 1..D {
        idx_leaf = (idx_tree & ((1 << HP) - 1)) as u32;
        idx_tree >>= HP;
        adrs.set_layer(j as u32);
        adrs.set_tree(idx_tree);
        let start = out.len();
        xmss_sign(ctx, &root, sk_seed, idx_leaf, &mut adrs, out);
        if j < D - 1 {
            root = xmss_pk_from_sig(ctx, idx_leaf, &out[start..], &root, &mut adrs);
        }
    }
}

fn ht_verify(
    ctx: &Ctx,
    m: &[u8; N],
    sig: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8; N],
) -> bool {
    let mut adrs = Adrs::default();
    adrs.set_tree(idx_tree);
    let mut node = xmss_pk_from_sig(ctx, idx_leaf, &sig[..XMSS_SIG_BYTES], m, &mut adrs);
    for j in 1..D {
        idx_leaf = (idx_tree & ((1 << HP) - 1)) as u32;
        idx_tree >>= HP;
        adrs.set_layer(j as u32);
        adrs.set_tree(idx_tree);
        let s = &sig[j * XMSS_SIG_BYTES..(j + 1) * XMSS_SIG_BYTES];
        node = xmss_pk_from_sig(ctx, idx_leaf, s, &node, &mut adrs);
    }
    &node == pk_root
}

fn fors_sk_gen(ctx: &Ctx, sk_seed: &[u8; N], adrs: &Adrs, idx: u32) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(FORS_PRF);
    sk_adrs.set_key_pair(adrs.key_pair());
    sk_adrs.set_tree_index(idx);
    ctx.f(&sk_adrs, sk_seed)
}

fn fors_node(ctx: &Ctx, sk_seed: &[u8; N], i: u32, z: u32, adrs: &mut Adrs) -> [u8; N] {
    if z == 0 {
        let sk = fors_sk_gen(ctx, sk_seed, adrs, i);
        adrs.set_tree_height(0);
        adrs.set_tree_index(i);
        ctx.f(adrs, &sk)
    } else {
        let l = fors_node(ctx, sk_seed, 2 * i, z - 1, adrs);
        let r = fors_node(ctx, sk_seed, 2 * i + 1, z - 1, adrs);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        ctx.h(adrs, &[&l, &r])
    }
}

fn fors_sign(ctx: &Ctx, md: &[u8], sk_seed: &[u8; N], adrs: &mut Adrs, out: &mut Vec<u8>) {
    let indices = base_2b(md, A, K);
    for (i, &idx) in indices.iter().enumerate() {
        let i = i as u32;
        out.extend_from_slice(&fors_sk_gen(ctx, sk_seed, adrs, (i << A) + idx));
        for j in 0..A as u32 {
            let s = (idx >> j) ^ 1;
            out.extend_from_slice(&fors_node(ctx, sk_seed, (i << (A as u32 - j)) + s, j, adrs));
        }
    }
}

fn fors_pk_from_sig(ctx: &Ctx, sig: &[u8], md: &[u8], adrs: &mut Adrs) -> [u8; N] {
    let indices = base_2b(md, A, K);
    let mut roots = Vec::with_capacity(K * N);
    for (i, &idx) in indices.iter().enumerate() {
        let base = i * (A + 1) * N;
        let sk = &sig[base..base + N];
        adrs.set_tree_height(0);
        adrs.set_tree_index(((i as u32) << A) + idx);
        let mut node = ctx.f(adrs, sk);
        for j in 0..A {
            let a = &sig[base + (j + 1) * N..base + (j + 2) * N];
            adrs.set_tree_height(j as u32 + 1);
            if (idx >> j) & 1 == 0 {
                adrs.set_tree_index(adrs.tree_index() / 2);
                node = ctx.h(adrs, &[&node, a]);
            } else {
                adrs.set_tree_index((adrs.tree_index() - 1) / 2);
                node = ctx.h(adrs, &[a, &node]);
            }
        }
        roots.extend_from_slice(&node);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.set_key_pair(adrs.key_pair());
    ctx.h(&pk_adrs, &[&roots])
}

/// FIPS 205 Algorithm 18, slh_keygen_internal(SK.seed, SK.prf, PK.seed).
/// Returns (public key, secret key).
pub fn keygen_internal(
    sk_seed: &[u8; N],
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
) -> ([u8; PUBLIC_KEY_BYTES], [u8; SECRET_KEY_BYTES]) {
    let ctx = Ctx::new(pk_seed);
    let mut adrs = Adrs::default();
    adrs.set_layer(D as u32 - 1);
    let root = xmss_node(&ctx, sk_seed, 0, HP as u32, &mut adrs);
    let mut pk = [0u8; PUBLIC_KEY_BYTES];
    pk[..N].copy_from_slice(pk_seed);
    pk[N..].copy_from_slice(&root);
    let mut sk = [0u8; SECRET_KEY_BYTES];
    sk[..N].copy_from_slice(sk_seed);
    sk[N..2 * N].copy_from_slice(sk_prf);
    sk[2 * N..].copy_from_slice(&pk);
    (pk, sk)
}

/// Keygen from the 96-byte `SK.seed || SK.prf || PK.seed` split used by the
/// CDSK-52 candidate (section 6.1).
pub fn keygen_from_seeds(seeds: &[u8; 3 * N]) -> ([u8; PUBLIC_KEY_BYTES], [u8; SECRET_KEY_BYTES]) {
    keygen_internal(
        seeds[..N].try_into().unwrap(),
        seeds[N..2 * N].try_into().unwrap(),
        seeds[2 * N..].try_into().unwrap(),
    )
}

fn split_digest(digest: &[u8]) -> (&[u8], u64, u32) {
    let md = &digest[..MD_BYTES];
    let mut tree = 0u64;
    for b in &digest[MD_BYTES..MD_BYTES + TREE_BYTES] {
        tree = (tree << 8) | u64::from(*b);
    }
    let tree_bits = H - H / D;
    if tree_bits < 64 {
        tree &= (1u64 << tree_bits) - 1;
    }
    let mut leaf = 0u32;
    for b in &digest[MD_BYTES + TREE_BYTES..MD_BYTES + TREE_BYTES + LEAF_BYTES] {
        leaf = (leaf << 8) | u32::from(*b);
    }
    leaf &= (1u32 << (H / D)) - 1;
    (md, tree, leaf)
}

/// FIPS 205 Algorithm 19 over an already-encoded message M' (given in parts).
fn sign_internal(msg: &[&[u8]], sk: &[u8; SECRET_KEY_BYTES], addrnd: &[u8; N]) -> Vec<u8> {
    let sk_seed: &[u8; N] = sk[..N].try_into().unwrap();
    let sk_prf = &sk[N..2 * N];
    let pk_seed: &[u8; N] = sk[2 * N..3 * N].try_into().unwrap();
    let pk_root: &[u8; N] = sk[3 * N..].try_into().unwrap();
    let ctx = Ctx::new(pk_seed);

    let mut prf_parts: Vec<&[u8]> = vec![addrnd.as_slice()];
    prf_parts.extend_from_slice(msg);
    let r: [u8; N] = hmac_sha512(sk_prf, &prf_parts)[..N].try_into().unwrap();

    let mut sig = Vec::with_capacity(SIGNATURE_BYTES);
    sig.extend_from_slice(&r);
    let digest = h_msg(&r, pk_seed, pk_root, msg);
    let (md, idx_tree, idx_leaf) = split_digest(&digest);

    let mut adrs = Adrs::default();
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair(idx_leaf);
    let fors_start = sig.len();
    fors_sign(&ctx, md, sk_seed, &mut adrs, &mut sig);
    let pk_fors = fors_pk_from_sig(&ctx, &sig[fors_start..], md, &mut adrs);
    ht_sign(&ctx, &pk_fors, sk_seed, idx_tree, idx_leaf, &mut sig);
    debug_assert_eq!(sig.len(), SIGNATURE_BYTES);
    sig
}

fn verify_internal(msg: &[&[u8]], sig: &[u8], pk: &[u8; PUBLIC_KEY_BYTES]) -> bool {
    if sig.len() != SIGNATURE_BYTES {
        return false;
    }
    let pk_seed: &[u8; N] = pk[..N].try_into().unwrap();
    let pk_root: &[u8; N] = pk[N..].try_into().unwrap();
    let ctx = Ctx::new(pk_seed);
    let r: &[u8; N] = sig[..N].try_into().unwrap();
    let sig_fors = &sig[N..N + FORS_SIG_BYTES];
    let sig_ht = &sig[N + FORS_SIG_BYTES..];
    let digest = h_msg(r, pk_seed, pk_root, msg);
    let (md, idx_tree, idx_leaf) = split_digest(&digest);
    let mut adrs = Adrs::default();
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair(idx_leaf);
    let pk_fors = fors_pk_from_sig(&ctx, sig_fors, md, &mut adrs);
    ht_verify(&ctx, &pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)
}

/// Pure SLH-DSA signing (FIPS 205 Algorithm 22) with an empty context and the
/// deterministic variant (`addrnd = PK.seed`) required by the candidate.
pub fn sign_deterministic(msg: &[u8], sk: &[u8; SECRET_KEY_BYTES]) -> Vec<u8> {
    let pk_seed: [u8; N] = sk[2 * N..3 * N].try_into().unwrap();
    // M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M, with ctx empty.
    sign_internal(&[&[0u8, 0u8], msg], sk, &pk_seed)
}

/// Pure SLH-DSA verification (FIPS 205 Algorithm 24) with an empty context.
pub fn verify(msg: &[u8], sig: &[u8], pk: &[u8; PUBLIC_KEY_BYTES]) -> bool {
    verify_internal(&[&[0u8, 0u8], msg], sig, pk)
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn pq_kat_slh_parameter_sizes_match_fips205_table() {
        assert_eq!(PUBLIC_KEY_BYTES, 64);
        assert_eq!(SECRET_KEY_BYTES, 128);
        assert_eq!(SIGNATURE_BYTES, 29_792);
        assert_eq!(MD_BYTES + TREE_BYTES + LEAF_BYTES, M);
    }

    #[test]
    fn pq_kat_slh_base_2b_matches_fips205_definition() {
        assert_eq!(base_2b(&[0xab, 0xcd], 4, 4), vec![0xa, 0xb, 0xc, 0xd]);
        // 14-bit chunks of 0xffff_0000_...: first chunk all ones.
        assert_eq!(
            base_2b(&[0xff, 0xff, 0x00, 0x00], 14, 2),
            vec![0x3fff, 0x3000]
        );
    }
}
