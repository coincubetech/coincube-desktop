//! Test-only SLH-DSA-SHA2-256s (FIPS 205) used to produce and check the
//! Option B envelope vectors (CDSK-78).
//!
//! This is a plain transcription of the FIPS 205 algorithms for the single
//! parameter set the candidate uses. It is **not** production cryptography: it
//! is not constant time, does not zeroize, and is compiled only into the
//! opt-in `pq-kat` test targets. It is checked against the SPHINCS+ reference
//! `sphincs-sha2-256s-simple` known-answer digest in `pq_kat.rs`.

use hkdf::hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

/// Security parameter `n` in bytes.
pub const N: usize = 32;
const H_PRIME: u32 = 8;
const D: u32 = 8;
const A: u32 = 14;
const K: usize = 22;
const W: u32 = 16;
const LEN1: usize = 64;
const LEN2: usize = 3;
const LEN: usize = LEN1 + LEN2;
/// Bytes of `H_msg` output: 39 (FORS digest) + 7 (tree index) + 1 (leaf index).
const M: usize = 47;
const MD_LEN: usize = 39;

pub const PUBLIC_KEY_LEN: usize = 2 * N;
pub const SECRET_KEY_LEN: usize = 4 * N;
pub const SIGNATURE_LEN: usize =
    (1 + K * (1 + A as usize) + (D * H_PRIME) as usize + D as usize * LEN) * N;

const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

type Node = [u8; N];

/// FIPS 205 address. `w1..w3` are the three type-specific words.
#[derive(Clone, Copy, Default)]
struct Adrs {
    layer: u32,
    tree: u64,
    typ: u32,
    w1: u32,
    w2: u32,
    w3: u32,
}

impl Adrs {
    /// `setTypeAndClear`, keeping the key pair word where the caller needs it.
    fn with_type(self, typ: u32, keypair: u32) -> Self {
        Adrs {
            typ,
            w1: keypair,
            w2: 0,
            w3: 0,
            ..self
        }
    }

    /// The 22-byte compressed address used by the SHA-2 instantiation.
    fn compressed(&self) -> [u8; 22] {
        let mut out = [0u8; 22];
        out[0] = self.layer as u8;
        out[1..9].copy_from_slice(&self.tree.to_be_bytes());
        out[9] = self.typ as u8;
        out[10..14].copy_from_slice(&self.w1.to_be_bytes());
        out[14..18].copy_from_slice(&self.w2.to_be_bytes());
        out[18..22].copy_from_slice(&self.w3.to_be_bytes());
        out
    }
}

/// Hash states already fed `PK.seed` and its zero padding to one block.
#[derive(Clone)]
struct Ctx {
    pk_seed: Node,
    sha256: Sha256,
    sha512: Sha512,
}

fn trunc(digest: &[u8]) -> Node {
    let mut out = [0u8; N];
    out.copy_from_slice(&digest[..N]);
    out
}

impl Ctx {
    fn new(pk_seed: &Node) -> Self {
        let mut sha256 = Sha256::new();
        sha256.update(pk_seed);
        sha256.update([0u8; 64 - N]);
        let mut sha512 = Sha512::new();
        sha512.update(pk_seed);
        sha512.update([0u8; 128 - N]);
        Ctx {
            pk_seed: *pk_seed,
            sha256,
            sha512,
        }
    }

    /// `F` and `PRF`: truncated SHA-256 over one n-byte input.
    fn f(&self, adrs: &Adrs, input: &Node) -> Node {
        let mut h = self.sha256.clone();
        h.update(adrs.compressed());
        h.update(input);
        trunc(&h.finalize())
    }

    /// `H` and `T_l`: truncated SHA-512 (security categories 3 and 5).
    fn t(&self, adrs: &Adrs, parts: &[Node]) -> Node {
        let mut h = self.sha512.clone();
        h.update(adrs.compressed());
        for part in parts {
            h.update(part);
        }
        trunc(&h.finalize())
    }
}

fn chain(ctx: &Ctx, mut x: Node, start: u32, steps: u32, adrs: &mut Adrs) -> Node {
    for j in start..start + steps {
        adrs.w3 = j;
        x = ctx.f(adrs, &x);
    }
    x
}

/// `adrs` must be a WOTS_HASH address with its key pair word set.
fn wots_secret(ctx: &Ctx, sk_seed: &Node, adrs: &Adrs, i: u32) -> Node {
    let mut sk_adrs = adrs.with_type(WOTS_PRF, adrs.w1);
    sk_adrs.w2 = i;
    ctx.f(&sk_adrs, sk_seed)
}

fn wots_pk_gen(ctx: &Ctx, sk_seed: &Node, adrs: &mut Adrs) -> Node {
    let mut tmp = [[0u8; N]; LEN];
    for (i, slot) in tmp.iter_mut().enumerate() {
        let sk = wots_secret(ctx, sk_seed, adrs, i as u32);
        adrs.w2 = i as u32;
        *slot = chain(ctx, sk, 0, W - 1, adrs);
    }
    ctx.t(&adrs.with_type(WOTS_PK, adrs.w1), &tmp)
}

/// Message nibbles followed by the three checksum nibbles.
fn wots_digits(msg: &Node) -> [u32; LEN] {
    let mut out = [0u32; LEN];
    for (i, byte) in msg.iter().enumerate() {
        out[2 * i] = u32::from(byte >> 4);
        out[2 * i + 1] = u32::from(byte & 0x0f);
    }
    let csum: u32 = out[..LEN1].iter().map(|d| W - 1 - d).sum();
    out[LEN1] = (csum >> 8) & 0x0f;
    out[LEN1 + 1] = (csum >> 4) & 0x0f;
    out[LEN1 + 2] = csum & 0x0f;
    out
}

fn wots_sign(ctx: &Ctx, msg: &Node, sk_seed: &Node, adrs: &mut Adrs, out: &mut Vec<u8>) {
    for (i, digit) in wots_digits(msg).iter().enumerate() {
        let sk = wots_secret(ctx, sk_seed, adrs, i as u32);
        adrs.w2 = i as u32;
        out.extend_from_slice(&chain(ctx, sk, 0, *digit, adrs));
    }
}

fn wots_pk_from_sig(ctx: &Ctx, sig: &[u8], msg: &Node, adrs: &mut Adrs) -> Node {
    let mut tmp = [[0u8; N]; LEN];
    for (i, digit) in wots_digits(msg).iter().enumerate() {
        adrs.w2 = i as u32;
        tmp[i] = chain(ctx, node_at(sig, i), *digit, W - 1 - digit, adrs);
    }
    ctx.t(&adrs.with_type(WOTS_PK, adrs.w1), &tmp)
}

fn node_at(bytes: &[u8], index: usize) -> Node {
    trunc(&bytes[index * N..])
}

/// Every level of one XMSS tree, leaves first. `adrs` selects layer and tree.
fn xmss_levels(ctx: &Ctx, sk_seed: &Node, adrs: &Adrs) -> Vec<Vec<Node>> {
    let leaves: Vec<Node> = (0..1u32 << H_PRIME)
        .map(|i| wots_pk_gen(ctx, sk_seed, &mut adrs.with_type(WOTS_HASH, i)))
        .collect();
    let mut levels = vec![leaves];
    for z in 1..=H_PRIME {
        let below = &levels[levels.len() - 1];
        let mut node_adrs = adrs.with_type(TREE, 0);
        node_adrs.w2 = z;
        let level = below
            .chunks(2)
            .enumerate()
            .map(|(i, pair)| {
                node_adrs.w3 = i as u32;
                ctx.t(&node_adrs, pair)
            })
            .collect();
        levels.push(level);
    }
    levels
}

/// Appends `SIG_XMSS` for `msg` at leaf `idx` and returns the tree root.
fn xmss_sign(
    ctx: &Ctx,
    msg: &Node,
    sk_seed: &Node,
    idx: u32,
    adrs: &Adrs,
    out: &mut Vec<u8>,
) -> Node {
    let levels = xmss_levels(ctx, sk_seed, adrs);
    wots_sign(ctx, msg, sk_seed, &mut adrs.with_type(WOTS_HASH, idx), out);
    for (j, level) in levels.iter().take(H_PRIME as usize).enumerate() {
        out.extend_from_slice(&level[((idx >> j) ^ 1) as usize]);
    }
    levels[H_PRIME as usize][0]
}

/// Climbs an authentication path. `adrs` is a tree-node address whose index
/// word is the leaf position; heights start at 1.
fn climb(ctx: &Ctx, mut node: Node, leaf: u32, auth: &[u8], height: u32, adrs: &mut Adrs) -> Node {
    for k in 0..height {
        adrs.w2 = k + 1;
        let sibling = node_at(auth, k as usize);
        adrs.w3 >>= 1;
        node = if (leaf >> k) & 1 == 0 {
            ctx.t(adrs, &[node, sibling])
        } else {
            ctx.t(adrs, &[sibling, node])
        };
    }
    node
}

fn xmss_pk_from_sig(ctx: &Ctx, idx: u32, sig: &[u8], msg: &Node, adrs: &Adrs) -> Node {
    let node = wots_pk_from_sig(ctx, sig, msg, &mut adrs.with_type(WOTS_HASH, idx));
    let mut tree_adrs = adrs.with_type(TREE, 0);
    tree_adrs.w3 = idx;
    climb(ctx, node, idx, &sig[LEN * N..], H_PRIME, &mut tree_adrs)
}

/// `base_2b(md, a, k)`: the k FORS leaf indices, most significant bits first.
fn fors_indices(md: &[u8]) -> [u32; K] {
    let mut out = [0u32; K];
    let (mut input, mut bits, mut total) = (0usize, 0u32, 0u64);
    for slot in out.iter_mut() {
        while bits < A {
            total = (total << 8) | u64::from(md[input]);
            input += 1;
            bits += 8;
        }
        bits -= A;
        *slot = ((total >> bits) & ((1 << A) - 1)) as u32;
    }
    out
}

fn fors_secret(ctx: &Ctx, sk_seed: &Node, adrs: &Adrs, idx: u32) -> Node {
    let mut sk_adrs = adrs.with_type(FORS_PRF, adrs.w1);
    sk_adrs.w3 = idx;
    ctx.f(&sk_adrs, sk_seed)
}

/// Appends `SIG_FORS` and returns the FORS public key. `adrs` is a FORS_TREE
/// address with its key pair word set.
fn fors_sign(ctx: &Ctx, md: &[u8], sk_seed: &Node, adrs: &Adrs, out: &mut Vec<u8>) -> Node {
    let mut roots = [[0u8; N]; K];
    for (i, index) in fors_indices(md).iter().enumerate() {
        let base = (i as u32) << A;
        out.extend_from_slice(&fors_secret(ctx, sk_seed, adrs, base + index));
        let mut node_adrs = *adrs;
        let mut level: Vec<Node> = (0..1u32 << A)
            .map(|leaf| {
                node_adrs.w2 = 0;
                node_adrs.w3 = base + leaf;
                ctx.f(&node_adrs, &fors_secret(ctx, sk_seed, adrs, base + leaf))
            })
            .collect();
        for j in 0..A {
            out.extend_from_slice(&level[((index >> j) ^ 1) as usize]);
            node_adrs.w2 = j + 1;
            level = level
                .chunks(2)
                .enumerate()
                .map(|(pos, pair)| {
                    node_adrs.w3 = ((i as u32) << (A - j - 1)) + pos as u32;
                    ctx.t(&node_adrs, pair)
                })
                .collect();
        }
        roots[i] = level[0];
    }
    ctx.t(&adrs.with_type(FORS_ROOTS, adrs.w1), &roots)
}

fn fors_pk_from_sig(ctx: &Ctx, sig: &[u8], md: &[u8], adrs: &Adrs) -> Node {
    let mut roots = [[0u8; N]; K];
    for (i, index) in fors_indices(md).iter().enumerate() {
        let tree = &sig[i * (A as usize + 1) * N..];
        let mut node_adrs = *adrs;
        node_adrs.w2 = 0;
        node_adrs.w3 = ((i as u32) << A) + index;
        let leaf = ctx.f(&node_adrs, &node_at(tree, 0));
        roots[i] = climb(ctx, leaf, *index, &tree[N..], A, &mut node_adrs);
    }
    ctx.t(&adrs.with_type(FORS_ROOTS, adrs.w1), &roots)
}

/// `(md, idx_tree, idx_leaf)` from `H_msg`.
fn message_digest(r: &[u8], pk: &[u8; PUBLIC_KEY_LEN], msg: &[&[u8]]) -> ([u8; MD_LEN], u64, u32) {
    let mut inner = Sha512::new();
    inner.update(r);
    inner.update(pk);
    for part in msg {
        inner.update(part);
    }
    // MGF1-SHA-512 with a 47-byte output is a single block with counter 0.
    let mut outer = Sha512::new();
    outer.update(r);
    outer.update(&pk[..N]);
    outer.update(inner.finalize());
    outer.update(0u32.to_be_bytes());
    let digest = outer.finalize();
    let mut md = [0u8; MD_LEN];
    md.copy_from_slice(&digest[..MD_LEN]);
    let mut tree = [0u8; 8];
    tree[1..].copy_from_slice(&digest[MD_LEN..M - 1]);
    (md, u64::from_be_bytes(tree), u32::from(digest[M - 1]))
}

/// A key pair in the FIPS 205 byte encodings.
#[derive(Clone)]
pub struct KeyPair {
    /// `SK.seed || SK.prf || PK.seed || PK.root`.
    pub secret: [u8; SECRET_KEY_LEN],
}

impl KeyPair {
    /// `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`.
    pub fn from_seeds(sk_seed: &Node, sk_prf: &Node, pk_seed: &Node) -> Self {
        let ctx = Ctx::new(pk_seed);
        let top = Adrs {
            layer: D - 1,
            ..Adrs::default()
        };
        let root = xmss_levels(&ctx, sk_seed, &top)[H_PRIME as usize][0];
        let mut secret = [0u8; SECRET_KEY_LEN];
        secret[..N].copy_from_slice(sk_seed);
        secret[N..2 * N].copy_from_slice(sk_prf);
        secret[2 * N..3 * N].copy_from_slice(pk_seed);
        secret[3 * N..].copy_from_slice(&root);
        KeyPair { secret }
    }

    /// `PK.seed || PK.root`.
    pub fn public(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out.copy_from_slice(&self.secret[2 * N..]);
        out
    }

    /// `slh_sign_internal`. `addrnd = None` is the deterministic variant
    /// (`opt_rand = PK.seed`). `msg` parts are concatenated.
    pub fn sign_internal(&self, msg: &[&[u8]], addrnd: Option<&Node>) -> Vec<u8> {
        let sk_seed = node_at(&self.secret, 0);
        let pk = self.public();
        let ctx = Ctx::new(&node_at(&pk, 0));
        let mut mac = Hmac::<Sha512>::new_from_slice(&self.secret[N..2 * N])
            .expect("HMAC accepts any key length");
        mac.update(addrnd.unwrap_or(&ctx.pk_seed));
        for part in msg {
            mac.update(part);
        }
        let r = trunc(&mac.finalize().into_bytes());
        let (md, mut idx_tree, mut idx_leaf) = message_digest(&r, &pk, msg);

        let mut sig = Vec::with_capacity(SIGNATURE_LEN);
        sig.extend_from_slice(&r);
        let fors_adrs = Adrs {
            tree: idx_tree,
            ..Adrs::default()
        }
        .with_type(FORS_TREE, idx_leaf);
        let mut root = fors_sign(&ctx, &md, &sk_seed, &fors_adrs, &mut sig);
        for layer in 0..D {
            let adrs = Adrs {
                layer,
                tree: idx_tree,
                ..Adrs::default()
            };
            root = xmss_sign(&ctx, &root, &sk_seed, idx_leaf, &adrs, &mut sig);
            idx_leaf = (idx_tree & ((1 << H_PRIME) - 1)) as u32;
            idx_tree >>= H_PRIME;
        }
        debug_assert_eq!(sig.len(), SIGNATURE_LEN);
        debug_assert_eq!(root, node_at(&pk, 1));
        sig
    }

    /// Pure `slh_sign` with an empty context and deterministic randomizer,
    /// the mode the candidate specifies.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sign_internal(&[&PURE_EMPTY_CONTEXT, msg], None)
    }
}

/// `toByte(0, 1) || toByte(|ctx|, 1)` for pure signing with an empty context.
const PURE_EMPTY_CONTEXT: [u8; 2] = [0, 0];

/// `slh_verify_internal`.
pub fn verify_internal(pk: &[u8; PUBLIC_KEY_LEN], msg: &[&[u8]], sig: &[u8]) -> bool {
    if sig.len() != SIGNATURE_LEN {
        return false;
    }
    let ctx = Ctx::new(&node_at(pk, 0));
    let (r, rest) = sig.split_at(N);
    let (fors_sig, ht_sig) = rest.split_at(K * (A as usize + 1) * N);
    let (md, mut idx_tree, mut idx_leaf) = message_digest(r, pk, msg);
    let fors_adrs = Adrs {
        tree: idx_tree,
        ..Adrs::default()
    }
    .with_type(FORS_TREE, idx_leaf);
    let mut node = fors_pk_from_sig(&ctx, fors_sig, &md, &fors_adrs);
    for (layer, xmss_sig) in ht_sig.chunks(N * (LEN + H_PRIME as usize)).enumerate() {
        let adrs = Adrs {
            layer: layer as u32,
            tree: idx_tree,
            ..Adrs::default()
        };
        node = xmss_pk_from_sig(&ctx, idx_leaf, xmss_sig, &node, &adrs);
        idx_leaf = (idx_tree & ((1 << H_PRIME) - 1)) as u32;
        idx_tree >>= H_PRIME;
    }
    node == node_at(pk, 1)
}

/// Pure `slh_verify` with an empty context.
pub fn verify(pk: &[u8; PUBLIC_KEY_LEN], msg: &[u8], sig: &[u8]) -> bool {
    verify_internal(pk, &[&PURE_EMPTY_CONTEXT, msg], sig)
}
