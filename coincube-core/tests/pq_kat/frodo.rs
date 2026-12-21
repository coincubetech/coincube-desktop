//! Test-only FrodoKEM (NIST round 3 specification, the revision whose sizes
//! `docs/BENCH-pq-envelope-v2.md` quotes) for the fallback comparison of
//! CDSK-78. One generic implementation serves every parameter set:
//!
//! - `FRODO_640_SHAKE` exists only to pin the code to a published answer: the
//!   NIST `PQCkemKAT_19888_shake.rsp` digest, replayed in `tests/pq_kat.rs`.
//! - `FRODO_1344_SHAKE` and `FRODO_1344_AES` are the benchmarked fallback
//!   candidates. They run the same code with different constants.
//!
//! It is written for clarity, not speed or side-channel resistance, and is
//! never linked into the library.

use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes_gcm::aes::Aes128;

use super::keccak::Shake;

const NBAR: usize = 8;
const SEED_A_LEN: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MatrixA {
    Shake128,
    Aes128,
}

pub struct Params {
    pub name: &'static str,
    n: usize,
    /// log2(q).
    d: u32,
    /// Bits encoded per matrix entry.
    b: u32,
    /// Byte length of s, seedSE, k, pkh, mu and the shared secret.
    len: usize,
    /// SHAKE128 for the 640 set, SHAKE256 otherwise.
    wide_shake: bool,
    matrix_a: MatrixA,
    cdf: &'static [u16],
}

const CDF_640: [u16; 13] = [
    4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767,
];
const CDF_1344: [u16; 7] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

pub const FRODO_640_SHAKE: Params = Params {
    name: "FrodoKEM-640-SHAKE",
    n: 640,
    d: 15,
    b: 2,
    len: 16,
    wide_shake: false,
    matrix_a: MatrixA::Shake128,
    cdf: &CDF_640,
};

pub const FRODO_1344_SHAKE: Params = Params {
    name: "FrodoKEM-1344-SHAKE",
    n: 1344,
    d: 16,
    b: 4,
    len: 32,
    wide_shake: true,
    matrix_a: MatrixA::Shake128,
    cdf: &CDF_1344,
};

pub const FRODO_1344_AES: Params = Params {
    name: "FrodoKEM-1344-AES",
    matrix_a: MatrixA::Aes128,
    ..FRODO_1344_SHAKE
};

impl Params {
    fn q_mask(&self) -> u16 {
        ((1u32 << self.d) - 1) as u16
    }

    fn packed_len(&self, entries: usize) -> usize {
        entries * self.d as usize / 8
    }

    pub fn public_key_len(&self) -> usize {
        SEED_A_LEN + self.packed_len(self.n * NBAR)
    }

    pub fn secret_key_len(&self) -> usize {
        self.len + self.public_key_len() + 2 * self.n * NBAR + self.len
    }

    pub fn ciphertext_len(&self) -> usize {
        self.packed_len(self.n * NBAR) + self.packed_len(NBAR * NBAR)
    }

    pub fn shared_secret_len(&self) -> usize {
        self.len
    }

    /// `s || seedSE || z`.
    pub fn keygen_seed_len(&self) -> usize {
        2 * self.len + SEED_A_LEN
    }

    /// `mu`.
    pub fn encaps_seed_len(&self) -> usize {
        self.len
    }

    fn shake(&self, parts: &[&[u8]], len: usize) -> Vec<u8> {
        let mut shake = if self.wide_shake {
            Shake::shake256()
        } else {
            Shake::shake128()
        };
        parts.iter().for_each(|part| {
            shake.absorb(part);
        });
        let mut out = vec![0u8; len];
        shake.squeeze(&mut out);
        out
    }

    /// The `n x n` matrix A, row-major.
    fn matrix_a(&self, seed_a: &[u8]) -> Vec<u16> {
        let n = self.n;
        let mut a = vec![0u16; n * n];
        match self.matrix_a {
            MatrixA::Shake128 => {
                let mut row_bytes = vec![0u8; 2 * n];
                for (i, row) in a.chunks_mut(n).enumerate() {
                    let mut shake = Shake::shake128();
                    shake.absorb(&(i as u16).to_le_bytes()).absorb(seed_a);
                    shake.squeeze(&mut row_bytes);
                    for (entry, pair) in row.iter_mut().zip(row_bytes.chunks(2)) {
                        *entry = u16::from_le_bytes([pair[0], pair[1]]);
                    }
                }
            }
            MatrixA::Aes128 => {
                let cipher = Aes128::new(GenericArray::from_slice(seed_a));
                for (i, row) in a.chunks_mut(n).enumerate() {
                    for (j, eight) in row.chunks_mut(8).enumerate() {
                        let mut block = [0u8; 16];
                        block[..2].copy_from_slice(&(i as u16).to_le_bytes());
                        block[2..4].copy_from_slice(&((8 * j) as u16).to_le_bytes());
                        let mut block = GenericArray::from(block);
                        cipher.encrypt_block(&mut block);
                        for (entry, pair) in eight.iter_mut().zip(block.chunks(2)) {
                            *entry = u16::from_le_bytes([pair[0], pair[1]]);
                        }
                    }
                }
            }
        }
        let mask = self.q_mask();
        a.iter_mut().for_each(|entry| *entry &= mask);
        a
    }

    /// Error samples from little-endian 16-bit words, as two's complement.
    fn sample(&self, bytes: &[u8]) -> Vec<u16> {
        bytes
            .chunks(2)
            .map(|pair| {
                let r = u16::from_le_bytes([pair[0], pair[1]]);
                let t = r >> 1;
                let magnitude = self.cdf[..self.cdf.len() - 1]
                    .iter()
                    .filter(|bound| t > **bound)
                    .count() as u16;
                if r & 1 == 1 {
                    magnitude.wrapping_neg()
                } else {
                    magnitude
                }
            })
            .collect()
    }

    /// Packs `d`-bit entries most significant bit first.
    fn pack(&self, entries: &[u16]) -> Vec<u8> {
        let mut out = vec![0u8; self.packed_len(entries.len())];
        let mut bit = 0usize;
        for entry in entries {
            for k in (0..self.d).rev() {
                if (entry >> k) & 1 == 1 {
                    out[bit / 8] |= 0x80 >> (bit % 8);
                }
                bit += 1;
            }
        }
        out
    }

    fn unpack(&self, bytes: &[u8], entries: usize) -> Vec<u16> {
        let mut bit = 0usize;
        (0..entries)
            .map(|_| {
                (0..self.d).fold(0u16, |entry, _| {
                    let value = (bytes[bit / 8] >> (7 - bit % 8)) & 1;
                    bit += 1;
                    (entry << 1) | u16::from(value)
                })
            })
            .collect()
    }

    /// `mu` as an `NBAR x NBAR` matrix carrying `b` bits per entry.
    fn encode(&self, mu: &[u8]) -> Vec<u16> {
        (0..NBAR * NBAR)
            .map(|entry| {
                let value = (0..self.b as usize).fold(0u16, |value, l| {
                    let bit = entry * self.b as usize + l;
                    value | (u16::from((mu[bit / 8] >> (bit % 8)) & 1) << l)
                });
                value << (self.d - self.b)
            })
            .collect()
    }

    fn decode(&self, matrix: &[u16]) -> Vec<u8> {
        let mut mu = vec![0u8; self.len];
        for (entry, value) in matrix.iter().enumerate() {
            let rounded = (u32::from(*value & self.q_mask()) + (1 << (self.d - self.b - 1)))
                >> (self.d - self.b);
            for l in 0..self.b as usize {
                let bit = entry * self.b as usize + l;
                mu[bit / 8] |= (((rounded >> l) & 1) as u8) << (bit % 8);
            }
        }
        mu
    }

    /// `S' A + E'` with `S'` and `E'` both `NBAR x n`.
    fn sa_plus_e(&self, s: &[u16], a: &[u16], e: &[u16]) -> Vec<u16> {
        let n = self.n;
        let mut out = e.to_vec();
        for (s_row, out_row) in s.chunks(n).zip(out.chunks_mut(n)) {
            for (s_entry, a_row) in s_row.iter().zip(a.chunks(n)) {
                for (out_entry, a_entry) in out_row.iter_mut().zip(a_row) {
                    *out_entry = out_entry.wrapping_add(s_entry.wrapping_mul(*a_entry));
                }
            }
        }
        out
    }

    /// `S' B + E''` with `B` `n x NBAR`.
    fn sb_plus_e(&self, s: &[u16], b: &[u16], e: &[u16]) -> Vec<u16> {
        let mut out = e.to_vec();
        for (s_row, out_row) in s.chunks(self.n).zip(out.chunks_mut(NBAR)) {
            for (s_entry, b_row) in s_row.iter().zip(b.chunks(NBAR)) {
                for (out_entry, b_entry) in out_row.iter_mut().zip(b_row) {
                    *out_entry = out_entry.wrapping_add(s_entry.wrapping_mul(*b_entry));
                }
            }
        }
        out
    }

    /// Deterministic key generation from `s || seedSE || z`.
    pub fn keygen(&self, seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
        assert_eq!(seed.len(), self.keygen_seed_len());
        let n = self.n;
        let (s, rest) = seed.split_at(self.len);
        let (seed_se, z) = rest.split_at(self.len);
        let seed_a = self.shake(&[z], SEED_A_LEN);
        let r = self.shake(&[&[0x5f], seed_se], 4 * n * NBAR);
        // S is kept transposed (NBAR x n); E is n x NBAR.
        let s_t = self.sample(&r[..2 * n * NBAR]);
        let e = self.sample(&r[2 * n * NBAR..]);
        let a = self.matrix_a(&seed_a);
        let mut b = e;
        for (a_row, b_row) in a.chunks(n).zip(b.chunks_mut(NBAR)) {
            for (b_entry, s_row) in b_row.iter_mut().zip(s_t.chunks(n)) {
                let dot = a_row
                    .iter()
                    .zip(s_row)
                    .fold(0u16, |acc, (x, y)| acc.wrapping_add(x.wrapping_mul(*y)));
                *b_entry = b_entry.wrapping_add(dot) & self.q_mask();
            }
        }
        let public_key = [&seed_a[..], &self.pack(&b)].concat();
        let pkh = self.shake(&[&public_key], self.len);
        let mut secret_key = [s, &public_key[..]].concat();
        s_t.iter()
            .for_each(|entry| secret_key.extend_from_slice(&entry.to_le_bytes()));
        secret_key.extend_from_slice(&pkh);
        (public_key, secret_key)
    }

    /// The ciphertext matrices `(B', C)` for `mu` under a public key.
    fn encrypt(&self, seed_a: &[u8], b: &[u16], seed_se: &[u8], mu: &[u8]) -> (Vec<u16>, Vec<u16>) {
        let n = self.n;
        let r = self.shake(&[&[0x96], seed_se], 2 * (2 * n * NBAR + NBAR * NBAR));
        let samples = self.sample(&r);
        let (s, rest) = samples.split_at(n * NBAR);
        let (e1, e2) = rest.split_at(n * NBAR);
        let mask = self.q_mask();
        let mut b_prime = self.sa_plus_e(s, &self.matrix_a(seed_a), e1);
        b_prime.iter_mut().for_each(|entry| *entry &= mask);
        let mut c = self.sb_plus_e(s, b, e2);
        c.iter_mut()
            .zip(self.encode(mu))
            .for_each(|(entry, message)| *entry = entry.wrapping_add(message) & mask);
        (b_prime, c)
    }

    /// Deterministic encapsulation with the message `mu`.
    pub fn encaps(&self, public_key: &[u8], mu: &[u8]) -> (Vec<u8>, Vec<u8>) {
        assert_eq!(public_key.len(), self.public_key_len());
        assert_eq!(mu.len(), self.encaps_seed_len());
        let (seed_a, packed_b) = public_key.split_at(SEED_A_LEN);
        let pkh = self.shake(&[public_key], self.len);
        let seed_se_k = self.shake(&[&pkh, mu], 2 * self.len);
        let (seed_se, k) = seed_se_k.split_at(self.len);
        let b = self.unpack(packed_b, self.n * NBAR);
        let (b_prime, c) = self.encrypt(seed_a, &b, seed_se, mu);
        let ciphertext = [self.pack(&b_prime), self.pack(&c)].concat();
        let shared_secret = self.shake(&[&ciphertext, k], self.len);
        (ciphertext, shared_secret)
    }

    pub fn decaps(&self, secret_key: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        assert_eq!(secret_key.len(), self.secret_key_len());
        assert_eq!(ciphertext.len(), self.ciphertext_len());
        let n = self.n;
        let (s, rest) = secret_key.split_at(self.len);
        let (public_key, rest) = rest.split_at(self.public_key_len());
        let (s_t_bytes, pkh) = rest.split_at(2 * n * NBAR);
        let (seed_a, packed_b) = public_key.split_at(SEED_A_LEN);
        let s_t: Vec<u16> = s_t_bytes
            .chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let (c1, c2) = ciphertext.split_at(self.packed_len(n * NBAR));
        let b_prime = self.unpack(c1, n * NBAR);
        let c = self.unpack(c2, NBAR * NBAR);
        // M = C - B' S, with S given as its transpose.
        let mut m = c.clone();
        for (b_row, m_row) in b_prime.chunks(n).zip(m.chunks_mut(NBAR)) {
            for (m_entry, s_row) in m_row.iter_mut().zip(s_t.chunks(n)) {
                let dot = b_row
                    .iter()
                    .zip(s_row)
                    .fold(0u16, |acc, (x, y)| acc.wrapping_add(x.wrapping_mul(*y)));
                *m_entry = m_entry.wrapping_sub(dot);
            }
        }
        let mu = self.decode(&m);
        let seed_se_k = self.shake(&[pkh, &mu], 2 * self.len);
        let (seed_se, k) = seed_se_k.split_at(self.len);
        let b = self.unpack(packed_b, n * NBAR);
        let (b_check, c_check) = self.encrypt(seed_a, &b, seed_se, &mu);
        // Implicit rejection: a mismatch keys the secret with s instead of k.
        let key = if b_check == b_prime && c_check == c {
            k
        } else {
            s
        };
        self.shake(&[ciphertext, key], self.len)
    }
}
