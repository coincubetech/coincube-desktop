//! Test-only Classic McEliece, written from the specification dated
//! 2022-10-23 that `docs/SPEC-pq-envelope-v2.md` cites (no plaintext
//! confirmation: the ciphertext is the syndrome alone).
//!
//! It provides the operations CDSK-78 needs:
//!
//! - `SeededKeyGen(delta)` with the specification's own expansion, rejection
//!   and retry sequence, for `mceliece8192128` (spec KEM profile `0001`) and
//!   the benchmarked `mceliece6960119f` and `mceliece348864f` sets;
//! - encapsulation from a caller-supplied byte stream, so a vector can fix
//!   the randomness, and decapsulation with implicit rejection;
//! - the canonical byte encodings: public key `T`, secret key
//!   `delta || c || g || control bits || s`, ciphertext `C = H e`.
//!
//! It is simple, variable-time code on heap vectors. It must never be linked
//! into the library, and its timings bound a naive implementation only.
//!
//! **Not cross-checked against a second implementation.** No Classic McEliece
//! library or NIST response file was available offline when this was
//! written, so the vectors it produces are self-consistent known answers of
//! this code (see `known_gaps` in the vector file).

use super::keccak::{shake256, Shake};

pub struct Params {
    pub name: &'static str,
    /// Field size exponent: the field is GF(2^m).
    m: usize,
    /// Code length.
    n: usize,
    /// Number of correctable errors.
    t: usize,
    /// The `f` parameter sets: semi-systematic form with (mu, nu) = (32, 64).
    semi_systematic: bool,
    /// The low terms `(exponent, coefficient)` of the monic polynomial F(y)
    /// that defines GF(2^mt) over GF(2^m).
    extension_tail: &'static [(usize, u16)],
}

/// f(z) = z^13 + z^4 + z^3 + z + 1, F(y) = y^128 + y^7 + y^2 + y + 1.
pub const MCELIECE_8192128: Params = Params {
    name: "mceliece8192128",
    m: 13,
    n: 8192,
    t: 128,
    semi_systematic: false,
    extension_tail: &[(7, 1), (2, 1), (1, 1), (0, 1)],
};

/// f(z) = z^13 + z^4 + z^3 + z + 1, F(y) = y^119 + y^8 + 1.
pub const MCELIECE_6960119F: Params = Params {
    name: "mceliece6960119f",
    m: 13,
    n: 6960,
    t: 119,
    semi_systematic: true,
    extension_tail: &[(8, 1), (0, 1)],
};

/// f(z) = z^12 + z^3 + 1, F(y) = y^64 + y^3 + y + z.
pub const MCELIECE_348864F: Params = Params {
    name: "mceliece348864f",
    m: 12,
    n: 3488,
    t: 64,
    semi_systematic: true,
    extension_tail: &[(3, 1), (1, 1), (0, 2)],
};

pub const SHARED_SECRET_LEN: usize = 32;
const SEMI_MU: usize = 32;
const SEMI_NU: usize = 64;

/// GF(2^m) through log and antilog tables.
struct Field {
    order: usize,
    exp: Vec<u16>,
    log: Vec<u16>,
}

impl Field {
    fn new(m: usize) -> Self {
        let modulus: u32 = match m {
            12 => 0x1009,
            13 => 0x201b,
            _ => panic!("no field polynomial for m = {}", m),
        };
        let slow_mul = |a: u16, b: u16| -> u16 {
            let mut product = 0u32;
            for bit in 0..m {
                if (b >> bit) & 1 == 1 {
                    product ^= u32::from(a) << bit;
                }
            }
            for bit in (m..2 * m).rev() {
                if (product >> bit) & 1 == 1 {
                    product ^= modulus << (bit - m);
                }
            }
            product as u16
        };
        let order = (1usize << m) - 1;
        // Any generator gives the same field arithmetic; take the first.
        for generator in 2..=order as u16 {
            let mut exp = Vec::with_capacity(2 * order);
            let mut x = 1u16;
            loop {
                exp.push(x);
                x = slow_mul(x, generator);
                if x == 1 {
                    break;
                }
            }
            if exp.len() == order {
                let mut log = vec![0u16; order + 1];
                for (power, value) in exp.iter().enumerate() {
                    log[usize::from(*value)] = power as u16;
                }
                exp.extend_from_within(..);
                return Field { order, exp, log };
            }
        }
        panic!("GF(2^{}) has a generator", m);
    }

    fn mul(&self, a: u16, b: u16) -> u16 {
        if a == 0 || b == 0 {
            0
        } else {
            self.exp[usize::from(self.log[usize::from(a)]) + usize::from(self.log[usize::from(b)])]
        }
    }

    /// The inverse of a nonzero element.
    fn inv(&self, a: u16) -> u16 {
        assert_ne!(a, 0, "zero has no inverse");
        self.exp[self.order - usize::from(self.log[usize::from(a)])]
    }

    /// Evaluates the monic polynomial with low coefficients `g` at `a`.
    fn eval_monic(&self, g: &[u16], a: u16) -> u16 {
        g.iter()
            .rev()
            .fold(1u16, |acc, coefficient| self.mul(acc, a) ^ coefficient)
    }
}

fn bit(words: &[u64], index: usize) -> bool {
    (words[index / 64] >> (index % 64)) & 1 == 1
}

fn flip(words: &mut [u64], index: usize) {
    words[index / 64] ^= 1 << (index % 64);
}

fn byte_bit(bytes: &[u8], index: usize) -> bool {
    (bytes[index / 8] >> (index % 8)) & 1 == 1
}

fn set_byte_bit(bytes: &mut [u8], index: usize) {
    bytes[index / 8] |= 1 << (index % 8);
}

fn reverse_bits(value: u16, m: usize) -> u16 {
    value.reverse_bits() >> (16 - m)
}

fn load_field_elements(bytes: &[u8], m: usize) -> Vec<u16> {
    let mask = (1u16 << m) - 1;
    bytes
        .chunks(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]) & mask)
        .collect()
}

/// One conditional-swap layer of a Benes network with stride `2^s`.
fn layer(p: &mut [u16], control_bits: &[u8], first_bit: usize, s: usize) {
    let stride = 1usize << s;
    let mut index = first_bit;
    for block in (0..p.len()).step_by(2 * stride) {
        for j in block..block + stride {
            if byte_bit(control_bits, index) {
                p.swap(j, j + stride);
            }
            index += 1;
        }
    }
}

/// Applies the whole network to the identity: the permutation it encodes.
fn permutation_from_control_bits(control_bits: &[u8], m: usize) -> Vec<u16> {
    let q = 1usize << m;
    let mut p: Vec<u16> = (0..q as u16).collect();
    let strides = (0..m).chain((0..m - 1).rev());
    for (position, s) in strides.enumerate() {
        layer(&mut p, control_bits, position * q / 2, s);
    }
    p
}

/// Bernstein's control-bit formulas ("Verified fast formulas for control bits
/// for permutation networks"), written with plain arrays instead of sorts.
fn control_bits_recursion(out: &mut [u8], pos: usize, step: usize, pi: &[u16]) {
    let n = pi.len();
    if n == 2 {
        if pi[0] == 1 {
            set_byte_bit(out, pos);
        }
        return;
    }
    let mut inverse = vec![0u16; n];
    for (x, image) in pi.iter().enumerate() {
        inverse[usize::from(*image)] = x as u16;
    }
    // pibar = pi . flip . pi^-1 . flip, and c(x) = the least element of the
    // orbit of x under pibar.
    let pibar: Vec<usize> = (0..n)
        .map(|y| usize::from(pi[usize::from(inverse[y ^ 1]) ^ 1]))
        .collect();
    let mut c = vec![usize::MAX; n];
    for start in 0..n {
        if c[start] != usize::MAX {
            continue;
        }
        // `start` is the least unvisited element, so it is its orbit's minimum.
        let mut x = start;
        while c[x] == usize::MAX {
            c[x] = start;
            x = pibar[x];
        }
    }
    let half = n / 2;
    let mut first = vec![0usize; n];
    for j in 0..half {
        let f = c[2 * j] & 1;
        if f == 1 {
            set_byte_bit(out, pos + j * step);
        }
        first[2 * j] = 2 * j + f;
        first[2 * j + 1] = (2 * j + f) ^ 1;
    }
    let first_pi: Vec<usize> = pi.iter().map(|image| first[usize::from(*image)]).collect();
    let w = n.trailing_zeros() as usize;
    let last_pos = pos + (2 * w - 2) * step * half;
    let mut last = vec![0usize; n];
    for k in 0..half {
        let l = first_pi[2 * k] & 1;
        if l == 1 {
            set_byte_bit(out, last_pos + k * step);
        }
        last[2 * k] = 2 * k + l;
        last[2 * k + 1] = (2 * k + l) ^ 1;
    }
    let middle = |z: usize| first_pi[last[z]];
    let even: Vec<u16> = (0..half).map(|j| (middle(2 * j) >> 1) as u16).collect();
    let odd: Vec<u16> = (0..half).map(|j| (middle(2 * j + 1) >> 1) as u16).collect();
    let inner = pos + step * half;
    control_bits_recursion(out, inner, 2 * step, &even);
    control_bits_recursion(out, inner + step, 2 * step, &odd);
}

fn control_bits_from_permutation(pi: &[u16], m: usize) -> Vec<u8> {
    let q = 1usize << m;
    let mut out = vec![0u8; ((2 * m - 1) * q / 2).div_ceil(8)];
    control_bits_recursion(&mut out, 0, 1, pi);
    assert_eq!(
        permutation_from_control_bits(&out, m),
        pi,
        "control bits must reproduce the permutation"
    );
    out
}

pub struct KeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
    /// How many seeds the retry sequence consumed, the accepted one included.
    pub attempts: u32,
}

pub struct Encapsulation {
    pub ciphertext: Vec<u8>,
    pub shared_secret: [u8; SHARED_SECRET_LEN],
    /// The weight-t error vector, `n / 8` bytes.
    pub error: Vec<u8>,
}

impl Params {
    fn q(&self) -> usize {
        1 << self.m
    }

    fn mt(&self) -> usize {
        self.m * self.t
    }

    fn public_row_len(&self) -> usize {
        (self.n - self.mt()).div_ceil(8)
    }

    fn control_bits_len(&self) -> usize {
        ((2 * self.m - 1) * self.q() / 2).div_ceil(8)
    }

    pub fn public_key_len(&self) -> usize {
        self.mt() * self.public_row_len()
    }

    pub fn secret_key_len(&self) -> usize {
        32 + 8 + 2 * self.t + self.control_bits_len() + self.n / 8
    }

    pub fn ciphertext_len(&self) -> usize {
        self.mt().div_ceil(8)
    }

    /// Product in GF(2^m)[y] / F(y).
    fn extension_mul(&self, field: &Field, a: &[u16], b: &[u16]) -> Vec<u16> {
        let t = self.t;
        let mut product = vec![0u16; 2 * t - 1];
        for (i, x) in a.iter().enumerate() {
            for (j, y) in b.iter().enumerate() {
                product[i + j] ^= field.mul(*x, *y);
            }
        }
        for i in (t..2 * t - 1).rev() {
            let high = product[i];
            for (exponent, coefficient) in self.extension_tail {
                product[i - t + exponent] ^= field.mul(high, *coefficient);
            }
        }
        product.truncate(t);
        product
    }

    /// The specification's `Irreducible`: the minimal polynomial of
    /// `beta = sum f_j y^j`, or `None` when its degree is below t.
    fn irreducible(&self, field: &Field, bytes: &[u8]) -> Option<Vec<u16>> {
        let t = self.t;
        let beta = load_field_elements(bytes, self.m);
        let mut powers = Vec::with_capacity(t + 1);
        let mut one = vec![0u16; t];
        one[0] = 1;
        powers.push(one);
        for j in 1..=t {
            let next = self.extension_mul(field, &powers[j - 1], &beta);
            powers.push(next);
        }
        // Solve sum_{c<t} x_c beta^c = beta^t. Row r holds coefficient r of
        // each power, with beta^t as the right-hand side in column t.
        let mut rows: Vec<Vec<u16>> = (0..t)
            .map(|r| powers.iter().map(|power| power[r]).collect())
            .collect();
        for column in 0..t {
            let pivot = (column..t).find(|r| rows[*r][column] != 0)?;
            rows.swap(column, pivot);
            let inverse = field.inv(rows[column][column]);
            rows[column]
                .iter_mut()
                .for_each(|entry| *entry = field.mul(*entry, inverse));
            let pivot_row = rows[column].clone();
            for (r, row) in rows.iter_mut().enumerate() {
                let factor = row[column];
                if r != column && factor != 0 {
                    row.iter_mut()
                        .zip(&pivot_row)
                        .for_each(|(entry, p)| *entry ^= field.mul(*p, factor));
                }
            }
        }
        Some(rows.iter().map(|row| row[t]).collect())
    }

    /// The specification's `FieldOrdering`: the permutation that sorts the
    /// 32-bit values, or `None` when two of them are equal.
    fn field_ordering(&self, bytes: &[u8]) -> Option<Vec<u16>> {
        let mut pairs: Vec<(u32, u16)> = bytes
            .chunks(4)
            .enumerate()
            .map(|(i, a)| (u32::from_le_bytes([a[0], a[1], a[2], a[3]]), i as u16))
            .collect();
        pairs.sort_unstable();
        if pairs.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return None;
        }
        Some(pairs.into_iter().map(|(_, i)| i).collect())
    }

    fn support(&self, pi: &[u16]) -> Vec<u16> {
        pi[..self.n]
            .iter()
            .map(|index| reverse_bits(*index, self.m))
            .collect()
    }

    /// The specification's `MatGen`: reduces the parity-check matrix of the
    /// Goppa code to (semi-)systematic form. Returns the public key `T` and
    /// the pivot word `c`, and applies the `f` column swaps to `pi`.
    fn public_key(&self, field: &Field, g: &[u16], pi: &mut [u16]) -> Option<(Vec<u8>, u64)> {
        let (n, t, m, mt) = (self.n, self.t, self.m, self.mt());
        let words = n.div_ceil(64);
        let support = self.support(pi);
        let mut rows = vec![vec![0u64; words]; mt];
        for (j, alpha) in support.iter().enumerate() {
            let mut entry = field.inv(field.eval_monic(g, *alpha));
            for i in 0..t {
                for k in 0..m {
                    if (entry >> k) & 1 == 1 {
                        flip(&mut rows[i * m + k], j);
                    }
                }
                entry = field.mul(entry, *alpha);
            }
        }

        let mut pivots = 0xffff_ffffu64;
        for row in 0..mt {
            if self.semi_systematic && row == mt - SEMI_MU {
                pivots = self.move_columns(&mut rows, pi, row)?;
            }
            let pivot = (row..mt).find(|r| bit(&rows[*r], row))?;
            rows.swap(row, pivot);
            let pivot_row = rows[row].clone();
            for (r, other) in rows.iter_mut().enumerate() {
                if r != row && bit(other, row) {
                    other
                        .iter_mut()
                        .zip(&pivot_row)
                        .for_each(|(word, p)| *word ^= p);
                }
            }
        }

        let row_len = self.public_row_len();
        let mut public_key = vec![0u8; mt * row_len];
        for (row, packed) in rows.iter().zip(public_key.chunks_mut(row_len)) {
            for column in mt..n {
                if bit(row, column) {
                    set_byte_bit(packed, column - mt);
                }
            }
        }
        Some((public_key, pivots))
    }

    /// The `f` variants' pivot search over the next 64 columns once only 32
    /// rows remain. Swaps the chosen columns into place in the matrix and in
    /// `pi`, and returns the pivot positions as a bit mask.
    fn move_columns(&self, rows: &mut [Vec<u64>], pi: &mut [u16], row: usize) -> Option<u64> {
        let window = |words: &[u64]| -> u64 {
            (0..SEMI_NU).fold(0u64, |acc, k| acc | (u64::from(bit(words, row + k)) << k))
        };
        let mut block: Vec<u64> = rows[row..].iter().map(|words| window(words)).collect();
        let mut columns = [0usize; SEMI_MU];
        let mut pivots = 0u64;
        for i in 0..SEMI_MU {
            let any = block[i..].iter().fold(0u64, |acc, word| acc | word);
            if any == 0 {
                return None;
            }
            let s = any.trailing_zeros() as usize;
            columns[i] = s;
            pivots |= 1 << s;
            let holder = (i..SEMI_MU).find(|j| (block[*j] >> s) & 1 == 1)?;
            block.swap(i, holder);
            let pivot_word = block[i];
            for word in &mut block[i + 1..] {
                if (*word >> s) & 1 == 1 {
                    *word ^= pivot_word;
                }
            }
        }
        for (j, s) in columns.iter().enumerate() {
            pi.swap(row + j, row + s);
            for words in rows.iter_mut() {
                if bit(words, row + j) != bit(words, row + s) {
                    flip(words, row + j);
                    flip(words, row + s);
                }
            }
        }
        Some(pivots)
    }

    /// `SeededKeyGen(delta)`: expand, try, and on rejection continue with the
    /// last 32 bytes of the expansion as the next seed.
    pub fn seeded_keygen(&self, delta: &[u8; 32]) -> KeyPair {
        let field = Field::new(self.m);
        let (n, t, q) = (self.n, self.t, self.q());
        let expanded_len = n / 8 + 4 * q + 2 * t + 32;
        let mut delta = *delta;
        let mut attempts = 0;
        loop {
            attempts += 1;
            // E = s || field-ordering bits || irreducible bits || delta'.
            let expanded = shake256(&[&[64], &delta], expanded_len);
            let (s, rest) = expanded.split_at(n / 8);
            let (ordering_bytes, rest) = rest.split_at(4 * q);
            let (irreducible_bytes, next_delta) = rest.split_at(2 * t);
            let attempt = self.irreducible(&field, irreducible_bytes).and_then(|g| {
                let mut pi = self.field_ordering(ordering_bytes)?;
                let (public_key, pivots) = self.public_key(&field, &g, &mut pi)?;
                Some((g, pi, public_key, pivots))
            });
            let Some((g, pi, public_key, pivots)) = attempt else {
                delta.copy_from_slice(next_delta);
                continue;
            };
            let mut secret_key = Vec::with_capacity(self.secret_key_len());
            secret_key.extend_from_slice(&delta);
            secret_key.extend_from_slice(&pivots.to_le_bytes());
            g.iter()
                .for_each(|coefficient| secret_key.extend_from_slice(&coefficient.to_le_bytes()));
            secret_key.extend_from_slice(&control_bits_from_permutation(&pi, self.m));
            secret_key.extend_from_slice(s);
            assert_eq!(secret_key.len(), self.secret_key_len());
            return KeyPair {
                public_key,
                secret_key,
                attempts,
            };
        }
    }

    /// The specification's `FixedWeight`, reading its random bits from
    /// `random`. Returns the error vector as `n / 8` bytes.
    pub fn fixed_weight(&self, random: &mut dyn FnMut(&mut [u8])) -> Vec<u8> {
        let (n, t) = (self.n, self.t);
        let tau = if n == self.q() { t } else { 2 * t };
        let mut bytes = vec![0u8; 2 * tau];
        loop {
            random(&mut bytes);
            let positions: Vec<u16> = load_field_elements(&bytes, self.m)
                .into_iter()
                .filter(|d| usize::from(*d) < n)
                .take(t)
                .collect();
            if positions.len() < t {
                continue;
            }
            let mut error = vec![0u8; n / 8];
            let mut distinct = true;
            for position in &positions {
                distinct &= !byte_bit(&error, usize::from(*position));
                set_byte_bit(&mut error, usize::from(*position));
            }
            if distinct {
                return error;
            }
        }
    }

    /// The specification's `Encode`: `C = (I | T) e`.
    pub fn encode(&self, public_key: &[u8], error: &[u8]) -> Vec<u8> {
        assert_eq!(public_key.len(), self.public_key_len());
        assert_eq!(error.len(), self.n / 8);
        let mt = self.mt();
        // The tail of e, aligned to bit 0 like each packed public-key row.
        let mut tail = vec![0u8; self.public_row_len()];
        for column in mt..self.n {
            if byte_bit(error, column) {
                set_byte_bit(&mut tail, column - mt);
            }
        }
        let mut ciphertext = vec![0u8; self.ciphertext_len()];
        for (row, packed) in public_key.chunks(self.public_row_len()).enumerate() {
            let parity = packed
                .iter()
                .zip(&tail)
                .fold(0u8, |acc, (p, e)| acc ^ (p & e))
                .count_ones()
                & 1
                == 1;
            if parity != byte_bit(error, row) {
                set_byte_bit(&mut ciphertext, row);
            }
        }
        ciphertext
    }

    fn session_key(&self, prefix: u8, vector: &[u8], ciphertext: &[u8]) -> [u8; SHARED_SECRET_LEN] {
        let mut key = [0u8; SHARED_SECRET_LEN];
        Shake::shake256()
            .absorb(&[prefix])
            .absorb(vector)
            .absorb(ciphertext)
            .squeeze(&mut key);
        key
    }

    /// Encapsulation with the error vector already chosen.
    pub fn encaps_with_error(&self, public_key: &[u8], error: Vec<u8>) -> Encapsulation {
        let ciphertext = self.encode(public_key, &error);
        Encapsulation {
            shared_secret: self.session_key(1, &error, &ciphertext),
            ciphertext,
            error,
        }
    }

    pub fn encaps(&self, public_key: &[u8], random: &mut dyn FnMut(&mut [u8])) -> Encapsulation {
        let error = self.fixed_weight(random);
        self.encaps_with_error(public_key, error)
    }

    /// The specification's `Decode`: the weight-t vector whose syndrome is
    /// the ciphertext, if there is one.
    fn decode(
        &self,
        field: &Field,
        g: &[u16],
        support: &[u16],
        ciphertext: &[u8],
    ) -> Option<Vec<u8>> {
        let (n, t, mt) = (self.n, self.t, self.mt());
        // Padding bits of the last ciphertext byte must be zero.
        if (mt..8 * ciphertext.len()).any(|index| byte_bit(ciphertext, index)) {
            return None;
        }
        let inverse_squares: Vec<u16> = support
            .iter()
            .map(|alpha| {
                let value = field.eval_monic(g, *alpha);
                field.inv(field.mul(value, value))
            })
            .collect();
        // Syndrome of a word under the parity check of g^2.
        let syndrome = |word: &dyn Fn(usize) -> bool| -> Vec<u16> {
            let mut out = vec![0u16; 2 * t];
            for i in (0..n).filter(|i| word(*i)) {
                let mut term = inverse_squares[i];
                for entry in &mut out {
                    *entry ^= term;
                    term = field.mul(term, support[i]);
                }
            }
            out
        };
        let received = syndrome(&|i| i < mt && byte_bit(ciphertext, i));

        // Berlekamp-Massey: the shortest recurrence the syndrome satisfies.
        let mut connection = vec![0u16; t + 1];
        let mut previous = vec![0u16; t + 1];
        connection[0] = 1;
        previous[1] = 1;
        let mut previous_discrepancy = 1u16;
        let mut length = 0usize;
        for step in 0..2 * t {
            let discrepancy = (0..=step.min(t)).fold(0u16, |acc, i| {
                acc ^ field.mul(connection[i], received[step - i])
            });
            if discrepancy != 0 {
                let factor = field.mul(discrepancy, field.inv(previous_discrepancy));
                let before = connection.clone();
                connection
                    .iter_mut()
                    .zip(&previous)
                    .for_each(|(c, p)| *c ^= field.mul(factor, *p));
                if 2 * length <= step {
                    length = step + 1 - length;
                    previous = before;
                    previous_discrepancy = discrepancy;
                }
            }
            previous.rotate_right(1);
            previous[0] = 0;
        }
        // The reversed connection polynomial vanishes at the error positions.
        let locator_at = |alpha: u16| {
            connection
                .iter()
                .fold(0u16, |acc, coefficient| field.mul(acc, alpha) ^ coefficient)
        };
        let mut error = vec![0u8; n / 8];
        let mut weight = 0;
        for (i, alpha) in support.iter().enumerate() {
            if locator_at(*alpha) == 0 {
                set_byte_bit(&mut error, i);
                weight += 1;
            }
        }
        (weight == t && syndrome(&|i| byte_bit(&error, i)) == received).then_some(error)
    }

    /// Decapsulation with implicit rejection: a ciphertext that does not
    /// decode yields `H(0, s, C)` instead of an error.
    pub fn decaps(&self, secret_key: &[u8], ciphertext: &[u8]) -> [u8; SHARED_SECRET_LEN] {
        assert_eq!(secret_key.len(), self.secret_key_len());
        assert_eq!(ciphertext.len(), self.ciphertext_len());
        let field = Field::new(self.m);
        let (g_bytes, rest) = secret_key[40..].split_at(2 * self.t);
        let (control_bits, s) = rest.split_at(self.control_bits_len());
        let g = load_field_elements(g_bytes, self.m);
        let support = self.support(&permutation_from_control_bits(control_bits, self.m));
        match self.decode(&field, &g, &support, ciphertext) {
            Some(error) => self.session_key(1, &error, ciphertext),
            None => self.session_key(0, s, ciphertext),
        }
    }
}
