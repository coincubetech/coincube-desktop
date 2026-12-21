//! Test-only SHAKE128 and SHAKE256 (FIPS 202) for the KEM reference code in
//! this directory. `coincube-core` has no SHA-3 dependency and the `pq-kat`
//! feature must not add one, so the sponge is written out here. It is checked
//! against the FIPS 202 empty-message answers in `tests/pq_kat.rs`.

const ROUNDS: usize = 24;
const ROUND_CONSTANTS: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];
const ROTATIONS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const LANES: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn permute(state: &mut [u64; 25]) {
    for constant in ROUND_CONSTANTS {
        let mut parity = [0u64; 5];
        for x in 0..5 {
            parity[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = parity[(x + 4) % 5] ^ parity[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        let mut carried = state[1];
        for (lane, rotation) in LANES.iter().zip(ROTATIONS) {
            let next = state[*lane];
            state[*lane] = carried.rotate_left(rotation);
            carried = next;
        }
        for y in 0..5 {
            let row: [u64; 5] = [
                state[5 * y],
                state[5 * y + 1],
                state[5 * y + 2],
                state[5 * y + 3],
                state[5 * y + 4],
            ];
            for x in 0..5 {
                state[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
            }
        }
        state[0] ^= constant;
    }
}

/// An extendable-output sponge. Absorb everything, then squeeze.
pub struct Shake {
    state: [u64; 25],
    rate: usize,
    /// Bytes absorbed into, or squeezed from, the current block.
    position: usize,
    squeezing: bool,
}

impl Shake {
    pub fn shake128() -> Self {
        Self::with_rate(168)
    }

    pub fn shake256() -> Self {
        Self::with_rate(136)
    }

    fn with_rate(rate: usize) -> Self {
        Shake {
            state: [0; 25],
            rate,
            position: 0,
            squeezing: false,
        }
    }

    fn xor_byte(&mut self, index: usize, byte: u8) {
        self.state[index / 8] ^= u64::from(byte) << (8 * (index % 8));
    }

    pub fn absorb(&mut self, data: &[u8]) -> &mut Self {
        assert!(!self.squeezing, "absorb after squeeze");
        for byte in data {
            self.xor_byte(self.position, *byte);
            self.position += 1;
            if self.position == self.rate {
                permute(&mut self.state);
                self.position = 0;
            }
        }
        self
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.xor_byte(self.position, 0x1f);
            self.xor_byte(self.rate - 1, 0x80);
            permute(&mut self.state);
            self.position = 0;
            self.squeezing = true;
        }
        for byte in out {
            if self.position == self.rate {
                permute(&mut self.state);
                self.position = 0;
            }
            *byte = (self.state[self.position / 8] >> (8 * (self.position % 8))) as u8;
            self.position += 1;
        }
    }
}

pub fn shake128(parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut shake = Shake::shake128();
    parts.iter().for_each(|part| {
        shake.absorb(part);
    });
    let mut out = vec![0u8; len];
    shake.squeeze(&mut out);
    out
}

pub fn shake256(parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut shake = Shake::shake256();
    parts.iter().for_each(|part| {
        shake.absorb(part);
    });
    let mut out = vec![0u8; len];
    shake.squeeze(&mut out);
    out
}
