//! Byte encoding helpers from SPEC-pq-envelope-v2 section 2.1.

use hkdf::Hkdf;
use sha2::{Digest, Sha512};

/// `LP(x) = u32(len(x)) || x`.
pub fn lp(out: &mut Vec<u8>, x: &[u8]) {
    out.extend_from_slice(&(x.len() as u32).to_be_bytes());
    out.extend_from_slice(x);
}

/// `L(s)`: ASCII label followed by one zero byte.
pub fn label(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// `H(x) = SHA-512(x)` over concatenated parts.
pub fn h(parts: &[&[u8]]) -> [u8; 64] {
    let mut d = Sha512::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

/// RFC 5869 HKDF-Extract with HMAC-SHA-512.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    let (prk, _) = Hkdf::<Sha512>::extract(Some(salt), ikm);
    prk.into()
}

/// RFC 5869 HKDF-Expand with HMAC-SHA-512.
pub fn hkdf_expand(prk: &[u8; 64], info: &[u8], len: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha512>::from_prk(prk).expect("64-byte PRK");
    let mut okm = vec![0u8; len];
    hk.expand(info, &mut okm).expect("length within HKDF bound");
    okm
}

pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).expect("any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

pub fn to_hex(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(HEX[(x >> 4) as usize] as char);
        s.push(HEX[(x & 15) as usize] as char);
    }
    s
}

/// Strict lowercase hex decoding (the REST v2 rule rejects uppercase).
pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd-length hex ({} chars)", s.len()));
    }
    fn nib(c: u8) -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(format!("invalid lowercase hex byte {:?}", c as char)),
        }
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

/// Deterministic synthetic byte expansion used only to make fixture inputs:
/// `SHA-512(L("coincube-pq-kat-synthetic-v2") || L(name) || u32(counter))`
/// blocks, concatenated and truncated. Documented in the KAT file so any
/// implementation can rebuild every input from its name.
pub fn synthetic(name: &str, len: usize) -> Vec<u8> {
    let prefix = label("coincube-pq-kat-synthetic-v2");
    let name_l = label(name);
    let mut out = Vec::with_capacity(len + 64);
    let mut counter: u32 = 0;
    while out.len() < len {
        out.extend_from_slice(&h(&[&prefix, &name_l, &counter.to_be_bytes()]));
        counter += 1;
    }
    out.truncate(len);
    out
}

/// Bounds-checked big-endian reader. Every read fails closed on truncation.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.remaining() < n {
            return None;
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Some(s)
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn u64(&mut self) -> Option<u64> {
        self.take(8).map(|b| {
            let mut a = [0u8; 8];
            a.copy_from_slice(b);
            u64::from_be_bytes(a)
        })
    }
    pub fn lp(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    pub fn array<const L: usize>(&mut self) -> Option<[u8; L]> {
        let mut a = [0u8; L];
        a.copy_from_slice(self.take(L)?);
        Some(a)
    }
}
