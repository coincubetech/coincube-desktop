#!/usr/bin/env python3
"""Independent cross-language verifier for the Option B PQ envelope v2 vectors.

Uses ONLY Python 3.9+ stdlib plus an OpenSSL 3.5+/4.1 CLI with SLH-DSA-SHA2-256s
support (`OPENSSL_BIN`, `/opt/homebrew/bin/openssl`, or `openssl` on PATH).

What this script independently verifies against `docs/testdata/pq_envelope_v2_kat.json`:
1. All 6 parties' SLH-DSA-SHA2-256s public keys (derived from seeds via OpenSSL)
   and deterministic pure SLH-DSA signatures over binding records `B`, capability
   records `C`, envelopes `unsigned_blob`, recovery request `R`, manifests, and
   rotation messages.
2. Seeded custody derivation (section 6.1): `d`, `root`, `delta`, secp256k1
   scalar/pubkey candidate index, and `slh_seeds`.
3. Binding framing `B`, `binding_id`, and low-s secp256k1 ECDSA signatures.
4. Negotiation capability framing `C` and transcript `T`.
5. Pairwise PSK derivation: `P`, `pair_prk`, `psk`, `confirm_desktop`, `confirm_signer`.
6. Classic McEliece encapsulation randomness (`FixedWeight` error vector from
   `SHAKE256(encaps_seed)`) and session key `SHAKE256(0x01 || e || ct)`.
   (Full McEliece keygen/encode/decaps bit-exactness against pinned PQClean
   `SUPERCOP-20221025` is verified by `pq_kat_mceliece_matches_pqclean_nistkat_digests`.)
7. Full cross-language SEAL and OPEN (framing `E`, `M`, HKDF-SHA-512 key derivation,
   raw secp256k1 ECDH, AAD, AES-256-GCM encrypt/decrypt, deterministic SLH-DSA
   sign/verify) for all 4 positive envelopes: `rail_request`, `custody_xpub`,
   `custody_xpub_rev2`, and `recovery_return`.
8. Negative rejection checks (tampered ciphertext/tag/AAD/purpose/request_id/scheme)
   and persisted rail cache context-binding digest (`cached_context_sha512`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

SCHEME_BINDING = 0x0002_0001
SCHEME_SIGNING = 0x0002_0002
SCHEME_CUSTODY = 0x0002_0003
SLH_SIG_LEN = 29_792
KEM_CT_LEN = 208
TAG_LEN = 16


# --- Minimal domain/framing helpers (spec section 2.1) ------------------------


def lp(x: bytes) -> bytes:
    return struct.pack(">I", len(x)) + x


def label(s: str) -> bytes:
    return s.encode("ascii") + b"\x00"


def h(*parts: bytes) -> bytes:
    hasher = hashlib.sha512()
    for p in parts:
        hasher.update(p)
    return hasher.digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha512).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def hmac_sha512(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha512).digest()


def unhex(s: str) -> bytes:
    return bytes.fromhex(s)


def hx(b: bytes) -> str:
    return b.hex()


# --- Pure-Python secp256k1 (compressed SEC1 + scalar mult + ECDSA verify) -----

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G = (_GX, _GY)


def _point_add(
    p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]
) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, _P)) % _P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _P, -1, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _point_mul(k: int, p: Tuple[int, int]) -> Optional[Tuple[int, int]]:
    k %= _N
    res: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = p
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _compress(p: Tuple[int, int]) -> bytes:
    x, y = p
    return bytes([0x02 | (y & 1)]) + x.to_bytes(32, "big")


def _decompress(data: bytes) -> Tuple[int, int]:
    if len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("bad compressed secp256k1 pubkey")
    x = int.from_bytes(data[1:], "big")
    if x >= _P:
        raise ValueError("x out of range")
    y2 = (pow(x, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)
    if (y * y) % _P != y2:
        raise ValueError("point not on curve")
    if (y & 1) != (data[0] & 1):
        y = _P - y
    return (x, y)


def secp_pubkey(sk: bytes) -> bytes:
    d = int.from_bytes(sk, "big")
    if not (1 <= d < _N):
        raise ValueError("invalid secp256k1 scalar")
    pt = _point_mul(d, _G)
    assert pt is not None
    return _compress(pt)


def secp_raw_ecdh(pub_compressed: bytes, sk: bytes) -> bytes:
    d = int.from_bytes(sk, "big")
    if not (1 <= d < _N):
        raise ValueError("invalid secp256k1 scalar")
    pt = _point_mul(d, _decompress(pub_compressed))
    assert pt is not None
    return _compress(pt)


def secp_verify_low_s(pub_compressed: bytes, digest32: bytes, sig64: bytes) -> bool:
    if len(sig64) != 64:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if not (1 <= r < _N and 1 <= s <= _N // 2):
        return False
    z = int.from_bytes(digest32, "big")
    w = pow(s, -1, _N)
    u1 = (z * w) % _N
    u2 = (r * w) % _N
    pt = _point_add(_point_mul(u1, _G), _point_mul(u2, _decompress(pub_compressed)))
    return pt is not None and (pt[0] % _N) == r


# --- Pure-Python FIPS-197 AES-256 + NIST SP 800-38D GCM -----------------------

_SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1) & 0xFF


def _aes256_expand_key(key: bytes) -> List[List[int]]:
    assert len(key) == 32
    w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [_SBOX[b] for b in temp[1:] + temp[:1]]
            temp[0] ^= _RCON[i // 8 - 1]
        elif i % 8 == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([a ^ b for a, b in zip(w[i - 8], temp)])
    return [sum(w[i : i + 4], []) for i in range(0, 60, 4)]


def _aes256_encrypt_block(rk: List[List[int]], block: bytes) -> bytes:
    s = [b ^ k for b, k in zip(block, rk[0])]
    for r in range(1, 15):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major layout).
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < 14:
            ns: List[int] = []
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                ns.extend([
                    a0 ^ t ^ _xtime(a0 ^ a1),
                    a1 ^ t ^ _xtime(a1 ^ a2),
                    a2 ^ t ^ _xtime(a2 ^ a3),
                    a3 ^ t ^ _xtime(a3 ^ a0),
                ])
            s = ns
        s = [b ^ k for b, k in zip(s, rk[r])]
    return bytes(s)


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    r = 0xE1 << 120
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ r
        else:
            v >>= 1
    return z


def _ghash(h_subkey: bytes, aad: bytes, ct: bytes) -> bytes:
    h_int = int.from_bytes(h_subkey, "big")
    acc = 0

    def feed(data: bytes) -> None:
        nonlocal acc
        for i in range(0, len(data), 16):
            blk = data[i : i + 16]
            if len(blk) < 16:
                blk = blk + b"\x00" * (16 - len(blk))
            acc = _gf128_mul(acc ^ int.from_bytes(blk, "big"), h_int)

    feed(aad)
    feed(ct)
    lengths = struct.pack(">QQ", len(aad) * 8, len(ct) * 8)
    acc = _gf128_mul(acc ^ int.from_bytes(lengths, "big"), h_int)
    return acc.to_bytes(16, "big")


def aes256_gcm_seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    assert len(nonce) == 12
    rk = _aes256_expand_key(key)
    h_sub = _aes256_encrypt_block(rk, b"\x00" * 16)
    j0 = nonce + b"\x00\x00\x00\x01"
    ct = bytearray()
    ctr = 2
    for i in range(0, len(plaintext), 16):
        stream = _aes256_encrypt_block(rk, nonce + struct.pack(">I", ctr))
        blk = plaintext[i : i + 16]
        ct.extend(a ^ b for a, b in zip(blk, stream))
        ctr += 1
    s = _ghash(h_sub, aad, bytes(ct))
    tag_mask = _aes256_encrypt_block(rk, j0)
    tag = bytes(a ^ b for a, b in zip(s, tag_mask))
    return bytes(ct) + tag


def aes256_gcm_open(key: bytes, nonce: bytes, ct_and_tag: bytes, aad: bytes) -> bytes:
    if len(ct_and_tag) < TAG_LEN:
        raise ValueError("ciphertext shorter than tag")
    ct, tag = ct_and_tag[:-TAG_LEN], ct_and_tag[-TAG_LEN:]
    rk = _aes256_expand_key(key)
    h_sub = _aes256_encrypt_block(rk, b"\x00" * 16)
    j0 = nonce + b"\x00\x00\x00\x01"
    s = _ghash(h_sub, aad, ct)
    expected_tag = bytes(a ^ b for a, b in zip(s, _aes256_encrypt_block(rk, j0)))
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("AES-GCM authentication failed")
    pt = bytearray()
    ctr = 2
    for i in range(0, len(ct), 16):
        stream = _aes256_encrypt_block(rk, nonce + struct.pack(">I", ctr))
        blk = ct[i : i + 16]
        pt.extend(a ^ b for a, b in zip(blk, stream))
        ctr += 1
    return bytes(pt)


# --- OpenSSL CLI wrapper for SLH-DSA-SHA2-256s --------------------------------


def find_openssl() -> str:
    env_bin = os.environ.get("OPENSSL_BIN")
    candidates = [env_bin] if env_bin else []
    candidates.extend([
        "/opt/homebrew/bin/openssl",
        "/opt/homebrew/opt/openssl@3.5/bin/openssl",
        shutil.which("openssl"),
    ])
    for cand in candidates:
        if not cand or not os.path.exists(cand):
            continue
        r = subprocess.run(
            [cand, "list", "-signature-algorithms"],
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode == 0 and "SLH-DSA-SHA2-256s" in r.stdout:
            return cand
    raise RuntimeError(
        "No OpenSSL binary with SLH-DSA-SHA2-256s support found (need OpenSSL 3.5+/4.1). "
        "Set OPENSSL_BIN to point to one."
    )


class SlhKeyPair:
    def __init__(self, openssl: str, tmpdir: str, name: str, seeds96: bytes) -> None:
        self.openssl = openssl
        self.tmpdir = tmpdir
        self.name = name
        self.priv = os.path.join(tmpdir, f"{name}.priv.pem")
        self.pub = os.path.join(tmpdir, f"{name}.pub.pem")
        subprocess.run(
            [
                openssl,
                "genpkey",
                "-algorithm",
                "SLH-DSA-SHA2-256s",
                "-pkeyopt",
                f"hexseed:{seeds96.hex()}",
                "-out",
                self.priv,
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [openssl, "pkey", "-in", self.priv, "-pubout", "-out", self.pub],
            check=True,
            capture_output=True,
        )
        der = subprocess.run(
            [openssl, "pkey", "-in", self.pub, "-pubin", "-outform", "DER"],
            check=True,
            capture_output=True,
        ).stdout
        # SubjectPublicKeyInfo ends with the raw 64-byte SLH-DSA public key.
        assert len(der) >= 64
        self.public_key = der[-64:]

    def sign(self, msg: bytes) -> bytes:
        msg_path = os.path.join(self.tmpdir, f"{self.name}.msg")
        sig_path = os.path.join(self.tmpdir, f"{self.name}.sig")
        with open(msg_path, "wb") as f:
            f.write(msg)
        subprocess.run(
            [
                self.openssl,
                "pkeyutl",
                "-sign",
                "-inkey",
                self.priv,
                "-rawin",
                "-in",
                msg_path,
                "-pkeyopt",
                "deterministic:1",
                "-out",
                sig_path,
            ],
            check=True,
            capture_output=True,
        )
        with open(sig_path, "rb") as f:
            sig = f.read()
        assert len(sig) == SLH_SIG_LEN
        return sig

    def verify(self, msg: bytes, sig: bytes) -> bool:
        msg_path = os.path.join(self.tmpdir, f"{self.name}.vmsg")
        sig_path = os.path.join(self.tmpdir, f"{self.name}.vsig")
        with open(msg_path, "wb") as f:
            f.write(msg)
        with open(sig_path, "wb") as f:
            f.write(sig)
        r = subprocess.run(
            [
                self.openssl,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                self.pub,
                "-rawin",
                "-in",
                msg_path,
                "-sigfile",
                sig_path,
            ],
            capture_output=True,
            check=False,
        )
        return r.returncode == 0


# --- Classic McEliece FixedWeight & session key helpers -----------------------


def mceliece_8192128_fixed_weight(encaps_seed: bytes) -> bytes:
    n, t, m = 8192, 128, 13
    mask = (1 << m) - 1
    shake = hashlib.shake_256(encaps_seed)
    chunk_len = 2 * t
    total = 0
    while True:
        total += chunk_len
        stream = shake.digest(total)[total - chunk_len :]
        positions = [
            int.from_bytes(stream[i : i + 2], "little") & mask
            for i in range(0, chunk_len, 2)
        ]
        if len(set(positions)) == t:
            err = bytearray(n // 8)
            for pos in positions:
                err[pos // 8] |= 1 << (pos % 8)
            return bytes(err)


def mceliece_session_key(prefix: int, vec: bytes, ct: bytes) -> bytes:
    return hashlib.shake_256(bytes([prefix]) + vec + ct).digest(32)


# --- Envelope framing & key derivation helpers --------------------------------


def encode_header(
    scheme_id: int,
    network: bytes,
    cube_id: int,
    purpose: int,
    sender_subject_id: bytes,
    recipient_subject_id: bytes,
    sender_binding_id: bytes,
    recipient_binding_id: bytes,
    recipient_key_epoch: int,
    object_id: bytes,
    revision: int,
    previous_envelope_hash: bytes,
    request_id: bytes,
    message_sequence: int,
    t: bytes,
) -> bytes:
    return b"".join([
        b"CPQ2",
        struct.pack(">I", scheme_id),
        network,
        struct.pack(">Q", cube_id),
        bytes([purpose]),
        lp(sender_subject_id),
        lp(recipient_subject_id),
        sender_binding_id,
        recipient_binding_id,
        struct.pack(">I", recipient_key_epoch),
        object_id,
        struct.pack(">Q", revision),
        previous_envelope_hash,
        lp(request_id),
        struct.pack(">Q", message_sequence),
        t,
    ])


def rail_key(e: bytes, m: bytes, t: bytes, psk: bytes) -> bytes:
    prk = hkdf_extract(h(label("coincube-pq-rail-salt-v2"), t), psk)
    info = label("coincube-pq-rail-key-v2") + h(e, m[:36])
    return hkdf_expand(prk, info, 32)


def custody_key(e: bytes, m: bytes, ss_pq: bytes, ss_ec: bytes) -> Tuple[bytes, bytes, bytes]:
    salt = h(label("coincube-pq-custody-salt-v2"), e, m)
    prk = hkdf_extract(salt, lp(ss_pq) + lp(ss_ec))
    info = label("coincube-pq-custody-key-v2") + h(e, m)
    return salt, prk, hkdf_expand(prk, info, 32)


def rail_context_digest(
    outer_scheme_id: int,
    network: bytes,
    cube_id: int,
    purpose: int,
    sender_subject_id: bytes,
    sender_binding_id: bytes,
    sender_role: int,
    sender_slh_pk: bytes,
    recipient_subject_id: bytes,
    recipient_binding_id: bytes,
    recipient_role: int,
    recipient_key_epoch: int,
    t: bytes,
    request_id: bytes,
    psk_id: bytes,
    psk_epoch: int,
    psk: bytes,
) -> bytes:
    buf = b"".join([
        label("coincube-pq-rail-cache-ctx-v2"),
        struct.pack(">I", outer_scheme_id),
        lp(network),
        struct.pack(">Q", cube_id),
        bytes([purpose]),
        lp(sender_subject_id),
        sender_binding_id,
        bytes([sender_role]),
        sender_slh_pk,
        lp(recipient_subject_id),
        recipient_binding_id,
        bytes([recipient_role]),
        struct.pack(">I", recipient_key_epoch),
        t,
        lp(request_id),
        bytes([1]),
        psk_id,
        struct.pack(">I", psk_epoch),
        psk,
    ])
    return h(buf)


def verify_all(kat_path: Path) -> None:
    doc = json.loads(kat_path.read_text())
    openssl = find_openssl()
    print(f"Using OpenSSL: {openssl}")

    network = unhex(doc["inputs"]["network"])
    cube_id = int(doc["inputs"]["cube_id"])
    assert len(network) == 66

    with tempfile.TemporaryDirectory(prefix="pq_kat_interop_") as tmpdir:
        # 1. Verify all 6 parties: SLH-DSA keys, custody derivation, binding B/ID, ECDSA.
        slh_keys: Dict[str, SlhKeyPair] = {}
        for name, party in doc["parties"].items():
            slh_obj = party["slh"]
            seeds = (
                unhex(slh_obj["sk_seed"])
                + unhex(slh_obj["sk_prf"])
                + unhex(slh_obj["pk_seed"])
            )
            kp = SlhKeyPair(openssl, tmpdir, name, seeds)
            assert hx(kp.public_key) == slh_obj["public_key"], f"{name}: SLH pubkey mismatch"
            slh_keys[name] = kp

            if "custody_derivation" in party:
                cd = party["custody_derivation"]
                d = b"".join([
                    network,
                    struct.pack(">Q", cube_id),
                    lp(party["subject_id"].encode("ascii")),
                    bytes([party["role"]]),
                    struct.pack(">I", party["key_epoch"]),
                    struct.pack(">H", 1),
                ])
                assert hx(d) == cd["d"], f"{name}: d mismatch"
                root = hkdf_extract(h(label("coincube-pq-custody-root-v2")), unhex(cd["seed"]))
                assert hx(root) == cd["root"], f"{name}: root mismatch"
                delta = hkdf_expand(root, label("coincube-pq-mceliece-keygen-v2") + d, 32)
                assert hx(delta) == cd["delta"] == party["kem"]["delta"], f"{name}: delta mismatch"
                slh_seeds = hkdf_expand(root, label("coincube-pq-slh-keygen-v2") + d, 96)
                assert hx(slh_seeds) == cd["slh_seeds"] == hx(seeds), f"{name}: slh_seeds mismatch"
                idx = cd["secp_candidate_index"]
                secp_sk = hkdf_expand(
                    root, label("coincube-pq-secp-keygen-v2") + d + struct.pack(">I", idx), 32
                )
                assert hx(secp_sk) == cd["secp_secret_key"] == party["secp"]["secret_key"]
                assert hx(secp_pubkey(secp_sk)) == cd["secp_public_key"] == party["secp"]["public_key"]

            b = unhex(party["binding"]["b"])
            bid = h(label("coincube-pq-binding-id-v2"), b)
            assert hx(bid) == party["binding"]["binding_id"], f"{name}: binding_id mismatch"
            slh_sig = unhex(party["binding"]["slh_sig"])
            b_msg = label("coincube-pq-binding-v2") + b
            assert kp.sign(b_msg) == slh_sig, f"{name}: deterministic binding SLH sig mismatch"
            assert kp.verify(b_msg, slh_sig), f"{name}: binding SLH verify failed"

            if party["kem_profile"] == 1:
                ec_digest = hashlib.sha256(label("coincube-pq-binding-ec-v2") + b).digest()
                ec_sig = unhex(party["binding"]["ec_sig"])
                secp_pk = unhex(party["secp"]["public_key"])
                assert secp_verify_low_s(secp_pk, ec_digest, ec_sig), f"{name}: ECDSA verify failed"
        print("PASS  6 parties: SLH-DSA-SHA2-256s, custody derivation, binding_id, ECDSA")

        # 2. Verify all 4 negotiations (capability SLH signatures and transcript T).
        for name, neg in doc["negotiation"].items():
            ic = unhex(neg["initiator_c"])
            isig = unhex(neg["initiator_slh_sig"])
            rc = unhex(neg["responder_c"])
            rsig = unhex(neg["responder_slh_sig"])
            i_kp = slh_keys[neg["initiator"]]
            r_kp = slh_keys[neg["responder"]]
            assert i_kp.sign(label("coincube-pq-capability-v2") + ic) == isig, f"{name}: init sig"
            assert r_kp.sign(label("coincube-pq-capability-v2") + rc) == rsig, f"{name}: resp sig"
            t = h(label("coincube-pq-negotiation-v2"), lp(ic + isig), lp(rc + rsig))
            assert hx(t) == neg["t"], f"{name}: T mismatch"
        print("PASS  4 negotiations: SLH-DSA deterministic sign + transcript T")

        # 3. Verify pairwise PSK derivation.
        psk_doc = doc["psk"]
        p = b"".join([
            label("coincube-pq-pair-v2"),
            network,
            struct.pack(">Q", cube_id),
            unhex(doc["parties"][psk_doc["desktop"]]["binding"]["binding_id"]),
            unhex(doc["parties"][psk_doc["signer"]]["binding"]["binding_id"]),
            unhex(psk_doc["psk_id"]),
            struct.pack(">I", psk_doc["psk_epoch"]),
        ])
        assert hx(p) == psk_doc["p"]
        pair_prk = hkdf_extract(h(p), unhex(psk_doc["bootstrap_secret"]))
        assert hx(pair_prk) == psk_doc["pair_prk"]
        psk = hkdf_expand(pair_prk, label("coincube-pq-pair-secret-v2") + p, 32)
        assert hx(psk) == psk_doc["psk"]
        assert hx(hmac_sha512(psk, label("coincube-pq-confirm-desktop-v2") + p)) == psk_doc["confirm_desktop"]
        assert hx(hmac_sha512(psk, label("coincube-pq-confirm-signer-v2") + p)) == psk_doc["confirm_signer"]
        print("PASS  pairwise PSK: P, PRK, PSK, confirmations")

        # 4. Cross-language SEAL & OPEN for all 4 positive envelopes.
        for name in doc["envelopes"]:
            env = doc[name]
            sender_name = env["sender"]
            recip_name = env["recipient"]
            sender = doc["parties"][sender_name]
            recip = doc["parties"][recip_name]
            scheme_id = int(env["scheme_id"], 16)
            purpose = int(env["purpose"], 16)
            t = unhex(doc["negotiation"][env["negotiation"]]["t"])
            nonce = unhex(env["nonce"])
            plaintext = unhex(env["plaintext"])

            e = encode_header(
                scheme_id,
                network,
                cube_id,
                purpose,
                sender["subject_id"].encode("ascii"),
                recip["subject_id"].encode("ascii"),
                unhex(sender["binding"]["binding_id"]),
                unhex(recip["binding"]["binding_id"]),
                recip["key_epoch"],
                unhex(env["object_id"]),
                env["revision"],
                unhex(env["previous_envelope_hash"]),
                env["request_id"].encode("ascii"),
                env["message_sequence"],
                t,
            )
            assert hx(e) == env["e"], f"{name}: E mismatch"

            if scheme_id == SCHEME_SIGNING:
                psk_id = unhex(psk_doc["psk_id"])
                psk_epoch = psk_doc["psk_epoch"]
                m = psk_id + struct.pack(">I", psk_epoch) + nonce
                key = rail_key(e, m, t, psk)
                aad_lbl = "coincube-pq-rail-aad-v2"
            else:
                kem_doc = env["kem"]
                encaps_seed = unhex(kem_doc["encaps_seed"])
                err = mceliece_8192128_fixed_weight(encaps_seed)
                assert hx(err) == kem_doc["error_vector"], f"{name}: McEliece error vector mismatch"
                kem_ct = unhex(kem_doc["ciphertext"])
                assert len(kem_ct) == KEM_CT_LEN
                ss_pq = mceliece_session_key(1, err, kem_ct)
                assert hx(ss_pq) == kem_doc["shared_secret"], f"{name}: McEliece ss_pq mismatch"

                eph_sk = unhex(env["ephemeral_scalar"])
                eph_pk = secp_pubkey(eph_sk)
                assert hx(eph_pk) == env["ephemeral_public_key"], f"{name}: eph pk mismatch"
                ss_ec = secp_raw_ecdh(unhex(recip["secp"]["public_key"]), eph_sk)
                assert hx(ss_ec) == env["ss_ec"], f"{name}: ss_ec mismatch"
                # Recipient side ECDH agrees.
                assert secp_raw_ecdh(eph_pk, unhex(recip["secp"]["secret_key"])) == ss_ec

                m = struct.pack(">H", 1) + kem_ct + eph_pk + nonce
                salt, prk, key = custody_key(e, m, ss_pq, ss_ec)
                assert hx(salt) == env["salt"]
                assert hx(prk) == env["prk"]
                aad_lbl = "coincube-pq-custody-aad-v2"

            assert hx(m) == env["m"], f"{name}: M mismatch"
            assert hx(key) == env["key"], f"{name}: key mismatch"

            ct_len_bytes = struct.pack(">I", len(plaintext) + TAG_LEN)
            aad = label(aad_lbl) + e + m + ct_len_bytes
            assert hx(aad) == env["aad"], f"{name}: AAD mismatch"

            # SEAL
            ct = aes256_gcm_seal(key, nonce, plaintext, aad)
            assert hx(ct) == env["ct"], f"{name}: ct mismatch"
            unsigned_blob = e + m + ct_len_bytes + ct
            assert hx(unsigned_blob) == env["unsigned_blob"], f"{name}: unsigned_blob mismatch"
            slh_sig = slh_keys[sender_name].sign(
                label("coincube-pq-envelope-sign-v2") + unsigned_blob
            )
            assert hx(slh_sig) == env["slh_sig"], f"{name}: SLH sig mismatch"
            blob = unsigned_blob + slh_sig
            assert len(blob) == env["blob_len"]
            assert hx(h(blob)) == env["blob_sha512"]

            # OPEN
            assert slh_keys[sender_name].verify(
                label("coincube-pq-envelope-sign-v2") + unsigned_blob, slh_sig
            )
            opened = aes256_gcm_open(key, nonce, ct, aad)
            assert opened == plaintext, f"{name}: opened plaintext mismatch"

            # Negative rejection checks on the independent reader.
            bad_body = bytearray(ct)
            bad_body[0] ^= 0x01
            try:
                aes256_gcm_open(key, nonce, bytes(bad_body), aad)
                raise AssertionError(f"{name}: tampered ciphertext body was accepted")
            except ValueError:
                pass
            bad_ct = bytearray(ct)
            bad_ct[-1] ^= 0x01
            try:
                aes256_gcm_open(key, nonce, bytes(bad_ct), aad)
                raise AssertionError(f"{name}: tampered tag was accepted")
            except ValueError:
                pass
            bad_aad = bytearray(aad)
            bad_aad[len(label(aad_lbl)) + 8] ^= 0x01
            try:
                aes256_gcm_open(key, nonce, ct, bytes(bad_aad))
                raise AssertionError(f"{name}: tampered AAD was accepted")
            except ValueError:
                pass
            # Mismatched purpose, request_id, and scheme_id in header/context/AAD.
            wrong_purpose = 0x12 if purpose == 0x10 else (0x10 if scheme_id == SCHEME_SIGNING else (0x02 if purpose == 0x01 else 0x01))
            wrong_scheme = SCHEME_CUSTODY if scheme_id == SCHEME_SIGNING else SCHEME_SIGNING
            wrong_req = b"req-qa-other" if scheme_id == SCHEME_SIGNING or purpose == 0x04 else b"unexpected"
            for label_case, alt_scheme, alt_purpose, alt_req in [
                ("purpose", scheme_id, wrong_purpose, env["request_id"].encode("ascii")),
                ("request_id", scheme_id, purpose, wrong_req),
                ("scheme_id", wrong_scheme, purpose, env["request_id"].encode("ascii")),
            ]:
                alt_e = encode_header(
                    alt_scheme,
                    network,
                    cube_id,
                    alt_purpose,
                    sender["subject_id"].encode("ascii"),
                    recip["subject_id"].encode("ascii"),
                    unhex(sender["binding"]["binding_id"]),
                    unhex(recip["binding"]["binding_id"]),
                    recip["key_epoch"],
                    unhex(env["object_id"]),
                    env["revision"],
                    unhex(env["previous_envelope_hash"]),
                    alt_req,
                    env["message_sequence"],
                    t,
                )
                alt_aad = label(aad_lbl) + alt_e + m + ct_len_bytes
                try:
                    aes256_gcm_open(key, nonce, ct, alt_aad)
                    raise AssertionError(f"{name}: mismatched {label_case} was accepted")
                except ValueError:
                    pass
            bad_sig = bytearray(slh_sig)
            bad_sig[0] ^= 0x01
            assert not slh_keys[sender_name].verify(
                label("coincube-pq-envelope-sign-v2") + unsigned_blob, bytes(bad_sig)
            ), f"{name}: tampered SLH sig was accepted"

        print("PASS  4 envelopes cross-language SEAL + OPEN + negative checks")

        # 5. Verify lifecycle records (recovery request, manifests, rotation) and rail cache ctx.
        rec = doc["lifecycle"]["recovery"]["request"]
        rec_r = unhex(rec["r"])
        assert hx(h(rec_r)) == rec["r_sha512"]
        assert slh_keys[rec["requester"]].sign(rec_r) == unhex(rec["slh_sig"])

        for mname in ("custody_xpub", "custody_xpub_rev2"):
            man = doc["lifecycle"]["manifests"][mname]
            record = unhex(man["record"])
            sig = unhex(man["slh_sig"])
            assert slh_keys[doc["lifecycle"]["manifests"]["owner"]].sign(record) == sig
            assert hx(h(record + sig)) == man["manifest_sha512"]

        rot = doc["lifecycle"]["rotation"]
        rot_msg = unhex(rot["message"])
        assert slh_keys[rot["old"]].sign(rot_msg) == unhex(rot["old_slh_sig"])
        assert slh_keys[rot["new"]].sign(rot_msg) == unhex(rot["new_slh_sig"])

        # Persisted rail cache context-binding digest (Run 1314 F1).
        rr = doc["rail_request"]
        desktop = doc["parties"][rr["sender"]]
        signer = doc["parties"][rr["recipient"]]
        expected_ctx = rail_context_digest(
            SCHEME_SIGNING,
            network,
            cube_id,
            int(rr["purpose"], 16),
            desktop["subject_id"].encode("ascii"),
            unhex(desktop["binding"]["binding_id"]),
            desktop["role"],
            unhex(desktop["slh"]["public_key"]),
            signer["subject_id"].encode("ascii"),
            unhex(signer["binding"]["binding_id"]),
            signer["role"],
            signer["key_epoch"],
            unhex(doc["negotiation"][rr["negotiation"]]["t"]),
            rr["request_id"].encode("ascii"),
            unhex(psk_doc["psk_id"]),
            psk_doc["psk_epoch"],
            psk,
        )
        restart_step = next(
            s for s in doc["lifecycle"]["restart"]["rail"] if s["op"] == "restart"
        )
        assert hx(expected_ctx) == restart_step["state"]["cached_context_sha512"], (
            "cached_context_sha512 mismatch"
        )
        for bad_label, alt_purpose, alt_req in [
            ("purpose", 0x12, rr["request_id"].encode("ascii")),
            ("request_id", int(rr["purpose"], 16), b"req-qa-other"),
        ]:
            alt_ctx = rail_context_digest(
                SCHEME_SIGNING,
                network,
                cube_id,
                alt_purpose,
                desktop["subject_id"].encode("ascii"),
                unhex(desktop["binding"]["binding_id"]),
                desktop["role"],
                unhex(desktop["slh"]["public_key"]),
                signer["subject_id"].encode("ascii"),
                unhex(signer["binding"]["binding_id"]),
                signer["role"],
                signer["key_epoch"],
                unhex(doc["negotiation"][rr["negotiation"]]["t"]),
                alt_req,
                unhex(psk_doc["psk_id"]),
                psk_doc["psk_epoch"],
                psk,
            )
            assert alt_ctx != expected_ctx, f"rail cache context did not change for {bad_label}"
        print("PASS  lifecycle SLH records + persisted rail cache context digest")

    print("OK: independent Python + OpenSSL interop verification passed")


def main() -> int:
    default_kat = (
        Path(__file__).resolve().parents[2]
        / "docs"
        / "testdata"
        / "pq_envelope_v2_kat.json"
    )
    kat_path = Path(sys.argv[1]) if len(sys.argv) > 1 else default_kat
    verify_all(kat_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
