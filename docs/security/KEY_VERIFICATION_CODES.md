# Key verification codes (Desktop ↔ COINCUBE Mobile)

COINCUBE Connect relays some public keys between COINCUBE Desktop and
COINCUBE Mobile. A server that swapped one of them could receive secrets
sealed to its own key. A **verification code** is a short digest of a key
that both apps show, so the owner can compare them (CDSK-79 D1, D2).

## Where they appear

| Key | Desktop shows | Mobile shows | Owner action |
|---|---|---|---|
| Owner-self ("Restore Key") xpub | Recovery Kit › *Use my phone*: the "Check your phone's recovery key" screen | Restore Key ready / Restore Key details | Confirm they match before the Desktop seals the Wallet Descriptor and, for Full-Cube, the Master Seed Phrase |
| Per-recovery Desktop transport pubkey | "Approve on your phone" during heir recovery and owner restore | The recovery approval screen | Approve on the phone only if they match |

After the owner confirms an owner-self key, Desktop stores
`CubeSettings.owner_self_key_pin` (SHA-256 of the xpub plus the seed
choice). It asks again only if Connect later serves a different key or seed
choice.

## Format

```
code = crockford32(top60(SHA-256(utf8(domain) || 0x00 || input)))
```

- `top60`: the first 8 digest bytes as a big-endian u64, shifted right by 4.
- `crockford32`: 12 symbols from `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, most
  significant first, written `XXXX-XXXX-XXXX`.

| Use | `domain` | `input` |
|---|---|---|
| Owner-self key | `coincube-verify-owner-self-key-v1` | 78-byte BIP32 serialisation of the xpub |
| Recovery transport key | `coincube-verify-recovery-transport-v1` | 33-byte compressed SEC1 pubkey |

60 bits makes a matching substitute key impractical to grind for a single
comparison.

## Known-answer vectors

Both implementations must reproduce these:
- Desktop: `coincube-gui/src/services/connect/crypto/verification_code.rs`
- Mobile: `lib/services/crypto/verification_code.dart`

| Input | Code |
|---|---|
| owner-self xpub `tpubDFH9dgzveyD8zTbPUFuLrGmCydNvxehyNdUXKJAQN8x4aZ4j6UZqGfnqFrD4NqyaTVGKbvEW54tsvPTK2UoSbCC1PJY8iCNiwTL3RWZEheQ` | `QFSK-3KXM-TF1D` |
| transport `0217af5fa4d4b084db9cde6a882ebc99a8e18532371fa1cf267ab66878d103d33b` | `8X0F-VN96-GP3R` |
| transport `032c0b7cf95324a07d05398b240174dc0c2be444d96b159aa6c7f7b1e668680991` | `JWPD-EV4H-PDSZ` |

The xpub is the synthetic all-`abandon` test vector; none of these keys
hold funds.

## Limits

- The check is only as good as the owner's comparison. The copy on both
  sides says to stop if the codes differ.
- It does not cover the other keys Connect relays: the Cube encryption key,
  phone transport keys used for signing, and heir-escrow rows (CDSK-79 D3).
  Those are covered by the pinned bindings planned in
  `SPEC-pq-envelope-v2` §3.
