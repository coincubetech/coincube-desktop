#!/usr/bin/env bash
# CDSK-78: cross-check the SLH-DSA-SHA2-256s values in
# docs/testdata/pq_envelope_v2_kat.json against OpenSSL >= 3.5, an
# independent FIPS 205 implementation.
#
# For each fixture key: derive the key from its 96-byte seed with OpenSSL and
# compare the public key; for every stored signature (bindings, capability
# records, both envelopes): verify it with OpenSSL and re-sign the same
# message deterministically, comparing the bytes.
#
# Usage: contrib/pq_kat/openssl_slh_crosscheck.sh [path/to/openssl]
# Needs python3 (standard library only) to read the JSON fixture.
set -euo pipefail

OPENSSL="${1:-${OPENSSL:-openssl}}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
FIXTURE="$ROOT/docs/testdata/pq_envelope_v2_kat.json"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/pq-slh-xcheck.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

"$OPENSSL" version
if ! "$OPENSSL" list -signature-algorithms | grep -q 'SLH-DSA-SHA2-256s'; then
  echo "error: $OPENSSL has no SLH-DSA-SHA2-256s (needs OpenSSL 3.5+)" >&2
  exit 2
fi

# Emit "key <subject> <seeds> <pk>" and "sig <name> <subject> <msgfile> <sigfile>"
# lines, writing message/signature binaries into $WORK.
python3 -I - "$FIXTURE" "$WORK" > "$WORK/plan" <<'PY'
import json, sys, os
fx = json.load(open(sys.argv[1]))
work = sys.argv[2]
L = lambda s: s.encode() + b"\x00"
SIG = 29792
for subject, k in fx["keys"].items():
    print("key", subject, k["slh_seeds"], k["slh_public_key"])
def emit(name, subject, msg, sig):
    m = os.path.join(work, name + ".msg"); s = os.path.join(work, name + ".sig")
    open(m, "wb").write(msg); open(s, "wb").write(sig)
    print("sig", name, subject, m, s)
for subject, b in fx["bindings"].items():
    emit("binding-" + subject, subject, L("coincube-pq-binding-v2") + bytes.fromhex(b["B"]),
         bytes.fromhex(b["slh_signature"]))
for role in ("initiator", "responder"):
    c = fx["capabilities"][role]
    emit("capability-" + role, c["subject"], L("coincube-pq-capability-v2") + bytes.fromhex(c["C"]),
         bytes.fromhex(c["slh_signature"]))
for env in ("rail_envelope", "custody_envelope"):
    blob = bytes.fromhex(fx[env]["blob"])
    emit(env, fx[env]["sender"], L("coincube-pq-envelope-sign-v2") + blob[:-SIG], blob[-SIG:])
PY

fail=0
while read -r kind a b c d; do
  if [ "$kind" = key ]; then
    "$OPENSSL" genpkey -algorithm SLH-DSA-SHA2-256s -pkeyopt "hexseed:$b" -out "$WORK/$a.pem" 2>/dev/null
    got="$("$OPENSSL" pkey -in "$WORK/$a.pem" -pubout -outform DER | tail -c 64 | xxd -p | tr -d '\n')"
    if [ "$got" = "$c" ]; then echo "ok   keygen $a"; else echo "FAIL keygen $a"; fail=1; fi
  else
    name="$a"; subject="$b"; msg="$c"; sig="$d"
    if "$OPENSSL" pkeyutl -verify -rawin -inkey "$WORK/$subject.pem" -in "$msg" -sigfile "$sig" >/dev/null 2>&1; then
      echo "ok   verify $name"
    else
      echo "FAIL verify $name"; fail=1
    fi
    "$OPENSSL" pkeyutl -sign -rawin -inkey "$WORK/$subject.pem" -in "$msg" -out "$WORK/$name.resig" \
      -pkeyopt deterministic:1
    if cmp -s "$sig" "$WORK/$name.resig"; then echo "ok   deterministic-sign $name"; else echo "FAIL deterministic-sign $name"; fail=1; fi
  fi
done < "$WORK/plan"

if [ "$fail" -ne 0 ]; then echo "cross-check FAILED"; exit 1; fi
echo "cross-check passed: all SLH-DSA keys and signatures match OpenSSL"
