"""Broadcast-time fee cap on an AI-prepared (MCP) Vault spend, on Regtest.

COINCUBE Desktop's MCP transaction preparation builds the spend at the
requested fee rate, then stamps the caller's total-fee ceiling and requested
rate on the PSBT (`coincube_core::spend::stamp_mcp_fee_cap`). `broadcastspend`
re-checks that stamp after the spend is signed and finalized, measuring the
rate against the maximum-witness size used at preparation. A real signature is
shorter than that maximum, so the reviewed fee must still pass, while a changed
fee or output, a lower ceiling or a lower rate must be refused before anything
reaches the network.
"""

import math

import pytest

from bip32.utils import coincurve
from coincurve._libsecp256k1 import ffi
from fixtures import *
from test_framework.serializations import (
    PSBT,
    PSBT_GLOBAL_PROPRIETARY,
    PSBT_GLOBAL_UNSIGNED_TX,
    PSBT_IN_BIP32_DERIVATION,
    PSBT_IN_PARTIAL_SIG,
    PSBT_IN_WITNESS_SCRIPT,
    PSBT_IN_WITNESS_UTXO,
    CTxOut,
    from_binary,
    sighash_all_witness,
)
from test_framework.utils import COIN, RpcError, USE_TAPROOT, wait_for

# Must match MCP_FEE_CAP_PREFIX / _SUBTYPE / _KEY in coincube-core/src/spend.rs.
MCP_FEE_CAP_KEY = bytes([len(b"coincube")]) + b"coincube" + bytes([0xFC]) + b"fee-cap"

# Fee sizing assumes a 73-byte signature per input, while coin selection
# prices each input about one weight unit lighter. Low-R signatures are 71
# bytes, so four of them leave the final vsize at least one vbyte below the
# fee divided by the rate.
INPUT_COUNT = 4
FEE_RATE = 3


def stamp_mcp_fee_cap(psbt, max_fee_sats, max_fee_rate_sat_vb):
    """Mirror `stamp_mcp_fee_cap`: two little-endian u64 in a global proprietary key."""
    value = max_fee_sats.to_bytes(8, "little") + max_fee_rate_sat_vb.to_bytes(
        8, "little"
    )
    psbt.g.map.setdefault(PSBT_GLOBAL_PROPRIETARY, {})[MCP_FEE_CAP_KEY] = value
    return psbt


def copy_psbt(psbt):
    return PSBT.from_base64(psbt.to_base64())


def psbt_fee(psbt):
    total_in = sum(
        from_binary(CTxOut, i.map[PSBT_IN_WITNESS_UTXO]).nValue for i in psbt.i
    )
    return total_in - sum(o.nValue for o in psbt.tx.vout)


def sign_low_r(psbt, hd):
    """Sign every input as Bitcoin Core does, grinding RFC 6979 extra entropy
    until R is low, so each signature is 71 bytes with its sighash byte. The
    framework signer leaves R to chance, which makes the final size vary.

    The grind keeps only a 70-byte DER encoding, not anything up to 70: an R or
    S that happens to start with a zero byte encodes shorter, and the broadcast
    check expects every witness signature to be exactly 71 bytes."""
    for i, psbt_in in enumerate(psbt.i):
        fing_der = next(iter(psbt_in.map[PSBT_IN_BIP32_DERIVATION].values()))
        raw_path = fing_der[4:]
        path = [
            int.from_bytes(raw_path[j : j + 4], byteorder="little", signed=True)
            for j in range(0, len(raw_path), 4)
        ]
        sighash = sighash_all_witness(psbt_in.map[PSBT_IN_WITNESS_SCRIPT], psbt, i)
        privkey = coincurve.PrivateKey(hd.get_privkey_from_path(path))
        counter = 0
        while True:
            entropy = (
                ffi.new("unsigned char[32]", counter.to_bytes(32, "little"))
                if counter
                else ffi.NULL
            )
            sig = privkey.sign(sighash, hasher=None, custom_nonce=(ffi.NULL, entropy))
            if len(sig) == 70:
                break
            counter += 1
        psbt_in.map.setdefault(PSBT_IN_PARTIAL_SIG, {})[
            privkey.public_key.format()
        ] = (sig + b"\x01")
    return psbt


def store_sign_and_broadcast(coincubed, psbt):
    """Store the stamped draft first, as preparation does, then sign and broadcast."""
    txid = psbt.tx.txid().hex()
    coincubed.rpc.updatespend(psbt.to_base64())
    signed = sign_low_r(psbt, coincubed.signer.primary_hd)
    coincubed.rpc.updatespend(signed.to_base64())
    coincubed.rpc.broadcastspend(txid)
    return txid


def assert_refused(coincubed, bitcoind, psbt, message):
    txid = psbt.tx.txid().hex()
    with pytest.raises(RpcError, match=message):
        store_sign_and_broadcast(coincubed, psbt)
    assert txid not in bitcoind.rpc.getrawmempool()
    assert all(
        c["spend_info"] is None for c in coincubed.rpc.listcoins(["confirmed"])["coins"]
    )
    coincubed.rpc.delspendtx(txid)


@pytest.mark.skipif(
    USE_TAPROOT, reason="Covers ECDSA P2WSH Vault inputs, whose final witness is shorter."
)
def test_mcp_fee_cap_holds_reviewed_fee_through_native_sign_and_broadcast(
    coincubed, bitcoind
):
    for _ in range(INPUT_COUNT):
        addr = coincubed.rpc.getnewaddress()["address"]
        bitcoind.rpc.sendtoaddress(addr, 0.01)
    bitcoind.generate_block(1, wait_for_mempool=INPUT_COUNT)
    wait_for(
        lambda: len(coincubed.rpc.listcoins(["confirmed"])["coins"]) == INPUT_COUNT
    )
    outpoints = [c["outpoint"] for c in coincubed.rpc.listcoins(["confirmed"])["coins"]]

    recipient = bitcoind.rpc.getnewaddress()
    recipient_script = bytes.fromhex(
        bitcoind.rpc.validateaddress(recipient)["scriptPubKey"]
    )
    prepared = PSBT.from_base64(
        coincubed.rpc.createspend({recipient: 2_000_000}, outpoints, FEE_RATE)["psbt"]
    )
    assert len(prepared.tx.vin) == INPUT_COUNT
    fee = psbt_fee(prepared)
    assert fee > 0

    # A ceiling one sat below the reviewed fee.
    assert_refused(
        coincubed,
        bitcoind,
        stamp_mcp_fee_cap(copy_psbt(prepared), fee - 1, FEE_RATE),
        "Actual fee exceeds the supplied ceiling",
    )
    # A requested rate below the rate that was prepared.
    assert_refused(
        coincubed,
        bitcoind,
        stamp_mcp_fee_cap(copy_psbt(prepared), fee, FEE_RATE - 1),
        "Measured fee rate exceeds the supplied rate",
    )
    # Changed outputs: shrinking change raises the fee above the reviewed one.
    changed = copy_psbt(prepared)
    change = next(o for o in changed.tx.vout if o.scriptPubKey != recipient_script)
    change.nValue -= 500
    changed.g.map[PSBT_GLOBAL_UNSIGNED_TX] = changed.tx.serialize_without_witness()
    changed = copy_psbt(changed)
    assert psbt_fee(changed) == fee + 500
    assert_refused(
        coincubed,
        bitcoind,
        stamp_mcp_fee_cap(changed, fee, FEE_RATE),
        "Actual fee exceeds the supplied ceiling",
    )

    # The reviewed draft, signed for real, still broadcasts at the reviewed fee
    # even though fee / final vsize now rounds above the requested rate.
    txid = store_sign_and_broadcast(
        coincubed, stamp_mcp_fee_cap(copy_psbt(prepared), fee, FEE_RATE)
    )
    wait_for(lambda: txid in bitcoind.rpc.getrawmempool())
    entry = bitcoind.rpc.getmempoolentry(txid)
    assert round(entry["fees"]["base"] * COIN) == fee
    raw = bitcoind.rpc.getrawtransaction(txid, True)
    assert all(len(bytes.fromhex(i["txinwitness"][0])) == 71 for i in raw["vin"])
    assert math.ceil(fee / entry["vsize"]) > FEE_RATE, (fee, entry["vsize"])
    bitcoind.generate_block(1, wait_for_mempool=txid)
    wait_for(
        lambda: all(
            c["spend_info"] is not None
            for c in coincubed.rpc.listcoins([], outpoints)["coins"]
        )
    )
