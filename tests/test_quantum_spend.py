"""CDSK-53 spend enforcement, with real transactions on regtest.

Build the daemon with COINCUBE_ENABLE_QUANTUM_HARDENING=1 and point
COINCUBED_PATH at it before running this file. Run again with USE_TAPROOT=1
and the test-framework Taproot signer built, to cover legacy Vault recovery.
The default production build deliberately retains legacy coin selection.
"""

import os

from fixtures import *
from test_framework.serializations import PSBT
from test_framework.utils import (
    RpcError,
    sign_and_broadcast,
    sign_and_broadcast_psbt,
    wait_for,
)

pytestmark = pytest.mark.skipif(
    os.getenv("COINCUBE_ENABLE_QUANTUM_HARDENING", "").lower() not in ("1", "true", "yes"),
    reason="requires a daemon built with COINCUBE_ENABLE_QUANTUM_HARDENING=1",
)


def fund_same_script(coincubed, bitcoind, count=2):
    address = coincubed.rpc.getnewaddress()["address"]
    for _ in range(count):
        txid = bitcoind.rpc.sendtoaddress(address, 0.01)
        bitcoind.generate_block(1, wait_for_mempool=txid)
    wait_for(
        lambda: len(coincubed.rpc.listcoins(["confirmed"])["coins"]) == count
    )
    return address, coincubed.rpc.listcoins(["confirmed"])["coins"]


def change_script(result):
    return PSBT.from_base64(result["psbt"]).tx.vout[-1].scriptPubKey


def test_quantum_normal_explicit_and_concurrent_change(coincubed, bitcoind, executor):
    fund_same_script(coincubed, bitcoind, 1)
    destination = {bitcoind.rpc.getnewaddress(): 100_000}
    # Index zero remains usable for sizing without consuming a reservation.
    zero = coincubed.rpc.listaddresses(0, 1)["addresses"][0]["change"]
    preview = coincubed.rpc.previewspend(destination, [], 2, zero)
    assert "psbt" in preview
    assert coincubed.rpc.getinfo()["change_index"] == 0
    explicit = coincubed.rpc.createspend(destination, [], 2, zero)
    assert change_script(explicit) == bytes.fromhex(
        bitcoind.rpc.validateaddress(zero)["scriptPubKey"]
    )

    # Each concurrent successful builder commits a different change index.
    calls = [
        executor.submit(coincubed.rpc.createspend, destination, [], 2)
        for _ in range(4)
    ]
    scripts = [change_script(call.result()) for call in calls]
    assert len(set(scripts)) == 4
    assert coincubed.rpc.getinfo()["change_index"] == 4


def test_quantum_atomic_sweep_and_late_redeposit(coincubed, bitcoind):
    address, coins = fund_same_script(coincubed, bitcoind)
    result = coincubed.rpc.createspend(
        {bitcoind.rpc.getnewaddress(): 100_000}, [], 2
    )
    psbt = PSBT.from_base64(result["psbt"])
    assert len(psbt.tx.vin) == 2
    assert not any("Residual exposed coins" in w for w in result["warnings"])
    old_script = bytes.fromhex(bitcoind.rpc.validateaddress(address)["scriptPubKey"])
    assert change_script(result) != old_script
    txid = sign_and_broadcast_psbt(coincubed, psbt)
    bitcoind.generate_block(1, wait_for_mempool=txid)
    wait_for(
        lambda: len(
            coincubed.rpc.listcoins(["spent"], [c["outpoint"] for c in coins])["coins"]
        ) == 2
    )

    late = bitcoind.rpc.sendtoaddress(address, 0.02)
    bitcoind.generate_block(1, wait_for_mempool=late)
    wait_for(
        lambda: any(
            row["script_pubkey"] == old_script.hex()
            and row["amount_sat"] == 2_000_000
            for row in coincubed.rpc.getquantumreadiness().get("scripts", [])
        )
    )


def test_quantum_coin_control_cpfp_exposed_change_and_rbf(coincubed, bitcoind):
    _, coins = fund_same_script(coincubed, bitcoind)
    destination = {bitcoind.rpc.getnewaddress(): 100_000}
    first = coincubed.rpc.createspend(destination, [coins[0]["outpoint"]], 2)
    assert len(PSBT.from_base64(first["psbt"]).tx.vin) == 1
    assert any(
        "Residual exposed coins: 1000000 sats in 1 coin(s) on 1 script(s)" in warning
        for warning in first["warnings"]
    )
    original_script = change_script(first)
    original_address = coincubed.rpc.listaddresses(1, 1)["addresses"][0]["change"]
    txid = sign_and_broadcast_psbt(coincubed, PSBT.from_base64(first["psbt"]))
    original_change = f"{txid}:1"
    wait_for(
        lambda: len(coincubed.rpc.listcoins([], [original_change])["coins"]) == 1
    )
    child = coincubed.rpc.createspend(destination, [original_change], 20)
    sign_and_broadcast_psbt(coincubed, PSBT.from_base64(child["psbt"]))

    # CPFP disclosed the parent's change script. Explicit reuse is refused,
    # while RBF gets fresh change and still preserves the parent's payment.
    with pytest.raises(RpcError, match="exposed public keys"):
        coincubed.rpc.createspend(destination, [coins[1]["outpoint"]], 2, original_address)
    replacement = coincubed.rpc.rbfpsbt(txid, False, 30)
    assert change_script(replacement) != original_script
    psbt = PSBT.from_base64(replacement["psbt"])
    assert [txin.prevout.serialize() for txin in psbt.tx.vin] == [
        txin.prevout.serialize() for txin in PSBT.from_base64(first["psbt"]).tx.vin
    ]
    assert any(
        "Residual exposed coins: 1000000 sats in 1 coin(s) on 1 script(s)" in warning
        for warning in replacement["warnings"]
    )
    assert psbt.tx.vout[0].nValue == 100_000
    replacement_txid = sign_and_broadcast_psbt(coincubed, psbt)
    bitcoind.generate_block(1, wait_for_mempool=replacement_txid)


def test_quantum_recovery_external_heir_and_exposed_self(coincubed, bitcoind):
    address, _ = fund_same_script(coincubed, bitcoind, 1)
    spend = coincubed.rpc.createspend({bitcoind.rpc.getnewaddress(): 100_000}, [], 2)
    txid = sign_and_broadcast_psbt(coincubed, PSBT.from_base64(spend["psbt"]))
    bitcoind.generate_block(1, wait_for_mempool=txid)
    bitcoind.generate_block(10)
    wait_for(
        lambda: coincubed.rpc.getinfo()["block_height"] == bitcoind.rpc.getblockcount()
    )
    # The primary spend disclosed this script for both P2WSH and legacy Taproot.
    with pytest.raises(RpcError, match="exposed public keys"):
        coincubed.rpc.createrecovery(address, 2)
    heir = bitcoind.rpc.getnewaddress()
    recovery = PSBT.from_base64(coincubed.rpc.createrecovery(heir, 2)["psbt"])
    assert len(recovery.tx.vin) == 1
    assert len(recovery.tx.vout) == 1
    txid = sign_and_broadcast(coincubed, bitcoind, recovery, recovery=True)
    bitcoind.generate_block(1, wait_for_mempool=txid)
