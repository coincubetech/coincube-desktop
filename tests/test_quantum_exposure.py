"""CDSK-51: the durable public-key exposure ledger, end to end on regtest.

A spend discloses its input scripts' public keys. The daemon records that
before broadcasting and when it sees the spend, keeps the record through a
fee bump (RBF), an abandoned draft and a restart, and reports the resulting
status through `getquantumreadiness`.
"""

from fixtures import *
from test_framework.serializations import PSBT
from test_framework.utils import (
    wait_for,
    sign_and_broadcast_psbt,
    USE_TAPROOT,
)


def readiness(coincubed):
    return coincubed.rpc.getquantumreadiness()


def wait_synced(coincubed, bitcoind):
    wait_for(
        lambda: coincubed.rpc.getinfo()["block_height"] == bitcoind.rpc.getblockcount()
    )
    wait_for(lambda: coincubed.rpc.getinfo()["last_poll_timestamp"] is not None)


def spent_by(coincubed, outpoint, txid):
    coins = coincubed.rpc.listcoins([], [outpoint])["coins"]
    return (
        len(coins) == 1
        and coins[0]["spend_info"] is not None
        and coins[0]["spend_info"]["txid"] == txid
    )


def exposed_script(status, outpoint_script):
    return next(
        s for s in status["scripts"] if s["script_pubkey"] == outpoint_script
    )


def test_quantum_exposure(coincubed, bitcoind):
    wait_synced(coincubed, bitcoind)
    assert readiness(coincubed) == {"status": "clean"}

    # Two coins on the same address.
    addr = coincubed.rpc.getnewaddress()["address"]
    for _ in range(2):
        txid = bitcoind.rpc.sendtoaddress(addr, 0.01)
        bitcoind.generate_block(1, wait_for_mempool=txid)
    wait_for(lambda: len(coincubed.rpc.listcoins(["confirmed"])["coins"]) == 2)
    wait_synced(coincubed, bitcoind)
    coins = coincubed.rpc.listcoins(["confirmed"])["coins"]
    script = bitcoind.rpc.getaddressinfo(addr)["scriptPubKey"]

    status = readiness(coincubed)
    if USE_TAPROOT:
        # A Taproot output's key is on chain while it is at rest.
        assert status["status"] == "exposed"
        assert status["amount_sat"] == 2_000_000
        assert exposed_script(status, script)["exposure_source"] == "taproot_at_rest"
    else:
        assert status == {"status": "clean"}

    # Spend one of them: the other is now on a disclosed script.
    spent, kept = coins[0], coins[1]
    res = coincubed.rpc.createspend(
        {bitcoind.rpc.getnewaddress(): 500_000}, [spent["outpoint"]], 2
    )
    first_txid = sign_and_broadcast_psbt(coincubed, PSBT.from_base64(res["psbt"]))
    wait_for(lambda: spent_by(coincubed, spent["outpoint"], first_txid))
    status = readiness(coincubed)
    assert status["status"] == "exposed"
    row = exposed_script(status, script)
    if not USE_TAPROOT:
        # The kept coin and the coin whose spend is still in the mempool.
        assert row["exposure_source"] == "broadcast"
        assert row["first_exposed_txid"] == first_txid
        assert row["amount_sat"] == 2_000_000
        assert row["coin_count"] == 2

    # Bump the fee: the replacement does not erase the first disclosure.
    res = coincubed.rpc.rbfpsbt(first_txid, False, 10)
    replacement = PSBT.from_base64(res["psbt"])
    rbf_txid = sign_and_broadcast_psbt(coincubed, replacement)
    wait_for(lambda: spent_by(coincubed, spent["outpoint"], rbf_txid))
    bitcoind.generate_block(1, wait_for_mempool=rbf_txid)
    wait_for(
        lambda: len(coincubed.rpc.listcoins(["spent"], [spent["outpoint"]])["coins"])
        == 1
    )
    # The replaced draft is abandoned.
    coincubed.rpc.delspendtx(first_txid)

    def check_kept_coin_exposed():
        status = readiness(coincubed)
        assert status["status"] == "exposed"
        row = exposed_script(status, script)
        assert row["coin_count"] == 1
        assert row["amount_sat"] == int(kept["amount"])
        if not USE_TAPROOT:
            assert row["exposure_source"] == "broadcast"
            assert row["first_exposed_txid"] == first_txid
            assert status["amount_sat"] == 1_000_000

    wait_synced(coincubed, bitcoind)
    check_kept_coin_exposed()

    # A restart keeps the ledger.
    coincubed.stop()
    coincubed.start()
    wait_synced(coincubed, bitcoind)
    check_kept_coin_exposed()

    # A late deposit to the disclosed address is exposed too.
    txid = bitcoind.rpc.sendtoaddress(addr, 0.02)
    bitcoind.generate_block(1, wait_for_mempool=txid)
    wait_for(lambda: readiness(coincubed).get("amount_sat", 0) >= 3_000_000)
    row = exposed_script(readiness(coincubed), script)
    assert row["coin_count"] == 2
