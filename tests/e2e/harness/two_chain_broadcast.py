"""Broadcast admission and readback for finalized disposable Testnet4 spends.

The caller owns the GUI/Connect signing proof and the selection of independently
operated test backends. BTCB2 uses product-finalized witness bytes, including
UnifiedSighash signatures. This module does not finalize a PSBT or hold keys.
"""
import hashlib
import json
import re
from urllib.parse import urlsplit

from .clients import Core, EXPLORERS, GENESIS, REST, assert_transaction, http, sats
from .sponsor import transaction
from .state import Blocked, Failed, atomic_write, digest

CHECKPOINT_HEIGHT = 150308
# First post-fork block. These are the pins in coincube-api's
# BITCOIN_TESTNET4_ESPLORA.md and networks/anchor_esplora.go.
CHECKPOINTS = {
    "testnet4": "0000000000cf9d1518b16d09844e4d7d8f391ef98d1a2e8ef0ed089a0f91302d",
    "bitcoin-blake2b-testnet4": "000000000000b9d1b7e1bb0e77215ee92c6ef7ec8f4473e23908380649e779b6",
}
WITNESSES = {
    "testnet4": tuple(EXPLORERS),
    "bitcoin-blake2b-testnet4": (REST + "/api/v1/esplora/bitcoin-blake2b/testnet4",),
}


def _require(condition, code, message):
    if not condition:
        raise Failed(code, message)


def _core(config):
    try:
        url = urlsplit(config["url"])
        valid = (url.scheme == "http" and url.hostname in ("127.0.0.1", "::1")
                 and url.port is not None and url.path in ("", "/")
                 and url.username is None and url.password is None
                 and not url.query and not url.fragment)
    except (KeyError, TypeError, ValueError):
        valid = False
    _require(valid, "TESTNET_BROADCAST_RPC", "The test node needs an explicit loopback RPC URL.")
    return Core(config)


def _admit_node(node, chain):
    state = node.call("getblockchaininfo")
    _require(state.get("chain") == "testnet4" and node.call("getblockhash", 0) == GENESIS,
             "TESTNET_BROADCAST_CHAIN", "The broadcast node is outside Testnet4.")
    if state.get("initialblockdownload") is not False:
        raise Blocked("TESTNET_BROADCAST_SYNC", "The test node is still synchronizing.")
    _require(node.call("getblockhash", CHECKPOINT_HEIGHT) == CHECKPOINTS[chain],
             "TESTNET_BROADCAST_CHAIN", "The node has the wrong post-fork Testnet4 checkpoint.")


def _admit_observers(chain):
    for endpoint in WITNESSES[chain]:
        checkpoint = http(endpoint + f"/block-height/{CHECKPOINT_HEIGHT}").strip()
        _require(checkpoint == CHECKPOINTS[chain].encode("ascii"),
                 "TESTNET_WITNESS_CHAIN", "A readback service has the wrong Testnet4 checkpoint.")


def _wire_transaction(raw):
    _require(isinstance(raw, str) and 0 < len(raw) <= 8_000_000 and len(raw) % 2 == 0
             and re.fullmatch(r"[0-9a-f]+", raw), "TESTNET_TRANSACTION_HEX", "Canonical transaction hex is required.")
    return transaction(raw)


def _require_testnet(chain):
    _require(isinstance(chain, str) and chain in CHECKPOINTS, "TESTNET_BROADCAST_CHAIN",
             "Only the two Testnet4 chains are permitted.")


def _validated_intent(chain, raw, intent, fee_sats):
    _require_testnet(chain)
    tx = _wire_transaction(raw)
    inputs = [f'{entry["txid"]}:{entry["vout"]}' for entry in tx["inputs"]]
    try:
        maximum = intent["maximum_fee_sats"]
        expected = sorted(intent["inputs"])
        output_amounts = sorted(output["sats"] for output in intent["outputs"])
        valid = (tx["txid"] == intent["txid"] and sorted(inputs) == expected
                 and len(inputs) == len(set(inputs))
                 and len(tx["witnesses"]) == len(inputs) and all(tx["witnesses"])
                 and all(not item["script"] for item in tx["inputs"])
                 and output_amounts == sorted(output["value_sats"] for output in tx["outputs"])
                 and all(type(output["sats"]) is int and 0 < output["sats"] <= 10_000_000
                         and output["address"].startswith("tb1") for output in intent["outputs"])
                 and type(fee_sats) is int and type(maximum) is int and 0 < fee_sats <= maximum <= 100_000)
    except (AttributeError, KeyError, TypeError):
        valid = False
    _require(valid, "TESTNET_BROADCAST_INTENT", "Signed bytes do not match the bounded Testnet4 intent.")
    return {
        "chain": chain,
        "txid": tx["txid"],
        "raw_sha256": hashlib.sha256(bytes.fromhex(raw)).hexdigest(),
        "intent_sha256": digest(intent),
        "fee_sats": fee_sats,
        "checkpoint": CHECKPOINTS[chain],
    }


def _public_block(chain, txid):
    """Find a confirmed location from the fixed chain witnesses."""
    locations = []
    seen = False
    for endpoint in WITNESSES[chain]:
        raw = http(endpoint + f"/tx/{txid}", missing_ok=True)
        if raw is None:
            continue
        seen = True
        try:
            observed = json.loads(raw)
            status = observed["status"]
            _require(observed["txid"] == txid and type(status["confirmed"]) is bool,
                     "TESTNET_WITNESS_LOCATION", "A witness returned an invalid transaction status.")
            if status["confirmed"] is False:
                continue
            height, block = status["block_height"], status["block_hash"]
            _require(type(height) is int and 0 <= height <= 2**32 - 1
                     and isinstance(block, str) and re.fullmatch(r"[0-9a-f]{64}", block),
                     "TESTNET_WITNESS_LOCATION", "A witness returned invalid confirmation metadata.")
        except (KeyError, TypeError, ValueError):
            raise Failed("TESTNET_WITNESS_LOCATION", "A witness returned invalid confirmation metadata.") from None
        locations.append((height, block))

    if not seen:
        return None
    if len(locations) != len(WITNESSES[chain]) or len(set(locations)) != 1:
        raise Blocked("TESTNET_CONFIRMATION_LOCATION",
                      "The transaction is publicly visible but the test node and witnesses cannot reconcile its location.")
    return locations[0]


def _admit_current_direct_read(node, observed, txid, raw):
    # A txindex hit can survive a reorg. A positive active-block check or an
    # exact mempool wtxid is needed in addition to the transaction bytes.
    block = observed.get("blockhash")
    if block is None:
        entry = node.call("getmempoolentry", txid, missing_ok=True)
        wtxid = hashlib.sha256(hashlib.sha256(bytes.fromhex(raw)).digest()).digest()[::-1].hex()
        if not isinstance(entry, dict) or entry.get("wtxid") != wtxid:
            raise Blocked("TESTNET_MEMPOOL_READBACK", "The test node does not report these exact bytes in its mempool.")
        return
    _require(isinstance(block, str) and re.fullmatch(r"[0-9a-f]{64}", block),
             "TESTNET_NODE_TX_CHANGED", "The node returned malformed block metadata.")
    header = node.call("getblockheader", block, True)
    _require(isinstance(header, dict) and header.get("hash") == block
             and type(header.get("height")) is int and 0 <= header["height"] <= 2**32 - 1
             and type(header.get("confirmations")) is int,
             "TESTNET_NODE_TX_CHANGED", "The node returned malformed block metadata.")
    if header["confirmations"] <= 0 or node.call("getblockhash", header["height"]) != block:
        raise Blocked("TESTNET_CONFIRMATION_BLOCK", "The indexed block is not active on the test node.")


def _matching_node_tx(node, chain, txid, raw):
    location = None
    observed = node.call("getrawtransaction", txid, True, missing_ok=True)
    if observed is None:
        location = _public_block(chain, txid)
        if location is None:
            return False
        height, block = location
        if node.call("getblockhash", height) != block:
            raise Blocked("TESTNET_CONFIRMATION_BLOCK", "The witnessed confirmation block is not active on the test node.")
        observed = node.call("getrawtransaction", txid, True, block, missing_ok=True)
        if observed is None:
            raise Blocked("TESTNET_CONFIRMATION_BLOCK", "The test node cannot read the witnessed confirmation block.")
        if node.call("getblockhash", height) != block:
            raise Blocked("TESTNET_CONFIRMATION_BLOCK", "The witnessed confirmation block changed during readback.")
    _require(isinstance(observed, dict) and observed.get("txid") == txid
             and observed.get("hex") == raw and observed.get("in_active_chain") is not False,
             "TESTNET_NODE_TX_CHANGED", "The node returned different signed transaction bytes.")
    if location is None:
        _admit_current_direct_read(node, observed, txid, raw)
    return True


def _observe_transaction(chain, txid, raw):
    for endpoint in WITNESSES[chain]:
        observed = http(endpoint + f"/tx/{txid}/hex", missing_ok=True)
        if observed is None:
            raise Blocked("TESTNET_PUBLIC_PROPAGATION", "A readback service has yet to observe the txid.")
        _require(observed.strip() == raw.encode("ascii"), "TESTNET_WITNESS_TX_CHANGED",
                 "A readback service returned different transaction bytes.")


def verify_funding(config, chain, funding, script, maximum_sats=1_000_000):
    """Independently admit a candidate received by the intended QA Vault."""
    _require_testnet(chain)
    try:
        txid, vout, value, raw = (funding[key] for key in ("txid", "vout", "value_sats", "raw_tx"))
        valid = (funding["chain"] == chain and type(vout) is int and vout >= 0
                 and type(maximum_sats) is int and type(value) is int and 10_000 <= value <= maximum_sats <= 1_000_000
                 and isinstance(script, str) and re.fullmatch(r"0020[0-9a-f]{64}", script))
    except (KeyError, TypeError):
        valid = False
    _require(valid, "TESTNET_FUNDING_INTENT", "The funding candidate is outside the intended test Vault and amount.")
    tx = _wire_transaction(raw)
    _require(tx["txid"] == txid and vout < len(tx["outputs"])
             and tx["outputs"][vout] == {"value_sats": value, "script": script},
             "TESTNET_FUNDING_INTENT", "The parent bytes disagree with the intended Vault output.")

    node = _core(config)
    _admit_node(node, chain)
    _admit_observers(chain)
    if not _matching_node_tx(node, chain, txid, raw):
        raise Blocked("TESTNET_FUNDING_UNOBSERVED", "The test node has yet to observe the funding transaction.")
    _observe_transaction(chain, txid, raw)
    output = node.call("gettxout", txid, vout, True)
    if output is None:
        raise Blocked("TESTNET_FUNDING_SPENT", "The live node does not report this output as unspent.")
    _require(isinstance(output, dict) and isinstance(output.get("scriptPubKey"), dict)
             and output["scriptPubKey"].get("hex") == script and output.get("value") is not None
             and sats(output["value"]) == value,
             "TESTNET_FUNDING_OUTPUT", "The live unspent output differs from the selected Vault script or amount.")
    return {"chain": chain, "txid": txid, "vout": vout, "value_sats": value,
            "checkpoint": CHECKPOINTS[chain], "chain_oracle_verified": True}


def _receipt_key(chain, suffix):
    return f"two_chain_{chain}_{suffix}"


def broadcast(journal, config, chain, raw, intent, fee_sats):
    """Submit the reviewed finalized bytes once, under the caller's run lease.

    A saved attempt can only be reconciled, including after a timeout. A txid
    already present without that attempt cannot qualify as a broadcast here.
    """
    binding = _validated_intent(chain, raw, intent, fee_sats)
    node = _core(config)
    txid = binding["txid"]
    key = _receipt_key(chain, "dispatch")
    previous = journal.data["artifacts"].get(key)
    _require(previous is None or previous == binding, "TESTNET_BROADCAST_CHANGED",
             "The intended spend changed after the saved broadcast dispatch.")

    _admit_node(node, chain)
    _admit_observers(chain)
    if _matching_node_tx(node, chain, txid, raw):
        if previous is None:
            raise Blocked("TESTNET_EXTERNAL_BROADCAST", "The node already has this transaction without a saved run dispatch.")
        return {"txid": txid, "reconciled": True}
    if previous is not None:
        raise Blocked("TESTNET_BROADCAST_UNCERTAIN", "The earlier broadcast remains unobserved. No second dispatch is allowed.")

    assert_transaction(node.call("decoderawtransaction", raw), intent)
    result = node.call("testmempoolaccept", [raw])
    if (not isinstance(result, list) or len(result) != 1 or not isinstance(result[0], dict)
            or result[0].get("txid") != txid or result[0].get("allowed") is not True):
        raise Blocked("TESTNET_MEMPOOL", "The selected fork node refused this exact signed spend.")
    fees = result[0].get("fees")
    _require(isinstance(fees, dict) and fees.get("base") is not None and sats(fees["base"]) == fee_sats,
             "TESTNET_BROADCAST_FEE", "Mempool preflight disagrees with the reviewed fee.")
    _admit_node(node, chain)
    atomic_write(journal.directory / f"{chain}-signed.hex", raw.encode("ascii"))
    journal.artifact(key, binding)
    _require(node.call("sendrawtransaction", raw) == txid, "TESTNET_BROADCAST_TXID",
             "The node returned a different txid. The saved dispatch cannot be repeated.")
    return {"txid": txid, "reconciled": False}


def verify(journal, config, chain, raw, intent, fee_sats):
    """Verify exact signed bytes on the node and the fixed fork-aware observers."""
    binding = _validated_intent(chain, raw, intent, fee_sats)
    _require(journal.data["artifacts"].get(_receipt_key(chain, "dispatch")) == binding,
             "TESTNET_BROADCAST_UNBOUND", "Readback requires this run's exact saved broadcast dispatch.")
    txid = binding["txid"]
    node = _core(config)
    _admit_node(node, chain)
    _admit_observers(chain)
    if not _matching_node_tx(node, chain, txid, raw):
        raise Blocked("TESTNET_PUBLIC_PROPAGATION", "The broadcast is still absent from the test node.")
    _observe_transaction(chain, txid, raw)
    result = {**binding, "observed": True, "observers": list(WITNESSES[chain])}
    journal.artifact(_receipt_key(chain, "verified"), result)
    return result
