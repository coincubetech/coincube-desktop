import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from harness import two_chain_broadcast as flow
from harness.sponsor import transaction
from harness.state import Blocked, Failed, Journal, private_read

ORDINARY, BLAKE2B = flow.CHECKPOINTS
PARENT_TXID = "11" * 32
OUTPUT_SCRIPT = "0020" + "22" * 32
BLOCK = "33" * 32
BLOCK_HEIGHT = 156_210
RECIPIENT = "tb1fixture"
# Synthetic wire fixture, including a mock witness. No spendable input or key.
RAW = ("02000000000101" + PARENT_TXID + "0000000000fdffffff01"
       + (19999).to_bytes(8, "little").hex() + "22" + OUTPUT_SCRIPT + "01010100000000")
TXID = transaction(RAW)["txid"]
WTXID = hashlib.sha256(hashlib.sha256(bytes.fromhex(RAW)).digest()).digest()[::-1].hex()
INTENT = {"txid": TXID, "inputs": [PARENT_TXID + ":0"],
          "outputs": [{"address": RECIPIENT, "sats": 19999}], "maximum_fee_sats": 10}
CONFIG = {"url": "http://127.0.0.1:18443", "cookie_file": "/private/test.cookie"}
DECODED = {"txid": TXID, "vin": [{"txid": PARENT_TXID, "vout": 0}],
           "vout": [{"scriptPubKey": {"address": RECIPIENT}, "value": "0.00019999"}]}


class Node:
    def __init__(self, chain, journal):
        self.chain = chain
        self.journal = journal
        self.known = None
        self.spent = False
        self.transaction_index = True
        self.block_readable = True
        self.active_block = BLOCK
        self.indexed_block = None
        self.mempool_wtxid = WTXID
        self.broadcasts = []
        self.calls = []
        self.refuse = False
        self.timeout = False
        self.fee = "0.00000001"

    def call(self, method, *args, **kwargs):
        self.calls.append(method)
        if method == "getblockchaininfo":
            return {"chain": "testnet4", "initialblockdownload": False}
        if method == "getblockhash":
            if args == (BLOCK_HEIGHT,):
                return self.active_block
            return flow.CHECKPOINTS[self.chain] if args[0] else flow.GENESIS
        if method == "getrawtransaction":
            assert kwargs == {"missing_ok": True}
            if args == (TXID, True, BLOCK):
                assert not self.transaction_index
                return {"txid": TXID, "hex": self.known, "in_active_chain": True} if self.block_readable else None
            assert args == (TXID, True)
            if not self.known or not self.transaction_index:
                return None
            entry = {"txid": TXID, "hex": self.known}
            if self.indexed_block:
                entry.update(blockhash=self.indexed_block, confirmations=0)
            return entry
        if method == "getblockheader":
            assert args == (self.indexed_block, True)
            return {"hash": self.indexed_block, "height": BLOCK_HEIGHT,
                    "confirmations": 1 if self.indexed_block == self.active_block else -1}
        if method == "getmempoolentry":
            assert args == (TXID,)
            assert kwargs == {"missing_ok": True}
            return {"wtxid": self.mempool_wtxid} if self.mempool_wtxid else None
        if method == "gettxout":
            assert args == (TXID, 0, True)
            return None if self.spent else {"scriptPubKey": {"hex": OUTPUT_SCRIPT}, "value": "0.00019999"}
        if method == "decoderawtransaction":
            assert args == (RAW,)
            return DECODED
        if method == "testmempoolaccept":
            assert args == ([RAW],)
            return [{"txid": TXID, "allowed": not self.refuse, "fees": {"base": self.fee}}]
        if method == "sendrawtransaction":
            assert args == (RAW,)
            assert json.loads(private_read(self.journal.path))["artifacts"][
                f"two_chain_{self.chain}_dispatch"]["txid"] == TXID
            assert private_read(self.journal.directory / f"{self.chain}-signed.hex") == RAW.encode()
            self.broadcasts.append(RAW)
            if self.timeout:
                raise Blocked("SERVICE_UNREACHABLE", "Simulated uncertain dispatch.")
            self.known = RAW
            return TXID
        raise AssertionError(method)


class TwoChainBroadcastTest(unittest.TestCase):
    def setup(self, chain, observer_chain=None):
        folder = self.enterContext(TemporaryDirectory())
        journal = Journal(Path(folder), {"fixture": "synthetic-two-chain"})
        self.addCleanup(journal.close)
        node = Node(chain, journal)
        self.enterContext(patch.object(flow, "Core", return_value=node))
        observer_chain = observer_chain or chain
        witnessed = []

        def observe(url, *, missing_ok=False):
            witnessed.append(url)
            if url.endswith("/block-height/150308"):
                return flow.CHECKPOINTS[observer_chain].encode()
            assert missing_ok is True
            if url.endswith(f"/tx/{TXID}"):
                return None if node.known is None else json.dumps({
                    "txid": TXID, "status": {"confirmed": True, "block_height": BLOCK_HEIGHT, "block_hash": BLOCK},
                }).encode()
            assert url.endswith(f"/tx/{TXID}/hex")
            return None if node.known is None else node.known.encode()

        self.enterContext(patch.object(flow, "http", side_effect=observe))
        return journal, node, witnessed

    def test_each_chain_broadcasts_once_and_verifies_exact_bytes(self):
        for chain in flow.CHECKPOINTS:
            with self.subTest(chain=chain):
                journal, node, seen = self.setup(chain)
                self.assertEqual(flow.broadcast(journal, CONFIG, chain, RAW, INTENT, 1),
                                 {"txid": TXID, "reconciled": False})
                proof = flow.verify(journal, CONFIG, chain, RAW, INTENT, 1)
                self.assertEqual(proof["txid"], TXID)
                self.assertEqual(proof["chain"], chain)
                self.assertTrue(proof["observed"])
                self.assertEqual(proof["observers"], list(flow.WITNESSES[chain]))
                for endpoint in proof["observers"]:
                    self.assertIn(endpoint + f"/tx/{TXID}/hex", seen)
                self.assertTrue(flow.broadcast(journal, CONFIG, chain, RAW, INTENT, 1)["reconciled"])
                self.assertEqual(node.broadcasts, [RAW])

    def test_same_genesis_wrong_node_fork_is_refused(self):
        journal, node, seen = self.setup(ORDINARY)
        with self.assertRaisesRegex(Failed, "wrong post-fork"):
            flow.broadcast(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        self.assertEqual(node.broadcasts, [])
        self.assertEqual(seen, [])

    def test_wrong_observer_fork_blocks_broadcast(self):
        journal, node, _ = self.setup(BLAKE2B, ORDINARY)
        with self.assertRaisesRegex(Failed, "readback service has the wrong"):
            flow.broadcast(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        self.assertEqual(node.broadcasts, [])

    def test_false_or_changed_fee_blocks_send(self):
        journal, node, _ = self.setup(ORDINARY)
        node.refuse = True
        with self.assertRaisesRegex(Blocked, "refused"):
            flow.broadcast(journal, CONFIG, ORDINARY, RAW, INTENT, 1)
        node.refuse = False
        node.fee = "0.00000002"
        with self.assertRaisesRegex(Failed, "reviewed fee"):
            flow.broadcast(journal, CONFIG, ORDINARY, RAW, INTENT, 1)
        self.assertEqual(node.broadcasts, [])
        self.assertFalse(journal.data["artifacts"])

    def test_uncertain_broadcast_can_only_be_reconciled(self):
        journal, node, _ = self.setup(BLAKE2B)
        node.timeout = True
        with self.assertRaisesRegex(Blocked, "uncertain dispatch"):
            flow.broadcast(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        with self.assertRaisesRegex(Blocked, "No second dispatch"):
            flow.broadcast(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        node.known = RAW
        self.assertTrue(flow.broadcast(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)["reconciled"])
        self.assertEqual(node.broadcasts, [RAW])

    def test_altered_witness_for_same_txid_refuses_public_verification(self):
        journal, node, _ = self.setup(BLAKE2B)
        flow.broadcast(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        altered = RAW[:-10] + "02" + RAW[-8:]
        self.assertEqual(transaction(altered)["txid"], TXID)

        def different_witness(url, **kwargs):
            if url.endswith("/block-height/150308"):
                return flow.CHECKPOINTS[BLAKE2B].encode()
            return altered.encode()

        with patch.object(flow, "http", side_effect=different_witness):
            with self.assertRaisesRegex(Failed, "different transaction bytes"):
                flow.verify(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        self.assertNotIn(f"two_chain_{BLAKE2B}_verified", journal.data["artifacts"])

    def test_external_broadcast_does_not_qualify_as_run_evidence(self):
        journal, node, _ = self.setup(ORDINARY)
        node.known = RAW
        with self.assertRaisesRegex(Blocked, "without a saved run dispatch"):
            flow.broadcast(journal, CONFIG, ORDINARY, RAW, INTENT, 1)
        with self.assertRaisesRegex(Failed, "exact saved broadcast dispatch"):
            flow.verify(journal, CONFIG, ORDINARY, RAW, INTENT, 1)
        self.assertFalse(journal.data["artifacts"])

    def test_funding_requires_exact_live_unspent_output_on_selected_fork(self):
        _, node, _ = self.setup(BLAKE2B)
        node.known = RAW
        funding = {"chain": BLAKE2B, "txid": TXID, "vout": 0, "value_sats": 19999, "raw_tx": RAW}
        proof = flow.verify_funding(CONFIG, BLAKE2B, funding, OUTPUT_SCRIPT)
        self.assertTrue(proof["chain_oracle_verified"])
        self.assertEqual(proof["value_sats"], 19999)
        self.assertEqual(node.broadcasts, [])
        node.spent = True
        with self.assertRaisesRegex(Blocked, "does not report this output as unspent"):
            flow.verify_funding(CONFIG, BLAKE2B, funding, OUTPUT_SCRIPT)

    def test_confirmed_funding_needs_no_transaction_index(self):
        _, node, _ = self.setup(BLAKE2B)
        node.known = RAW
        node.transaction_index = False
        funding = {"chain": BLAKE2B, "txid": TXID, "vout": 0, "value_sats": 19999, "raw_tx": RAW}
        self.assertTrue(flow.verify_funding(CONFIG, BLAKE2B, funding, OUTPUT_SCRIPT)["chain_oracle_verified"])
        self.assertEqual(node.calls.count("getrawtransaction"), 2)
        node.active_block = "44" * 32
        with self.assertRaisesRegex(Blocked, "not active"):
            flow.verify_funding(CONFIG, BLAKE2B, funding, OUTPUT_SCRIPT)
        node.active_block = BLOCK
        node.block_readable = False
        with self.assertRaisesRegex(Blocked, "cannot read"):
            flow.verify_funding(CONFIG, BLAKE2B, funding, OUTPUT_SCRIPT)

    def test_stale_txindex_hit_from_inactive_block_does_not_count(self):
        journal, node, _ = self.setup(BLAKE2B)
        flow.broadcast(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        node.indexed_block = "55" * 32
        with self.assertRaisesRegex(Blocked, "not active"):
            flow.verify(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        self.assertNotIn(f"two_chain_{BLAKE2B}_verified", journal.data["artifacts"])
        node.active_block = node.indexed_block
        self.assertTrue(flow.verify(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)["observed"])

    def test_direct_mempool_readback_needs_exact_active_witness(self):
        journal, node, _ = self.setup(BLAKE2B)
        flow.broadcast(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        node.mempool_wtxid = None
        with self.assertRaisesRegex(Blocked, "mempool"):
            flow.verify(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        node.mempool_wtxid = "55" * 32
        with self.assertRaisesRegex(Blocked, "mempool"):
            flow.verify(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        self.assertNotIn(f"two_chain_{BLAKE2B}_verified", journal.data["artifacts"])

    def test_confirmed_broadcast_readback_works_without_transaction_index(self):
        journal, node, _ = self.setup(BLAKE2B)
        flow.broadcast(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        node.transaction_index = False
        self.assertTrue(flow.verify(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)["observed"])

    def test_public_mempool_transaction_without_node_entry_blocks_send(self):
        journal, node, _ = self.setup(BLAKE2B)

        def mempool_only(url, **kwargs):
            if url.endswith("/block-height/150308"):
                return flow.CHECKPOINTS[BLAKE2B].encode()
            return json.dumps({"txid": TXID, "status": {"confirmed": False}}).encode()

        with patch.object(flow, "http", side_effect=mempool_only):
            with self.assertRaisesRegex(Blocked, "publicly visible"):
                flow.broadcast(journal, CONFIG, BLAKE2B, RAW, INTENT, 1)
        self.assertEqual(node.broadcasts, [])

    def test_funding_refuses_new_script_before_any_rpc(self):
        _, node, _ = self.setup(BLAKE2B)
        funding = {"chain": BLAKE2B, "txid": TXID, "vout": 0, "value_sats": 19999, "raw_tx": RAW}
        with self.assertRaisesRegex(Failed, "parent bytes disagree"):
            flow.verify_funding(CONFIG, BLAKE2B, funding, "0020" + "33" * 32)
        self.assertEqual(node.calls, [])

    def test_mainnet_and_untrusted_rpc_are_refused_before_rpc(self):
        journal, node, _ = self.setup(ORDINARY)
        with self.assertRaisesRegex(Failed, "Only the two Testnet4 chains"):
            flow.broadcast(journal, CONFIG, "mainnet", RAW, INTENT, 1)
        remote = dict(CONFIG, url="http://127.0.0.1:18443@outside.invalid:80")
        with self.assertRaisesRegex(Failed, "explicit loopback RPC"):
            flow.broadcast(journal, remote, ORDINARY, RAW, INTENT, 1)
        self.assertEqual(node.calls, [])
