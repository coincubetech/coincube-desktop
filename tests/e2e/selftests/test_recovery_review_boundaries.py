"""Recovery review regressions at the explorer and pytest boundaries."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from harness import clients
from harness.state import Blocked


@pytest.mark.parametrize("status", [
    {"confirmed": True, "block_hash": "same"},
    {"confirmed": True, "block_height": 200000},
    {"confirmed": True, "block_hash": "", "block_height": 200000},
    {"confirmed": True, "block_hash": "same", "block_height": "200000"},
    {"confirmed": True, "block_hash": "same", "block_height": True},
    {"confirmed": True, "block_hash": "same", "block_height": -1},
])
def test_matching_incomplete_confirmation_records_block(monkeypatch, status):
    monkeypatch.setattr(clients, "http", lambda url, **kwargs:
                        clients.GENESIS.encode() if url.endswith("/block-height/0") else
                        json.dumps({"txid": "offline", "status": status}).encode())
    with pytest.raises(Blocked) as error:
        clients.public_transaction("offline")
    assert type(error.value) is Blocked
    assert error.value.code == "EXPLORER_CONFIRMATION"


def test_unexpected_stage_error_stays_controlled_when_checkpoint_write_fails():
    spec = importlib.util.spec_from_file_location("live_stage_boundary", Path(__file__).parents[1] / "test_recovery_monitoring_live.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    def unavailable(*args):
        raise OSError("private checkpoint unavailable")
    runner = SimpleNamespace(run=unavailable, journal=SimpleNamespace(outcome=unavailable),
                             stop=False, receipt={"source": "offline"})
    request = SimpleNamespace(config=SimpleNamespace(getoption=lambda flag: module.STAGES[-1]))
    properties = []
    with pytest.raises(pytest.fail.Exception, match="RECOVERY_LIVE_UNEXPECTED.*checkpoint could not be updated"):
        module.test_live_testnet4_recovery(module.STAGES[0], runner, request,
                                           lambda *item: properties.append(item))
    assert runner.stop
    assert ("checkpoint_updated", False) in properties
