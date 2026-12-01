"""Real Desktop -> Connect HTTP -> Esplora/mail -> heir release, locally."""
import uuid

import pytest


@pytest.mark.recovery_monitoring_local
@pytest.mark.parametrize("historical_hint", [None, "", "bitcoin-mainnet", "bitcoin-testnet"])
def test_testnet4_recovery_after_owner_exits(local_monitoring, historical_hint, record_property):
    run = local_monitoring
    record_property("scope", "local native/HTTP integration; synthetic chain tips and captured mail")
    for name, source in run.sources.items():
        record_property(name + "_sha", source["sha"])
        record_property(name + "_dirty", source["dirty"])
    record_property("private_evidence", str(run.directory))
    cube_uuid = str(uuid.uuid4())
    cube = run.request("POST", "/connect/cubes", status=201, body={
        "uuid": cube_uuid, "name": "Recovery monitoring E2E", "network": "testnet4", "hasVault": True,
    })["data"]
    assert cube["network"] == "testnet4"
    cube_id = cube["id"]
    vault = run.request("POST", f"/connect/cubes/{cube_id}/vault", status=201,
                        body={"timelockDays": 1})["data"]
    run.request("POST", f"/bootstrap/{cube_id}", control=True, status=204)
    run.request("POST", f"/connect/cubes/{cube_id}/vault/monitoring", body={"gapLimit": 20})
    ciphertexts = [b"isolated e2e descriptor for heir one", b"isolated e2e descriptor for heir two"]
    envelopes = [{"keyholderKeyId": key, "artifactKind": "descriptor",
                  "scheme": "ecies-secp256k1-hkdf-sha256-aes256gcm-v1",
                  "ephemeralPubkey": "02" + "02" * 32, "nonce": "00" * 12,
                  "ciphertext": ciphertext.hex(), "derivation": "m/48h/1h/0h/2h/7000"}
                 for key, ciphertext in zip(run.fixture["keys"], ciphertexts)]
    run.request("PUT", f"/connect/cubes/{cube_id}/vault/escrow", body={"envelopes": envelopes})
    assert run.heartbeat(cube_id, vault["id"], cube_uuid) == 0
    initial = run.snapshot(cube_id)
    assert len(initial["reports"]) == 1
    assert initial["reports"][0]["network"] == "bitcoin-testnet4"  # wire identity, before canonicalization
    assert initial["heartbeat"]["network"] == "bitcoin-testnet4"
    assert initial["heartbeat"]["earliestRecoveryHeight"] == 200010  # oldest coin, not tip + CSV
    if historical_hint is not None:
        run.request("POST", f"/historical-hint/{cube_id}", control=True, status=204,
                    body={"network": historical_hint})
    frozen = run.snapshot(cube_id)["heartbeat"]
    envelope_path = f"/connect/cubes/{cube_id}/vault/recovery-envelope"
    # No owner process or reports from this point; wrong chains are already mature.
    for tip, expected in [(200005, "none"), (200009, "approaching"), (200010, "available")]:
        run.sweep(testnet4=tip, mainnet=1000000, testnet3=4000000, blake2b=5000000)
        state = run.snapshot(cube_id)
        hb = state["heartbeat"]
        assert hb["lastNotifiedState"] == expected
        assert hb["lastSeen"] == frozen["lastSeen"]
        assert hb["computedAt"] == frozen["computedAt"]
        assert len(state["reports"]) == 1
        assert set(state["queries"]) == {"testnet4"}
        available_mail = [message for message in state["messages"]
                          if "retrieve your recovery material" in message["html"].lower()]
        assert len(available_mail) == (2 if expected == "available" else 0)
        discovery = run.request("GET", "/connect/cubes/recoverable", actor=1)["data"]
        item = next(row for row in discovery if row["cubeId"] == cube_id)
        assert item["recoverable"] == (expected == "available")
        if expected != "available":
            run.request("GET", envelope_path, actor=1, status=403)
    assert {tuple(message["to"]) for message in available_mail} == {
        ("heir@recovery-e2e.invalid",), ("other-heir@recovery-e2e.invalid",)}
    for actor, ciphertext in [(1, ciphertexts[0]), (2, ciphertexts[1])]:
        released = run.request("GET", envelope_path, actor=actor)["data"]["envelopes"]
        assert len(released) == 1
        assert released[0]["ciphertext"] == ciphertext.hex()
    run.request("GET", envelope_path, actor=None, status=401)
    run.request("GET", envelope_path, actor=3, status=403)
    run.sweep(testnet4=200011)
    after = run.snapshot(cube_id)
    assert len([message for message in after["messages"]
                if "retrieve your recovery material" in message["html"].lower()]) == 2
    run.request("POST", "/duress", control=True, status=204)
    run.request("GET", envelope_path, actor=1, status=423)
    record_property("owner_process_exited", True)
    record_property("maturity_height", 200010)
