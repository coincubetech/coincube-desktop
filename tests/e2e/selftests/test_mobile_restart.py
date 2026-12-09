import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from harness import mobile_restart as restart
from harness.state import Failed, Journal


def msg(*pairs):
    result = bytearray()
    for tag, item in pairs:
        tag = tag * 8 + (2 if isinstance(item, bytes) else 0)
        if tag >= 128:
            result.extend((tag % 128 + 128, tag // 128))
        else:
            result.append(tag)
        if isinstance(item, bytes):
            if len(item) >= 128:
                result.extend((len(item) % 128 + 128, len(item) // 128))
            else:
                result.append(len(item))
            result.extend(item)
        else:
            result.append(item)
    return bytes(result)


def wire(entry, signed, signer=b"50", recipient=b""):
    envelope = msg((2, b"\x02" + bytes(32)), (3, bytes(12)), (4, bytes(17)))
    sealed = msg((1, b"50")) + envelope
    target = msg((1, b"50"), (2, b"abcdef12"), (3, b"2"))
    session = msg((1, entry["session_id"].encode()), (2, entry["request_id"].encode()),
                  (4, b"1"), (5, b"12345678"), (9, target), (10, 6 if signed else 2),
                  (13, b"40"), (17, 2), (18, sealed), (20, sealed), (21, b"testnet4"))
    if signed:
        signature_envelope = msg((1, recipient)) + envelope if recipient else envelope
        session += msg((15, msg((1, signer), (3, b"2"), (5, signature_envelope))))
    return msg((1, session))


def binding():
    return {"session_id": "00000000-0000-4000-8000-000000000001",
            "request_id": "00000000-0000-4000-8000-000000000002",
            "vault_id": 1, "key_id": 2, "device_id": "50", "fingerprint": "abcdef12"}


def test_connect_progress_is_bound_to_encrypted_emulator_submission():
    entry = binding()
    assert restart.session_status(wire(entry, False), entry, "40", "12345678") is False
    assert restart.session_status(wire(entry, True), entry, "40", "12345678") is True
    assert restart.session_status(wire(entry, True, recipient=b"40"), entry, "40", "12345678") is True
    with pytest.raises(Failed, match="SUBMISSION"):
        restart.session_status(wire(entry, True, recipient=b"41"), entry, "40", "12345678")
    with pytest.raises(Failed, match="SUBMISSION"):
        restart.session_status(wire(entry, True, signer=b"51"), entry, "40", "12345678")
    with pytest.raises(Failed, match="SESSION_BINDING"):
        restart.session_status(wire(entry, True), entry, "41", "12345678")


@pytest.mark.parametrize("payload", [b"\x0a\x04a", b"\x80", b"\x00\x01", b"\x09"])
def test_rejects_truncated_or_unusable_connect_fields(payload):
    with pytest.raises(Failed, match="PROTOBUF"):
        restart.fields(payload)


@pytest.mark.parametrize("early", ["none", "signed_before_exit", "reopened_before_signed"])
def test_restart_requires_observed_closed_window(tmp_path, monkeypatch, early):
    entry = binding()
    txid = "a" * 64
    app = tmp_path / "QA.app"
    binary = app / "Contents/MacOS/coincube"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"signed QA app")
    profile = tmp_path / "profile"
    profile.mkdir(mode=0o700)
    db = profile / "testnet4/data/vault/coincubed.sqlite3"
    db.parent.mkdir(parents=True)
    db.touch()
    cache = profile / "testnet4/connect.json"
    cache.write_text(json.dumps({"accounts": [{"email": "qa@example.invalid", "device_id": 40,
                                               "tokens": {"access_token": "test-token"}}],
                                "active_email": "qa@example.invalid"}))
    cache.chmod(0o600)
    settings = profile / "testnet4/settings.json"
    settings.write_text(json.dumps({"cubes": [{"id": "cube"}]}))
    settings.chmod(0o600)
    scope = json.dumps([restart.GRPC, "cube", "40", txid], separators=(",", ":")).encode()
    reference = profile / "testnet4/mobile-signing-v1" / hashlib.sha256(scope).hexdigest() / entry["session_id"]
    reference.parent.mkdir(parents=True)
    reference.write_text(json.dumps(entry))
    reference.chmod(0o600)
    enrolled = tmp_path / "emulator.json"
    enrolled.write_text(json.dumps({"connect_device_id": "50", "avd": "qa-avd"}))
    enrolled.chmod(0o600)
    args = SimpleNamespace(desktop_app=app, profile=profile, app_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                           txid=txid, qa_account="qa@example.invalid", emulator_binding=enrolled,
                           fingerprint="abcdef12", deadline=5, avd="qa-avd",
                           max_fee_sats=500, receive_index=0, change_index=0)
    states = iter([10, None, None, None, 13] if early == "reopened_before_signed"
                  else [10, None, None, None, None, None, 13])
    submissions = iter([False, early == "signed_before_exit", True])
    calls = []

    def tool(*argv, **_):
        if argv[0] == "/usr/bin/open":
            calls.append("restart")
            reference.unlink()

    monkeypatch.setattr(restart, "command", tool)
    monkeypatch.setattr(restart, "emulator", lambda *_: None)
    monkeypatch.setattr(restart, "processes", lambda *_: next(states))
    monkeypatch.setattr(restart, "lookup", lambda *_: b"response")
    monkeypatch.setattr(restart, "session_status", lambda *_: next(submissions))
    monkeypatch.setattr(restart, "proposal", lambda *_: (b"signed" if calls else b"unsigned", "descriptor"))
    monkeypatch.setattr(restart, "review_proposal", lambda *_: object())
    monkeypatch.setattr(restart, "signature_maps", lambda psbt: ([], {b"key": b"sig"} if psbt == b"signed" else {}))
    monkeypatch.setattr(restart, "verify_signature", lambda *_: 348)

    journal = Journal(tmp_path / "run", {"fixture": "offline"})
    try:
        if early != "none":
            code = "EARLY_RESTART" if early == "reopened_before_signed" else "DESKTOP_CLOSED_UNSIGNED"
            with pytest.raises(Failed, match=code):
                restart.run(args, journal)
            assert calls == []
        else:
            result = restart.run(args, journal)
            assert result["signatures"] == result["required_signatures"] == 1
            assert result["broadcast"] is False
            assert journal.data["artifacts"]["submitted_while_closed"] == {"desktop_running": False, "submissions": 1}
            assert calls == ["restart"]
    finally:
        journal.close()


def test_physical_serial_rejected_before_any_adb_command(monkeypatch):
    def unexpected(*_):
        pytest.fail("Physical device must not receive ADB commands")

    monkeypatch.setattr(restart, "android_command", unexpected)
    with pytest.raises(Failed, match="EMULATOR"):
        restart.emulator(SimpleNamespace(qa_account="qa", fingerprint="12345678"),
                         {"version": 1, "qa_account": "qa", "signer_fingerprint": "12345678",
                          "serial": "PIXEL", "avd": "qa-avd", "android_id": "a" * 16, "connect_device_id": "50"})


def test_process_lookup_normalizes_mac_temporary_path_aliases(monkeypatch):
    app = Path("/private/var/folders/QA/Desktop QA.app/Contents/MacOS/coincube")
    profile = Path("/private/var/folders/QA/profile")
    argv = f" 345  {app} --datadir /var/folders/QA/profile --testnet4\n"
    monkeypatch.setattr(restart, "command", lambda *_: argv.encode())
    assert restart.processes(app, profile) == 345
    with pytest.raises(Failed, match="different profile"):
        restart.processes(app, profile.parent / "other")


def test_emulator_rejects_a_recreated_android_instance(monkeypatch):
    replies = iter((b"qa-avd\r\nOK\r\n", b"package:/data/app/base.apk\n", b"b" * 16 + b"\n"))

    def adb(*argv):
        assert argv[:3] == ("/sdk/adb", "-s", "emulator-5554")
        return next(replies)

    monkeypatch.setattr(restart, "android_command", adb)
    with pytest.raises(Failed, match="EMULATOR_INSTANCE"):
        restart.emulator(SimpleNamespace(qa_account="qa", fingerprint="12345678", adb=Path("/sdk/adb")),
                         {"version": 1, "qa_account": "qa", "signer_fingerprint": "12345678",
                          "serial": "emulator-5554", "avd": "qa-avd", "android_id": "a" * 16,
                          "connect_device_id": "50"})


def test_recovery_changes_only_the_expected_partial_signature(monkeypatch):
    pubkey = b"pubkey"
    before = [{b"\0": b"transaction"}, {b"\5": b"witness_script"}, {}]
    after = [before[0], {**before[1], b"\2" + pubkey: b"valid\1"}, before[2]]
    monkeypatch.setattr(restart, "canonical_maps", lambda arg: arg)
    monkeypatch.setattr(restart, "canonical_der", lambda _: None)
    monkeypatch.setattr(restart, "openssl_verify",
                        lambda key, signature, sighash: (key, signature, sighash) == (pubkey, b"valid", b"digest"))
    assert restart.verify_signature(before, after, (pubkey, b"digest", 348)) == 348
    with pytest.raises(Failed, match="PSBT_CHANGED"):
        restart.verify_signature(before, [after[0], {**after[1], b"\5": b"changed"}, after[2]],
                                 (pubkey, b"digest", 348))
    with pytest.raises(Failed, match="SIGNATURE"):
        restart.verify_signature(before, after, (pubkey, b"unexpected", 348))
