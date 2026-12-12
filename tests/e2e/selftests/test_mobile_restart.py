import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import struct
import threading
from types import SimpleNamespace

import pytest

from harness import mobile_restart as restart
from harness.state import Blocked, Failed, Journal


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
    bad_recipient = wire(entry, True, recipient=b"41")
    with pytest.raises(Failed, match="SUBMISSION"):
        restart.session_status(bad_recipient, entry, "40", "12345678")
    bad_signer = wire(entry, True, signer=b"51")
    with pytest.raises(Failed, match="SUBMISSION"):
        restart.session_status(bad_signer, entry, "40", "12345678")
    wrong_creator = wire(entry, True)
    with pytest.raises(Failed, match="SESSION_BINDING"):
        restart.session_status(wrong_creator, entry, "41", "12345678")


@pytest.mark.parametrize("payload", [b"\x0a\x04a", b"\x80", b"\x00\x01", b"\x09"])
def test_rejects_truncated_or_unusable_connect_fields(payload):
    with pytest.raises(Failed, match="PROTOBUF"):
        restart.fields(payload)


def _restart_fixture(tmp_path, *, parent_lock=False):
    entry = binding()
    txid = "a" * 64
    app = tmp_path / "QA.app"
    binary = app / "Contents/MacOS/coincube"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"signed QA app")
    profile = tmp_path / "profile"
    profile.mkdir(mode=0o700)
    lock_file = (tmp_path if parent_lock else profile) / restart.BOOTSTRAP_LOCK
    lock_file.write_bytes(b"")
    lock_file.chmod(0o600)
    db = profile / "testnet4/data/vault/coincubed.sqlite3"
    db.parent.mkdir(parents=True)
    db.touch()
    cache = profile / "testnet4/connect.json"
    cache.write_text(json.dumps({"accounts": [{"email": "qa@example.invalid", "device_id": 40,
                                               "tokens": {"access_token": "test-token"}}],
                                "active_email": "qa@example.invalid"}))
    cache.chmod(0o600)
    settings = profile / "testnet4/settings.json"
    settings.write_text(json.dumps({"cubes": [{"id": "cube", "name": "Sandbox Cube", "network": "testnet4"}]}))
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
                           fingerprint="abcdef12", deadline=5, avd="qa-avd", desktop_driver=None,
                           max_fee_sats=500, receive_index=0, change_index=0)
    return args, reference, lock_file


def _is_locked(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


@pytest.mark.parametrize("early", ["none", "signed_before_exit", "reopened_before_signed"])
@pytest.mark.parametrize("automated", [False, True])
def test_restart_requires_observed_closed_window(tmp_path, monkeypatch, early, automated):
    args, reference, lock_file = _restart_fixture(tmp_path)
    phase = {"pid": 10, "entered_wait": False}
    submissions = iter([False, early == "signed_before_exit", True])
    calls = []
    driver = tmp_path / "driver"
    args.desktop_driver = driver if automated else None
    args.desktop_driver_sha256 = "b" * 64

    def signed():
        return ("reopen" if automated else "restart") in calls

    def complete_readback():
        reference.unlink()

    def drive(binary, operation, pid, executable, profile, cube, draft, seconds, *, expected, pin, timeout):
        assert not _is_locked(lock_file)
        assert calls == ["restart"]
        assert (binary, operation, pid, executable, profile, cube, draft) == (
            driver, "reopen", "13", str(args.desktop_app / "Contents/MacOS/coincube"),
            str(args.profile), "Sandbox Cube", args.txid[:8]
        )
        reopen_seconds = int(seconds)
        assert 0 < reopen_seconds <= args.deadline
        assert timeout == reopen_seconds + 2
        assert expected == b"DRAFT_OPEN"
        assert pin == b"0123\n"
        calls.append(operation)
        complete_readback()

    def tool(*argv, **_):
        if argv[0] == "/usr/bin/open":
            calls.append("restart")
            phase["pid"] = 13
            if not automated:
                complete_readback()

    def fake_processes(*_):
        if phase["pid"] == 10 and phase["entered_wait"]:
            phase["pid"] = None
        return phase["pid"]

    def fake_session_status(*_):
        result = next(submissions)
        if not phase["entered_wait"]:
            phase["entered_wait"] = True
        elif early == "reopened_before_signed" and result:
            phase["pid"] = 13
        return result

    monkeypatch.setattr(restart, "CLOSED_POLL_SECONDS", 0.01)
    monkeypatch.setattr(restart, "command", tool)
    monkeypatch.setattr(restart, "emulator", lambda *_: None)
    monkeypatch.setattr(restart, "desktop_driver", lambda *_: driver)
    monkeypatch.setattr(restart, "desktop_pin", lambda _: b"0123\n")
    monkeypatch.setattr(restart, "drive_desktop", drive)
    monkeypatch.setattr(restart, "processes", fake_processes)
    monkeypatch.setattr(restart, "lookup", lambda *_: b"response")
    monkeypatch.setattr(restart, "session_status", fake_session_status)
    monkeypatch.setattr(restart, "proposal", lambda *_, **__: (b"signed" if signed() else b"unsigned", "descriptor"))
    monkeypatch.setattr(restart, "review_proposal", lambda *_: object())
    monkeypatch.setattr(restart, "signature_maps", lambda psbt: ([], {b"key": b"sig"} if psbt == b"signed" else {}))
    monkeypatch.setattr(restart, "verify_signature", lambda *_: 348)

    journal = Journal(tmp_path / "run", {"fixture": "offline"})
    try:
        if early != "none":
            code = "EARLY_RESTART" if early == "reopened_before_signed" else "DESKTOP_CLOSED_UNSIGNED"
            with pytest.raises(Failed, match=code):
                restart.run(args, journal)
            assert "submitted_while_closed" not in journal.data["artifacts"]
            assert calls == []
        else:
            result = restart.run(args, journal)
            assert result["signatures"] == result["required_signatures"] == 1
            assert result["broadcast"] is False
            assert journal.data["artifacts"]["submitted_while_closed"] == {"desktop_running": False, "submissions": 1}
            assert calls == (["restart", "reopen"] if automated else ["restart"])
            if automated:
                assert journal.data["artifacts"]["desktop_draft_open"] == {"pid": 13, "txid": args.txid}
        assert not _is_locked(lock_file)
    finally:
        journal.close()


@pytest.mark.parametrize("parent_lock", [False, True])
def test_closed_window_holds_bootstrap_lock_until_restart(tmp_path, monkeypatch, parent_lock):
    args, reference, lock_file = _restart_fixture(tmp_path, parent_lock=parent_lock)
    phase = {"pid": 10, "entered_wait": False}
    submissions = iter([False, False, True])
    observations = {}
    calls = []

    def tool(*argv, **_):
        if argv[0] == "/usr/bin/open":
            observations["at_restart"] = _is_locked(lock_file)
            calls.append("restart")
            phase["pid"] = 13
            reference.unlink()

    def fake_processes(*_):
        if phase["pid"] == 10 and phase["entered_wait"]:
            phase["pid"] = None
        return phase["pid"]

    def fake_session_status(*_):
        result = next(submissions)
        if not phase["entered_wait"]:
            observations["before_exit"] = _is_locked(lock_file)
            phase["entered_wait"] = True
        elif not result:
            observations["during_closed_unsigned"] = _is_locked(lock_file)
        else:
            observations["during_submitted"] = _is_locked(lock_file)
        return result

    def fake_emulator(*_):
        if phase["entered_wait"]:
            observations["during_emulator"] = _is_locked(lock_file)

    monkeypatch.setattr(restart, "CLOSED_POLL_SECONDS", 0.01)
    monkeypatch.setattr(restart, "command", tool)
    monkeypatch.setattr(restart, "emulator", fake_emulator)
    monkeypatch.setattr(restart, "processes", fake_processes)
    monkeypatch.setattr(restart, "lookup", lambda *_: b"response")
    monkeypatch.setattr(restart, "session_status", fake_session_status)
    monkeypatch.setattr(restart, "proposal", lambda *_: (b"signed" if calls else b"unsigned", "descriptor"))
    monkeypatch.setattr(restart, "review_proposal", lambda *_: object())
    monkeypatch.setattr(restart, "signature_maps", lambda psbt: ([], {b"key": b"sig"} if psbt == b"signed" else {}))
    monkeypatch.setattr(restart, "verify_signature", lambda *_: 348)

    journal = Journal(tmp_path / "run", {"fixture": "offline"})
    try:
        restart.run(args, journal)
    finally:
        journal.close()

    assert observations == {
        "before_exit": False,
        "during_closed_unsigned": True,
        "during_submitted": True,
        "during_emulator": True,
        "at_restart": False,
    }
    assert not _is_locked(lock_file)


@pytest.mark.parametrize("stage", ["submitted", "emulator"])
def test_closed_window_catches_transient_desktop_start_and_exit(tmp_path, monkeypatch, stage):
    args, reference, lock_file = _restart_fixture(tmp_path)
    phase = {"pid": 10, "entered_wait": False}
    submissions = iter([False, False, True])
    seen_running = threading.Event()
    injected = threading.Event()
    calls = []

    def tool(*argv, **_):
        if argv[0] == "/usr/bin/open":
            calls.append("restart")
            reference.unlink()

    def fake_processes(*_):
        if phase["pid"] == 10 and phase["entered_wait"]:
            phase["pid"] = None
        current = phase["pid"]
        if injected.is_set() and current == 13:
            seen_running.set()
        return current

    def pulse_desktop():
        phase["pid"] = 13
        injected.set()
        assert seen_running.wait(timeout=2), "continuous watcher did not observe transient Desktop launch"
        phase["pid"] = None

    def fake_session_status(*_):
        result = next(submissions)
        if not phase["entered_wait"]:
            phase["entered_wait"] = True
        elif stage == "submitted" and result:
            pulse_desktop()
        return result

    def fake_emulator(*_):
        if stage == "emulator" and phase["entered_wait"]:
            pulse_desktop()

    monkeypatch.setattr(restart, "CLOSED_POLL_SECONDS", 0.005)
    monkeypatch.setattr(restart, "command", tool)
    monkeypatch.setattr(restart, "emulator", fake_emulator)
    monkeypatch.setattr(restart, "processes", fake_processes)
    monkeypatch.setattr(restart, "lookup", lambda *_: b"response")
    monkeypatch.setattr(restart, "session_status", fake_session_status)
    monkeypatch.setattr(restart, "proposal", lambda *_: (b"unsigned", "descriptor"))
    monkeypatch.setattr(restart, "review_proposal", lambda *_: object())
    monkeypatch.setattr(restart, "signature_maps", lambda _psbt: ([], {}))

    journal = Journal(tmp_path / "run", {"fixture": "offline"})
    try:
        expected = "EARLY_RESTART" if stage == "submitted" else "DRAFT_BEFORE_RESTART"
        with pytest.raises(Failed, match=expected):
            restart.run(args, journal)
        assert "submitted_while_closed" not in journal.data["artifacts"]
        assert calls == []
        assert not _is_locked(lock_file)
    finally:
        journal.close()


@pytest.mark.parametrize("tamper", ["missing", "symlink", "mode", "busy", "replaced", "parent_appeared"])
def test_closed_window_rejects_unsafe_or_mutated_bootstrap_lock(tmp_path, monkeypatch, tamper):
    args, _, lock_file = _restart_fixture(tmp_path)
    held_fd = None
    if tamper == "missing":
        lock_file.unlink()
    elif tamper == "symlink":
        target = tmp_path / "real.lock"
        target.write_bytes(b"")
        target.chmod(0o600)
        lock_file.unlink()
        lock_file.symlink_to(target)
    elif tamper == "mode":
        lock_file.chmod(0o644)
    elif tamper == "busy":
        held_fd = os.open(lock_file, os.O_RDONLY)
        fcntl.flock(held_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    monkeypatch.setattr(restart, "CLOSED_POLL_SECONDS", 0.01)
    monkeypatch.setattr(restart, "processes", lambda *_: None)

    try:
        if tamper in ("missing", "symlink", "mode", "busy"):
            expected = "DESKTOP_CLOSED_UNSIGNED" if tamper == "busy" else "BOOTSTRAP_LOCK"
            with pytest.raises(Failed, match=expected):
                with restart.closed_window(args.desktop_app / "Contents/MacOS/coincube", args.profile):
                    pass
        else:
            with restart.closed_window(args.desktop_app / "Contents/MacOS/coincube", args.profile) as closed:
                if tamper == "replaced":
                    lock_file.unlink()
                    lock_file.write_bytes(b"")
                    lock_file.chmod(0o600)
                else:
                    parent_lock = args.profile.parent / restart.BOOTSTRAP_LOCK
                    parent_lock.write_bytes(b"")
                    parent_lock.chmod(0o600)
                with pytest.raises(Failed, match="BOOTSTRAP_LOCK"):
                    closed.check("EARLY_RESTART")
    finally:
        if held_fd is not None:
            fcntl.flock(held_fd, fcntl.LOCK_UN)
            os.close(held_fd)


@pytest.mark.parametrize("multipath,input_branch,input_index,declared_prefix", [
    ("<0;1>", 0, 3, [0]),
    ("<0;1>", 1, 4, [1]),
    ("<2;3>", 0, 0, [2]),
    ("<2;3>", 1, 2, [3]),
    ("<1;0>", 0, 0, [1]),
    ("<1;0>", 1, 5, [0]),
    ("7/<2;3>", 0, 1, [7, 2]),
    ("7/<2;3>", 1, 2, [7, 3]),
])
def test_review_proposal_matches_declared_descriptor_paths(multipath, input_branch, input_index, declared_prefix):
    Descriptor, PSBT, Tx, TxOut, _, bip143, _ = restart.references()
    from bip32 import BIP32, HARDENED_INDEX
    from bip380.utils.hashes import hash160
    from test_framework.serializations import COutPoint, CTxIn, PSBTMap

    primary_master = BIP32.from_seed(bytes([1] * 32), network="test")
    recovery_master = BIP32.from_seed(bytes([2] * 32), network="test")
    origin_path = [48 + HARDENED_INDEX, 1 + HARDENED_INDEX, 0 + HARDENED_INDEX, 2 + HARDENED_INDEX]
    primary_fp = hash160(primary_master.pubkey)[:4].hex()
    recovery_fp = hash160(recovery_master.pubkey)[:4].hex()
    primary_xpub = primary_master.get_xpub_from_path(origin_path)
    recovery_xpub = recovery_master.get_xpub_from_path(origin_path)
    descriptor = (
        f"wsh(or_d(pk([{primary_fp}/48'/1'/0'/2']{primary_xpub}/{multipath}/*),"
        f"and_v(v:pkh([{recovery_fp}/48'/1'/0'/2']{recovery_xpub}/{multipath}/*),older(10))))"
    )
    wallet = Descriptor.from_str(descriptor)
    singlepaths = wallet.singlepath_descriptors()
    source = singlepaths[input_branch].copy()
    source.derive(input_index)
    receive = singlepaths[0].copy()
    receive.derive(2)
    change = singlepaths[1].copy()
    change.derive(3)

    parent = Tx()
    parent.vin = [CTxIn(COutPoint(1, 0))]
    parent.vout = [TxOut(50_000, bytes(source.script_pubkey))]
    tx = Tx()
    tx.vin = [CTxIn(COutPoint(int(parent.txid().hex(), 16), 0))]
    tx.vout = [TxOut(30_000, bytes(receive.script_pubkey)), TxOut(19_652, bytes(change.script_pubkey))]
    suffix = declared_prefix + [input_index]
    pubkey = primary_master.get_pubkey_from_path(origin_path + suffix)
    origin_bytes = bytes.fromhex(primary_fp) + struct.pack("<" + "I" * (len(origin_path) + len(suffix)),
                                                           *(origin_path + suffix))
    psbt = PSBT(
        g=PSBTMap({0: tx.serialize()}),
        i=[PSBTMap({0: parent.serialize(), 1: parent.vout[0].serialize(), 5: bytes(source.script_sighash),
                    6: {pubkey: origin_bytes}})],
        o=[PSBTMap(), PSBTMap()],
    )
    psbt.tx = tx
    args = SimpleNamespace(txid=tx.txid().hex(), fingerprint=primary_fp,
                           receive_index=2, change_index=3, max_fee_sats=500)
    matched_pubkey, sighash, fee = restart.review_proposal(psbt.serialize(), descriptor, args)
    assert matched_pubkey == pubkey
    assert sighash == bip143(bytes(source.script_sighash), psbt, 0)
    assert fee == 348

    # Reject an origin claiming an undeclared branch path even if key derivation succeeds.
    wrong_branch_suffix = [99, input_index]
    wrong_pubkey = primary_master.get_pubkey_from_path(origin_path + wrong_branch_suffix)
    wrong_origin = bytes.fromhex(primary_fp) + struct.pack(
        "<" + "I" * (len(origin_path) + len(wrong_branch_suffix)),
        *(origin_path + wrong_branch_suffix),
    )
    bad_psbt = PSBT(
        g=PSBTMap({0: tx.serialize()}),
        i=[PSBTMap({0: parent.serialize(), 1: parent.vout[0].serialize(), 5: bytes(source.script_sighash),
                    6: {wrong_pubkey: wrong_origin}})],
        o=[PSBTMap(), PSBTMap()],
    )
    serialized = bad_psbt.serialize()
    with pytest.raises(Failed, match="DESCRIPTOR_SIGNER"):
        restart.review_proposal(serialized, descriptor, args)


def test_physical_serial_rejected_before_any_adb_command(monkeypatch):
    def unexpected(*_):
        pytest.fail("Physical device must not receive ADB commands")

    monkeypatch.setattr(restart, "android_command", unexpected)
    args = SimpleNamespace(qa_account="qa", fingerprint="12345678")
    emulator_binding = {
        "version": 1, "qa_account": "qa", "signer_fingerprint": "12345678",
        "serial": "PIXEL", "avd": "qa-avd",
        "android_id": "a" * 16, "connect_device_id": "50",
    }
    with pytest.raises(Failed, match="EMULATOR"):
        restart.emulator(args, emulator_binding)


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
    args = SimpleNamespace(qa_account="qa", fingerprint="12345678", adb=Path("/sdk/adb"))
    emulator_binding = {
        "version": 1, "qa_account": "qa", "signer_fingerprint": "12345678",
        "serial": "emulator-5554", "avd": "qa-avd",
        "android_id": "a" * 16, "connect_device_id": "50",
    }
    with pytest.raises(Failed, match="EMULATOR_INSTANCE"):
        restart.emulator(args, emulator_binding)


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


@pytest.mark.parametrize("reply", [b"12345\n", b"12x4\n", b""])
def test_qa_pin_rejects_invalid_keychain_items(monkeypatch, reply):
    monkeypatch.setattr(restart, "command", lambda *_: reply)
    with pytest.raises(Failed, match="DESKTOP_PIN_FORMAT"):
        restart.desktop_pin("bound-item")


def test_desktop_helper_failure_never_reports_child_output(monkeypatch):
    def child(argv, **kwargs):
        assert kwargs["input"] == b"0123\n"
        assert b"0123" not in repr(argv).encode()
        return subprocess.CompletedProcess(argv, 2, b"0123\n", b"unredacted child logs")

    monkeypatch.setattr(restart.subprocess, "run", child)
    with pytest.raises(Blocked, match="The Desktop QA helper failed"):
        restart.drive_desktop(Path("/qa/driver"), "reopen", expected=b"DRAFT_OPEN", pin=b"0123\n")


def test_desktop_helper_pin_error_maps_to_pin_message(monkeypatch):
    def child(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 2, b"DESKTOP_PIN\n", b"unredacted child logs")

    monkeypatch.setattr(restart.subprocess, "run", child)
    with pytest.raises(Blocked, match="valid four-digit Cube PIN") as exc_info:
        restart.drive_desktop(Path("/qa/driver"), "reopen", expected=b"DRAFT_OPEN", pin=b"0123\n")
    assert "unredacted" not in str(exc_info.value)


@pytest.mark.parametrize("name,expected", [
    ("Sandbox Cube", True),
    ("a" * 8, True),
    ("W" * 40, True),
    ("QA-Testnet4_01.cube", True),
    ("Mobile Restart Sandbox Cube 2026", True),
    ("Short", False),
    ("a" * 41, False),
    ("a" * 80, False),
    ("        ", False),
    (" Sandbox Cube", False),
    ("Sandbox Cube ", False),
    ("Sandbox  Cube", False),
    ("Sandbox\nCube", False),
    (None, False),
])
def test_desktop_cube_name_rule(name, expected):
    assert restart.valid_desktop_cube_name(name) is expected


@pytest.mark.parametrize("bad_name", ["a" * 41, "        ", " Sandbox Cube", "Sandbox  Cube"])
def test_automated_restart_rejects_invalid_cube_name(tmp_path, monkeypatch, bad_name):
    args, _, _ = _restart_fixture(tmp_path)
    args.desktop_driver = tmp_path / "driver.app"
    args.desktop_driver_sha256 = "b" * 64
    settings = args.profile / "testnet4/settings.json"
    settings.write_text(json.dumps({"cubes": [{"id": "cube", "name": bad_name, "network": "testnet4"}]}))
    settings.chmod(0o600)

    monkeypatch.setattr(restart, "command", lambda *_, **__: b"")
    monkeypatch.setattr(restart, "emulator", lambda *_: None)
    monkeypatch.setattr(restart, "processes", lambda *_: 10)
    monkeypatch.setattr(restart, "proposal", lambda *_, **__: (b"unsigned", "descriptor"))
    monkeypatch.setattr(restart, "review_proposal", lambda *_: object())
    monkeypatch.setattr(restart, "signature_maps", lambda _psbt: ([], {}))

    journal = Journal(tmp_path / "run", {"fixture": "offline"})
    try:
        with pytest.raises(Failed, match="DESKTOP_CUBE_NAME"):
            restart.run(args, journal)
    finally:
        journal.close()
