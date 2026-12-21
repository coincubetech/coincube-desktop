"""Live ordinary Testnet4 restart acceptance for an emulator-owned signer."""
import argparse
from contextlib import closing, contextmanager
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

from .android_usb import _run as android_command
from .clients import GRPC
from .gui_verify import canonical_der, canonical_maps, decode_export, openssl_verify, references
from .state import Blocked, Failed, Journal, private_read

CHAIN = "testnet4"
PACKAGE = "io.coincube.keychainApp"
BOOTSTRAP_LOCK = ".coincube-bootstrap.lock"
CLOSED_POLL_SECONDS = 0.1
PIN_SERVICE = "io.coincube.qa.strict-restart.desktop-pin"
DESKTOP_CUBE_NAME_RE = re.compile(r"[A-Za-z0-9._-]+(?: [A-Za-z0-9._-]+)*")


def valid_desktop_cube_name(cube_name):
    return (isinstance(cube_name, str) and 8 <= len(cube_name) <= 40
            and DESKTOP_CUBE_NAME_RE.fullmatch(cube_name) is not None)


def require(condition, code):
    if not condition:
        raise Failed("RESTART_" + code, "Mobile signature restart check failed: " + code)


def command(*args, stdin=None):
    try:
        return subprocess.run(args, input=stdin, capture_output=True, check=True, timeout=18).stdout
    except (OSError, subprocess.SubprocessError):
        raise Blocked("RESTART_TOOL", "A required local or Connect observation failed.") from None


def wait_for(deadline, check, reason):
    while time.monotonic() < deadline:
        result = check()
        if result is not None:
            return result
        time.sleep(min(1, max(0, deadline - time.monotonic())))
    raise Blocked("RESTART_TIMEOUT", reason)


def unique(paths, code):
    paths = list(paths)
    require(len(paths) == 1, code)
    path = paths[0]
    require(path.is_file() and path.resolve() == path and path.stat().st_uid == os.getuid(), code)
    return path


def fields(data):
    """Read scalar and length-delimited values from the deployed SessionService."""
    stream = io.BytesIO(data)

    def varint():
        value = 0
        for shift in range(0, 70, 7):
            octet = stream.read(1)
            require(bool(octet) and (shift < 63 or octet[0] <= 1), "PROTOBUF")
            value |= (octet[0] & 127) << shift
            if octet[0] < 128:
                return value
        raise Failed("RESTART_PROTOBUF", "Invalid Connect varint.")

    result = {}
    while stream.tell() < len(data):
        tag, wire = divmod(varint(), 8)
        require(tag > 0 and wire in (0, 2), "PROTOBUF")
        if wire == 2:
            size = varint()
            require(size <= len(data) - stream.tell(), "PROTOBUF")
            value = stream.read(size)
        else:
            value = varint()
        result.setdefault(tag, []).append(value)
    return result


def envelope(raw, *recipients):
    value = fields(raw)
    return (len(value.get(1, [b""])) == 1 and value.get(1, [b""])[0] in recipients
            and len(value.get(2, [])) == 1
            and len(value[2][0]) == 33 and len(value.get(3, [])) == 1
            and len(value[3][0]) == 12 and len(value.get(4, [])) == 1
            and len(value[4][0]) > 16)


def session_status(raw, entry, creator, descriptor_id):
    response = fields(raw)
    require(len(response.get(1, [])) == 1, "SESSION")
    session = fields(response[1][0])
    for tag, value in ((1, entry["session_id"]), (2, entry["request_id"]),
                       (4, str(entry["vault_id"])), (5, descriptor_id), (13, creator), (21, CHAIN)):
        require(session.get(tag) == [value.encode()], "SESSION_BINDING")
    require(session.get(17) == [2] and not ({6, 7, 16} & session.keys()), "ENCRYPTION")
    device = entry["device_id"].encode()
    key_id = str(entry["key_id"]).encode()
    require(len(session.get(9, [])) == 1, "SIGNER")
    target = fields(session[9][0])
    if 8 in session:
        require(len(session[8]) == 1, "POLICY")
        policy = fields(session[8][0])
        require(policy.get(1) == [1] and policy.get(2) == [key_id], "POLICY")
    require(target.get(1) == [device] and target.get(2) == [entry["fingerprint"].encode()]
            and target.get(3) == [key_id], "SIGNER")
    for tag in (18, 20):
        require(len(session.get(tag, [])) == 1 and envelope(session[tag][0], device), "ENCRYPTION")
    submissions = session.get(15, [])
    if not submissions:
        require(session.get(10) in ([1], [2], [3], [4]), "UNSIGNED_SESSION")
        return False
    require(session.get(10) == [6] and len(submissions) == 1, "COMPLETED_SESSION")
    signature = fields(submissions[0])
    require(signature.get(1) == [device] and signature.get(3) == [key_id] and 2 not in signature
            and len(signature.get(5, [])) == 1 and envelope(signature[5][0], b"", creator.encode()), "SUBMISSION")
    return True


def lookup(token, creator, session_id):
    payload = b"\x0a\x24" + session_id.encode()
    with tempfile.NamedTemporaryFile() as frame:
        frame.write(struct.pack(">BI", 0, len(payload)) + payload)
        frame.flush()
        raw = command("/usr/bin/curl", "-qfsS", "--http2", "--max-time", "15",
                      "--noproxy", "*", "--proto", "=https", "--config", "-",
                      "--max-filesize", "4000000", "-H", "content-type: application/grpc",
                      "-H", "te: trailers", "--data-binary", "@" + frame.name,
                      GRPC + "/connect.v1.SessionService/GetSigningSession",
                      stdin=f'header = "authorization: Bearer {token}"\nheader = "x-device-id: {creator}"\n'.encode())
    require(len(raw) > 5 and struct.unpack(">BI", raw[:5]) == (0, len(raw) - 5), "GRPC")
    return raw[5:]


def emulator(args, binding):
    require(binding.get("version") == 1 and binding.get("qa_account") == args.qa_account
            and binding.get("signer_fingerprint") == args.fingerprint, "EMULATOR_BINDING")
    serial, avd, android_id, connect_id = (binding[key] for key in
                                           ("serial", "avd", "android_id", "connect_device_id"))
    require(re.fullmatch(r"emulator-[0-9]+", serial) and args.adb.is_absolute()
            and re.fullmatch(r"[A-Za-z0-9_.-]+", avd) and re.fullmatch(r"[0-9a-f]{16}", android_id)
            and re.fullmatch(r"[0-9]+", connect_id), "EMULATOR")
    adb = (str(args.adb), "-s", serial)
    require(android_command(*adb, "emu", "avd", "name").splitlines() == [avd.encode(), b"OK"], "AVD")
    installed = android_command(*adb, "shell", "pm", "path", PACKAGE)
    require(installed.startswith(b"package:"), "MOBILE_PACKAGE")
    identifier = android_command(*adb, "shell", "settings", "get", "secure", "android_id").strip()
    require(identifier == android_id.encode(), "EMULATOR_INSTANCE")


def processes(executable, profile):
    expected = f"{executable} --datadir {profile} --testnet4"
    found = []
    for line in command("/bin/ps", "-axww", "-o", "pid=", "-o", "command=").decode().splitlines():
        pid, _, argv = line.strip().partition(" ")
        argv = re.sub(r"(?<!/private)/var/folders/", "/private/var/folders/", argv.lstrip())
        if argv == expected:
            found.append(int(pid))
        elif argv == str(executable) or argv.startswith(str(executable) + " "):
            raise Failed("RESTART_PROFILE", "The signed test app is already using a different profile.")
    require(len(found) <= 1, "PROCESS")
    return found[0] if found else None


def _lstat_or_none(path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _open_bootstrap_lock(profile):
    """Acquire Desktop's startup bootstrap flock (coincube-gui/src/dir.rs) read-only."""
    parent_lock = profile.parent / BOOTSTRAP_LOCK
    try:
        using_parent = _lstat_or_none(parent_lock) is not None
    except OSError:
        raise Failed("RESTART_BOOTSTRAP_LOCK", "Mobile signature restart check failed: BOOTSTRAP_LOCK") from None
    lock_path = parent_lock if using_parent else profile / BOOTSTRAP_LOCK
    try:
        fd = os.open(lock_path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise Failed("RESTART_BOOTSTRAP_LOCK", "Mobile signature restart check failed: BOOTSTRAP_LOCK") from None
    try:
        try:
            endpoint = os.lstat(lock_path)
            opened = os.fstat(fd)
        except OSError:
            raise Failed("RESTART_BOOTSTRAP_LOCK", "Mobile signature restart check failed: BOOTSTRAP_LOCK") from None
        require(stat.S_ISREG(endpoint.st_mode) and stat.S_ISREG(opened.st_mode)
                and (endpoint.st_dev, endpoint.st_ino) == (opened.st_dev, opened.st_ino)
                and endpoint.st_uid == os.getuid() and not (endpoint.st_mode & 0o077), "BOOTSTRAP_LOCK")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failed("RESTART_DESKTOP_CLOSED_UNSIGNED",
                         "Mobile signature restart check failed: DESKTOP_CLOSED_UNSIGNED") from None
        except OSError:
            raise Failed("RESTART_BOOTSTRAP_LOCK", "Mobile signature restart check failed: BOOTSTRAP_LOCK") from None
        return fd, lock_path, (opened.st_dev, opened.st_ino), parent_lock, using_parent
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def closed_window(executable, profile, poll_interval=CLOSED_POLL_SECONDS):
    """Hold Desktop's bootstrap lock and continuously watch processes while closed."""
    fd, lock_path, identity, parent_lock, using_parent = _open_bootstrap_lock(profile)
    stop = threading.Event()
    guard_lock = threading.Lock()
    state = {"saw_desktop": False, "error": None}

    def check_lock_intact():
        try:
            endpoint = _lstat_or_none(lock_path)
            parent_appeared = not using_parent and _lstat_or_none(parent_lock) is not None
        except OSError:
            raise Failed("RESTART_BOOTSTRAP_LOCK", "Mobile signature restart check failed: BOOTSTRAP_LOCK") from None
        require(endpoint is not None and stat.S_ISREG(endpoint.st_mode)
                and (endpoint.st_dev, endpoint.st_ino) == identity
                and endpoint.st_uid == os.getuid() and not (endpoint.st_mode & 0o077)
                and not parent_appeared, "BOOTSTRAP_LOCK")

    def sample(code=None, require_watcher=False):
        with guard_lock:
            if state["error"] is not None:
                if code is not None:
                    raise state["error"]
                return
            if state["saw_desktop"]:
                if code is not None:
                    raise Failed("RESTART_" + code, "Mobile signature restart check failed: " + code)
                return
            if require_watcher:
                require(watcher.is_alive(), code)
            try:
                check_lock_intact()
                pid = processes(executable, profile)
            except BaseException as error:
                state["error"] = error
                stop.set()
                if code is not None:
                    raise
                return
            if pid is not None:
                state["saw_desktop"] = True
                stop.set()
                if code is not None:
                    raise Failed("RESTART_" + code, "Mobile signature restart check failed: " + code)

    def watch():
        while not stop.wait(poll_interval):
            sample()

    class Guard:
        def check(self, code):
            sample(code, require_watcher=True)

    watcher = threading.Thread(target=watch, name="mobile-restart-closed-watch", daemon=True)
    try:
        sample("DESKTOP_CLOSED_UNSIGNED")
        watcher.start()
        yield Guard()
    finally:
        stop.set()
        if watcher.is_alive():
            watcher.join(timeout=2)
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def proposal(db, txid, *, unique_prefix=False):
    try:
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=2)) as connection:
            require(connection.execute("SELECT chain FROM tip").fetchall() == [(CHAIN,)], "CHAIN")
            row = connection.execute("SELECT psbt,broadcast_txid FROM spend_transactions WHERE txid=?",
                                     (bytes.fromhex(txid)[::-1],)).fetchone()
            if unique_prefix:
                matching = connection.execute(
                    "SELECT count(*) FROM spend_transactions WHERE substr(txid, -4) = ?",
                    (bytes.fromhex(txid[:8])[::-1],),
                ).fetchone()[0]
                require(matching == 1, "DRAFT_PREFIX")
            descriptors = connection.execute("SELECT main_descriptor FROM wallets").fetchall()
            require(row is not None and row[1] is None and len(descriptors) == 1, "SAVED_DRAFT")
            return decode_export(row[0].encode() if isinstance(row[0], str) else row[0]), descriptors[0][0]
    except sqlite3.Error:
        raise Blocked("RESTART_DATABASE", "Desktop’s Testnet4 proposal store could not be read.") from None


def signature_maps(raw):
    maps = canonical_maps(raw)
    require(len(maps) in (3, 4) and not any(k[0] in (7, 8, 0x13, 0x14, 0xfc) for k in maps[1]), "PSBT_SHAPE")
    return maps, {key: value for key, value in maps[1].items() if key[0] == 2}


def require_single_primary(wallet, fingerprint):
    from bip380.miniscript.fragments import Multi, OrD, Pk, WrapC

    script = wallet.witness_script
    require(isinstance(script, OrD), "PRIMARY_POLICY")
    primary = script.subs[0]
    single_checksig = isinstance(primary, WrapC) and isinstance(primary.subs[0], Pk)
    single_multisig = isinstance(primary, Multi) and primary.k == 1
    require((single_checksig or single_multisig) and len(primary.keys) == 1
            and primary.keys[0].origin is not None
            and primary.keys[0].origin.fingerprint.hex() == fingerprint, "PRIMARY_POLICY")
    return primary.keys[0]


def review_proposal(raw, descriptor, args):
    Descriptor, PSBT, Tx, TxOut, parse, bip143, _ = references()
    from bip380.key import KeyPathKind
    try:
        stream = io.BytesIO(raw)
        psbt = PSBT().deserialize(stream)
        require(__debug__ and not stream.read() and psbt.tx.txid().hex() == args.txid and len(psbt.i) == 1
                and len(psbt.o) in (1, 2), "TRANSACTION")
        wallet = Descriptor.from_str(descriptor)
        signer = require_single_primary(wallet, args.fingerprint)
        singlepaths = wallet.singlepath_descriptors()
        require(signer.path is not None and signer.path.kind == KeyPathKind.WILDCARD_UNHARDENED
                and len(signer.path.paths) == 2 and len(singlepaths) == 2
                and signer.path.paths[0] != signer.path.paths[1]
                and all(step < 0x80000000 for branch in signer.path.paths for step in branch), "PRIMARY_POLICY")
        receive, change = singlepaths
        receive.derive(args.receive_index)
        change.derive(args.change_index)
        out_scripts = {bytes(receive.script_pubkey), bytes(change.script_pubkey)}
        require(all(o.nValue > 0 and o.scriptPubKey in out_scripts for o in psbt.tx.vout), "SELF_TRANSFER")
        p = psbt.i[0].map
        require(p.get(3, b"\x01\0\0\0") == b"\x01\0\0\0", "SIGHASH")
        parent = parse(Tx, p[0])
        outpoint = psbt.tx.vin[0].prevout
        witness = parse(TxOut, p[1])
        script = p[5]
        require(parent.txid().hex() == f"{outpoint.hash:064x}"
                and parent.vout[outpoint.n].serialize() == witness.serialize(), "PREVOUT")
        fee = witness.nValue - sum(o.nValue for o in psbt.tx.vout)
        require(0 < fee <= args.max_fee_sats, "FEE")
        matches = []
        for pubkey, origin in p[6].items():
            if len(origin) < 4 or (len(origin) - 4) % 4 != 0 or origin[:4].hex() != args.fingerprint:
                continue
            path = list(struct.unpack("<" + "I" * ((len(origin) - 4) // 4), origin[4:]))
            prefix = signer.origin.path
            suffix = path[len(prefix):]
            if (path[:len(prefix)] != prefix or len(suffix) < 2 or suffix[-1] >= 0x80000000
                    or suffix[:-1] not in signer.path.paths or signer.key.get_pubkey_from_path(suffix) != pubkey):
                continue
            branch = signer.path.paths.index(suffix[:-1])
            source = wallet.singlepath_descriptors()[branch]
            source.derive(suffix[-1])
            if witness.scriptPubKey == bytes(source.script_pubkey) and script == bytes(source.script_sighash):
                matches.append(pubkey)
        require(len(matches) == 1, "DESCRIPTOR_SIGNER")
        return matches[0], bip143(script, psbt, 0), fee
    except (AssertionError, AttributeError, IndexError, KeyError, TypeError, ValueError, struct.error):
        raise Failed("RESTART_ARTIFACT", "The Testnet4 proposal could not be verified.") from None


def verify_signature(before, after, review):
    initial, unsigned_signatures = signature_maps(before)
    signed, signatures = signature_maps(after)
    require(not unsigned_signatures and len(signatures) == 1 and initial[0] == signed[0]
            and initial[2:] == signed[2:]
            and initial[1] == {k: v for k, v in signed[1].items() if k[0] != 2}, "PSBT_CHANGED")
    pubkey, sighash, fee = review
    signature = signatures.get(b"\x02" + pubkey, b"")
    require(signature[-1:] == b"\x01", "SIGNATURE_KEY_OR_SIGHASH")
    canonical_der(signature[:-1])
    require(openssl_verify(pubkey, signature[:-1], sighash), "SIGNATURE")
    return fee


def desktop_pin_account(profile, qa_account, cube_id):
    scope = json.dumps([str(profile), qa_account, cube_id], separators=(",", ":")).encode()
    return hashlib.sha256(scope).hexdigest()


def desktop_pin(account):
    try:
        pin = command("/usr/bin/security", "find-generic-password", "-s", PIN_SERVICE, "-a", account, "-w")
    except Blocked:
        raise Blocked("RESTART_DESKTOP_PIN", "The profile-bound QA Cube PIN is unavailable in macOS Keychain.") from None
    require(re.fullmatch(rb"[0-9]{4}\n?", pin), "DESKTOP_PIN_FORMAT")
    return pin.rstrip(b"\n") + b"\n"


def desktop_driver(app, expected_sha256):
    require(app.is_absolute() and app.resolve() == app and app.suffix == ".app", "DESKTOP_DRIVER")
    binary = unique([app / "Contents/MacOS/coincube-qa-restart"], "DESKTOP_DRIVER")
    require(binary.is_file() and binary.resolve() == binary, "DESKTOP_DRIVER")
    with binary.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == expected_sha256, "DESKTOP_DRIVER_HASH")
    command("/usr/bin/codesign", "--verify", "--strict", str(app))
    drive_desktop(binary, "preflight", expected=b"READY")
    return binary


def drive_desktop(binary, *args, expected, pin=None, timeout=18):
    messages = {
        b"DESKTOP_PERMISSIONS": "Grant the QA helper Accessibility and Screen Recording access.",
        b"DESKTOP_FOCUS": "The restarted QA window lost focus or moved.",
        b"DESKTOP_INPUT": "macOS could not construct an input event for the verified QA window.",
        b"DESKTOP_CAPTURE": "macOS could not read the exact QA window. Keep screenshot protection enabled.",
        b"DESKTOP_PIN": "The QA helper did not receive a valid four-digit Cube PIN.",
        b"DESKTOP_LAYOUT_WINDOW": "The restarted QA Desktop did not open its window.",
        b"DESKTOP_LAYOUT_LAUNCHER": "The QA helper could not identify the locked Testnet4 Cube.",
        b"DESKTOP_LAYOUT_CUBE_FACE": "The QA helper could not identify the Cube details or PIN form.",
        b"DESKTOP_LAYOUT_PIN_FORM": "The QA helper could not identify the Cube's PIN form.",
        b"DESKTOP_LAYOUT_VAULT_REVIEW": "The Cube did not unlock to the Vault draft summary.",
        b"DESKTOP_LAYOUT_PROPOSALS": "The Vault's proposal list did not show the exact draft.",
        b"DESKTOP_LAYOUT_DRAFT_DETAIL": "The selected draft detail did not open.",
        b"DESKTOP_TARGET": "The exact signed Desktop process and QA window could not be verified.",
    }
    try:
        result = subprocess.run((binary, *args), input=pin, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise Blocked("RESTART_DESKTOP_DRIVER", "The Desktop QA helper did not complete.") from None
    status = result.stdout.strip()
    if result.returncode or status != expected:
        raise Blocked("RESTART_DESKTOP_DRIVER", messages.get(status, "The Desktop QA helper failed."))


def run(args, journal):
    require(not journal.data["artifacts"], "FRESH_RUN")
    profile = args.profile
    app = args.desktop_app
    require(profile.is_absolute() and profile.resolve() == profile and profile.is_dir()
            and profile.stat().st_uid == os.getuid() and not profile.stat().st_mode & 0o077
            and profile != Path.home() and Path.home() / "Library" not in (profile, *profile.parents), "QA_PROFILE")
    require(app.is_absolute() and app.suffix == ".app" and app.resolve() == app, "APP")
    executable = unique([app / "Contents/MacOS/coincube"], "APP")
    with executable.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == args.app_sha256, "APP_HASH")
    command("/usr/bin/codesign", "--verify", "--strict", str(app))

    binding = json.loads(private_read(args.emulator_binding))
    emulator(args, binding)
    original = processes(executable, profile)
    require(original is not None, "DESKTOP_NOT_RUNNING")
    db = unique((profile / CHAIN / "data").glob("*/coincubed.sqlite3"), "VAULT_DB")
    baseline, descriptor = proposal(db, args.txid)
    require(not signature_maps(baseline)[1], "ALREADY_SIGNED")
    review = review_proposal(baseline, descriptor, args)

    cache = json.loads(private_read(profile / CHAIN / "connect.json"))
    accounts = cache["accounts"]
    require(len(accounts) == 1 and cache["active_email"] == accounts[0]["email"] == args.qa_account
            and re.fullmatch(r"[^@]+@[^@]+", args.qa_account), "QA_ACCOUNT")
    account = accounts[0]
    token, creator = account["tokens"]["access_token"], str(account["device_id"])
    require(re.fullmatch(r"[A-Za-z0-9._-]+", token) and re.fullmatch(r"[0-9]+", creator), "CONNECT_ACCOUNT")
    cubes = json.loads(private_read(profile / CHAIN / "settings.json"))["cubes"]
    require(len(cubes) == 1, "QA_CUBE")
    cube_id = cubes[0]["id"]
    driver = None
    if args.desktop_driver is not None:
        cube_name = cubes[0]["name"]
        require(cubes[0]["network"] == CHAIN and valid_desktop_cube_name(cube_name),
                "DESKTOP_CUBE_NAME")
        require(proposal(db, args.txid, unique_prefix=True) == (baseline, descriptor), "DRAFT_CHANGED")
        driver = desktop_driver(args.desktop_driver, args.desktop_driver_sha256)
        pin_account = desktop_pin_account(profile, args.qa_account, cube_id)
        desktop_pin(pin_account)
    journals = profile / CHAIN / "mobile-signing-v1"
    locations = []
    for origin in (GRPC, GRPC.removesuffix(":443")):
        scope = json.dumps([origin, cube_id, creator, args.txid],
                           separators=(",", ":"), ensure_ascii=False).encode()
        locations.extend((journals / hashlib.sha256(scope).hexdigest()).glob("*"))
    reference = unique((file for file in locations if re.fullmatch(
        r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", file.name)), "DESKTOP_REFERENCE")
    entry_bytes = private_read(reference)
    entry = json.loads(entry_bytes)
    session_id = reference.name
    require(entry["session_id"] == session_id and str(uuid.UUID(entry["request_id"])) == entry["request_id"]
            and entry["fingerprint"] == args.fingerprint and entry["device_id"] == binding["connect_device_id"],
            "REFERENCE_BINDING")
    descriptor_id = hashlib.sha256(descriptor.encode()).hexdigest()[:8]

    def submitted():
        return session_status(lookup(token, creator, session_id), entry, creator, descriptor_id)

    require(not submitted(), "ALREADY_SUBMITTED")
    journal.artifact("unsigned_while_running", {"pid": original, "txid": args.txid, "session_id": session_id,
                                                "psbt_sha256": hashlib.sha256(baseline).hexdigest(),
                                                "reference_sha256": hashlib.sha256(entry_bytes).hexdigest()})
    deadline = time.monotonic() + args.deadline
    print("Close the Desktop signing view and quit the test app. Wait for the closed check before approving on the emulator.",
          file=sys.stderr, flush=True)
    wait_for(deadline, lambda: True if processes(executable, profile) is None else None,
             "Desktop did not exit before the deadline.")
    with closed_window(executable, profile) as closed:
        require(private_read(reference) == entry_bytes and proposal(db, args.txid) == (baseline, descriptor)
                and not submitted(), "DESKTOP_CLOSED_UNSIGNED")
        closed.check("DESKTOP_CLOSED_UNSIGNED")
        journal.artifact("closed_unsigned", {"desktop_running": False, "submissions": 0})
        print("Desktop is closed and Connect still has zero signatures. Approve the matching request on the emulator.",
              file=sys.stderr, flush=True)

        def signed_while_closed():
            closed.check("EARLY_RESTART")
            ready = submitted()
            closed.check("EARLY_RESTART")
            return True if ready else None

        wait_for(deadline, signed_while_closed, "No completed emulator submission was observed while Desktop was closed.")
        emulator(args, binding)
        closed.check("DRAFT_BEFORE_RESTART")
        require(private_read(reference) == entry_bytes and proposal(db, args.txid) == (baseline, descriptor),
                "DRAFT_BEFORE_RESTART")
        closed.check("DRAFT_BEFORE_RESTART")
        journal.artifact("submitted_while_closed", {"desktop_running": False, "submissions": 1})
    command("/usr/bin/open", "-n", str(app), "--args", "--datadir", str(profile), "--testnet4")
    deadline = time.monotonic() + args.deadline
    if driver is None:
        print("Desktop restarted. Unlock the disposable Cube and open the original proposal.",
              file=sys.stderr, flush=True)
    else:
        pid = wait_for(deadline, lambda: processes(executable, profile), "The restarted QA Desktop did not appear.")
        require(pid != original, "RESTART")
        require(proposal(db, args.txid, unique_prefix=True) == (baseline, descriptor), "DRAFT_BEFORE_OPEN")
        pin = desktop_pin(pin_account)
        seconds = int(deadline - time.monotonic())
        require(seconds > 0, "DESKTOP_DEADLINE")
        drive_desktop(driver, "reopen", str(pid), str(executable), str(profile), cube_name, args.txid[:8],
                      str(seconds), expected=b"DRAFT_OPEN", pin=pin, timeout=seconds + 2)
        require(time.monotonic() < deadline, "DESKTOP_DEADLINE")
        journal.artifact("desktop_draft_open", {"pid": pid, "txid": args.txid})

    def saved_signature():
        pid = processes(executable, profile)
        if pid is None:
            return None
        require(pid != original, "RESTART")
        raw, current_descriptor = proposal(db, args.txid)
        require(current_descriptor == descriptor, "DESCRIPTOR_CHANGED")
        if not signature_maps(raw)[1]:
            require(raw == baseline, "UNSIGNED_DRAFT_CHANGED")
            return None
        fee = verify_signature(baseline, raw, review)
        if reference.exists():
            return None
        return {"txid": args.txid, "chain": CHAIN, "signatures": 1, "required_signatures": 1,
                "emulator": binding["avd"], "signer_fingerprint": args.fingerprint, "desktop_restarted": True,
                "fee_sats": fee, "broadcast": False}

    result = wait_for(deadline, saved_signature,
                      "Desktop did not persist 1/1 and consume its original request reference.")
    journal.artifact("verified_readback", result)
    return result


def main(argv):
    parser = argparse.ArgumentParser(prog="tests/e2e/run --qa-mobile-restart", allow_abbrev=False)
    for flag in ("desktop-app", "profile", "adb", "emulator-binding", "run-dir"):
        parser.add_argument("--" + flag, type=Path, required=True)
    for flag in ("app-sha256", "qa-account", "fingerprint", "txid"):
        parser.add_argument("--" + flag, required=True)
    for flag in ("receive-index", "change-index", "max-fee-sats"):
        parser.add_argument("--" + flag, type=int, required=True)
    automation = parser.add_mutually_exclusive_group(required=True)
    automation.add_argument("--desktop-driver", type=Path)
    automation.add_argument("--manual-desktop", action="store_true")
    parser.add_argument("--desktop-driver-sha256")
    parser.add_argument("--deadline", type=int, default=300)
    args = parser.parse_args(argv)
    if args.desktop_driver and not re.fullmatch(r"[0-9a-f]{64}", args.desktop_driver_sha256 or ""):
        parser.error("--desktop-driver requires --desktop-driver-sha256.")
    if args.manual_desktop and args.desktop_driver_sha256:
        parser.error("--desktop-driver-sha256 requires --desktop-driver.")
    for name, pattern in (("app_sha256", "[0-9a-f]{64}"), ("txid", "[0-9a-f]{64}"),
                          ("fingerprint", "[0-9a-f]{8}")):
        if not re.fullmatch(pattern, getattr(args, name)):
            parser.error("Invalid --" + name.replace("_", "-"))
    if (not 1 <= args.deadline <= 3600 or not 1 <= args.max_fee_sats <= 10000
            or not all(0 <= i <= 10000 for i in (args.receive_index, args.change_index))
            or not args.emulator_binding.is_absolute() or args.emulator_binding.resolve() != args.emulator_binding
            or not args.run_dir.is_absolute() or args.run_dir.resolve() != args.run_dir):
        parser.error("Invalid QA scope, deadline, fee, derivation index or run directory.")
    os.umask(0o077)
    try:
        with closing(Journal(args.run_dir, {"kind": "strict_mobile_restart", "txid": args.txid,
                                            "profile": str(args.profile), "app_sha256": args.app_sha256,
                                            "desktop_driver_sha256": args.desktop_driver_sha256})) as journal:
            try:
                result = run(args, journal)
                journal.outcome("restart_readback", "passed")
            except Blocked as error:
                journal.outcome("restart_readback", "failed" if isinstance(error, Failed) else "blocked", error.code)
                raise
    except Blocked as error:
        print(f"{error.code}: {error}", file=sys.stderr)
        return 1 if isinstance(error, Failed) else 2
    except (OSError, UnicodeError, KeyError, IndexError, TypeError, ValueError):
        print("RESTART_FIXTURE: The private QA profile or Connect reply could not be read.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0
