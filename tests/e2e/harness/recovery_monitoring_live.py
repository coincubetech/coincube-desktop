"""Opt-in live Testnet4 monitoring. Fresh QA objects; resumable real-block waits."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
import uuid
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, ProxyHandler

import pytest

from .clients import REST, EXPLORERS, GENESIS, NoRedirect, http, public_transaction
from .provisioning import Explorer, Provision, faucet_claim
from .state import Blocked, Failed, Journal, atomic_write, digest, private_read

STAGES = ("accounts", "fixture", "funding", "report", "observe", "mailbox")
NATIVE = "app::recovery_monitoring_live::participant"
CSV = 144
ACCOUNT_PATH = "m/48h/1h/0h/2h"
REPORT_PROCESS_TIMEOUT_SECONDS = 600


class RequestRejected(Failed):
    """Definitive HTTP refusal metadata; never retain response secrets."""
    def __init__(self, method, path, status, expected, error_code=""):
        self.status = status
        self.error_code = error_code
        super().__init__("RECOVERY_LIVE_HTTP_STATUS", f"{method} {path.split('?')[0]} returned {status}, expected {expected}; no response secrets printed.")


def require(value, code, message):
    if not value:
        raise Failed("RECOVERY_LIVE_" + code, message)


def file_hash(path):
    checksum = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def source_binding(root):
    require(sys.platform == "darwin", "PLATFORM", "Live QA requires the signed macOS Keychain helper.")
    require(git(root, "remote", "get-url", "origin") in (
        "git@github.com:coincubetech/coincube-desktop.git", "https://github.com/coincubetech/coincube-desktop.git"),
        "SOURCE", "Use the verified successor Desktop repository.")
    require(not git(root, "status", "--porcelain"), "DIRTY", "Commit the candidate before accessing live QA accounts.")
    return git(root, "rev-parse", "HEAD")


def build_live(root, directory):
    """Compile/archive the exact native participant before any account access."""
    root, directory = Path(root).resolve(), Path(directory).resolve()
    source_binding(root)
    source = git(root, "rev-parse", "HEAD")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(directory.stat().st_uid == os.getuid() and directory.stat().st_mode & 0o077 == 0, "DIRECTORY", "The live run directory must be owned and private.")
    binary = directory / ("monitoring-native-" + source)
    receipt_path = directory / ("native-build-" + source + ".json")
    if receipt_path.exists():
        receipt = json.loads(private_read(receipt_path))
        require(set(receipt) == {"version", "source", "binary", "sha256"}
                and receipt["version"] == 1 and receipt["source"] == source
                and receipt["binary"] == str(binary), "ARCHIVE", "Retained native receipt has the wrong source or path.")
        require(binary.exists() and not binary.is_symlink() and binary.stat().st_uid == os.getuid()
                and binary.stat().st_mode & 0o077 == 0 and os.access(binary, os.X_OK),
                "ARCHIVE", "Retained native archive must be owned/private and executable, not a symlink.")
        require(file_hash(binary) == receipt["sha256"], "ARCHIVE_CHANGED", "Retained native artifact changed.")
        # Resume the original participant. A same-source rebuild need not have
        # identical linker bytes and must never replace the pinned executable.
        proof = native_crypto_canary(receipt, directory / ("canary-" + source))
        atomic_write(directory / ("canary-" + str(uuid.uuid4()) + ".json"), json.dumps(proof).encode())
        return receipt_path
    env = dict(os.environ, CARGO_TARGET_DIR=str(root / "target"), BREEZ_API_KEY="DUMMY_BREEZ_API_KEY",
               COINCUBE_ENABLE_PASSKEY="1", COINCUBE_PASSKEY_RP_ID="coincube.io")
    env["PATH"] = "/opt/homebrew/opt/rustup/bin:" + env.get("PATH", "")
    with (directory / "native-build.jsonl").open("wb") as output, (directory / "native-build.log").open("wb") as errors:
        subprocess.run(["cargo", "test", "--locked", "-p", "coincube-gui", "--lib", "--no-run", "--message-format=json"],
                       cwd=root, env=env, stdout=output, stderr=errors, check=True, timeout=1800)
    artifacts = [json.loads(line) for line in (directory / "native-build.jsonl").read_text().splitlines()]
    executables = {row["executable"] for row in artifacts if row.get("reason") == "compiler-artifact"
                   and row.get("executable") and row["target"]["name"] == "coincube_gui" and row["profile"]["test"]}
    require(len(executables) == 1, "ARTIFACT", "Exactly one native participant is required.")
    artifact = executables.pop()
    if binary.exists():
        require(git(root, "rev-parse", "HEAD") == source and not git(root, "status", "--porcelain"),
                "SOURCE_CHANGED", "Source changed during the native build.")
        require(not binary.is_symlink() and binary.stat().st_uid == os.getuid() and binary.stat().st_mode & 0o077 == 0, "ARCHIVE", "Retained native archive must be owned/private, not a symlink.")
        require(file_hash(binary) == file_hash(artifact), "ARCHIVE_CHANGED", "Do not overwrite a retained native artifact with different bytes.")
    else:
        import tempfile
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temporary:
            temporary_path = Path(temporary.name)
        try:
            shutil.copy2(artifact, temporary_path)
            temporary_path.chmod(0o700)
            require(git(root, "rev-parse", "HEAD") == source and not git(root, "status", "--porcelain"),
                    "SOURCE_CHANGED", "Source changed during the native build.")
            try:
                os.link(temporary_path, binary)  # Atomic, never overwrites a running/retained participant.
            except FileExistsError:
                require(file_hash(binary) == file_hash(temporary_path), "ARCHIVE_CHANGED", "Concurrent archive differs.")
        finally:
            temporary_path.unlink()
    receipt = {"version": 1, "source": source, "binary": str(binary), "sha256": file_hash(binary)}
    if receipt_path.exists():
        require(json.loads(private_read(receipt_path)) == receipt, "ARCHIVE_CHANGED", "Retained source receipt changed.")
    else:
        atomic_write(receipt_path, json.dumps(receipt).encode())
    proof = native_crypto_canary(receipt, directory / ("canary-" + source))
    atomic_write(directory / ("canary-" + str(uuid.uuid4()) + ".json"), json.dumps(proof).encode())
    return receipt_path


def validate_config(config):
    require(set(config) == {"version", "qa_mailbox", "signup_codes", "mail_original", "mail_provenance"}
            and config["version"] == 1, "CONFIG", "Use the version1 live monitoring configuration.")
    require(isinstance(config["qa_mailbox"], str) and re.fullmatch(r"[a-zA-Z0-9.]+@gmail\.com", config["qa_mailbox"]),
            "MAILBOX", "Specify the authorized Gmail inbox; fresh aliases are generated per run.")
    for field in ("signup_codes", "mail_original", "mail_provenance"):
        require(isinstance(config[field], str) and Path(config[field]).is_absolute(), "CONFIG_PATH", "Use absolute private input paths.")
    return config


def alias(mailbox, role, run_id):
    local, domain = mailbox.lower().split("@")
    return f"{local}+cc-t4-{role}-{run_id[:12]}@{domain}"


def root_fingerprint(root):
    # The pinned bip32 library exposes parent_fingerprint, not get_fingerprint.
    # The parent of its m/0 public child is the root whose origin we need.
    from bip32 import BIP32
    return BIP32.from_xpub(root.get_xpub_from_path("m/0")).parent_fingerprint.hex()


def native_crypto_canary(receipt, directory):
    """Exercise real pinned Python/native wire APIs before account access.

    These public test vectors are NEVER funded or used as live QA roots.
    Only pure crypto operations are invoked; no Report, API or Keychain action.
    """
    from bip32 import BIP32
    directory = Path(directory).resolve()
    run = LiveMonitoring.__new__(LiveMonitoring)
    run.journal = Journal(directory, {"offline_native_canary": receipt})
    run.directory = directory
    run.artifacts = run.journal.data["artifacts"]
    run.receipt = receipt
    try:
        owner = BIP32.from_seed(b"\x01" * 32, network="test")
        heir = BIP32.from_seed(b"\x02" * 32, network="test")
        path = ACCOUNT_PATH.replace("h", "'")
        owner_xpub, heir_xpub = (root.get_xpub_from_path(path) for root in (owner, heir))
        wallet = run.native({"action": "prepare",
            "owner_key": f"[{root_fingerprint(owner)}/48h/1h/0h/2h]{owner_xpub}/<0;1>/*",
            "heir_key": f"[{root_fingerprint(heir)}/48h/1h/0h/2h]{heir_xpub}/<2;3>/*"})
        enc_path = wallet["cube_encryption_path"].replace("h", "'")
        if not enc_path.startswith("m/"):
            enc_path = "m/" + enc_path
        require(enc_path == "m/7000'/1'/0'", "ENC_PATH", "Canary Cube encryption path differs.")
        xpub = run.native({"action": "seal_xpub", "recipient_pubkey": owner.get_pubkey_from_path(enc_path).hex(), "xpub": heir_xpub, "cube_id": 7})
        sealed = run.native({"action": "seal_descriptor", "descriptor": wallet["descriptor"],
            "cube_uuid": "e2e00000-0000-4000-8000-000000000001", "cube_id": 7, "key_id": 42, "heir_xpub": heir_xpub})
        opened = run.native({"action": "open_descriptor", "envelope": sealed["envelope"], "cube_id": 7, "key_id": 42,
            "child_secret": heir.get_privkey_from_path(path + "/7000").hex()})
        require(opened["plaintext_sha256"] == sealed["plaintext_sha256"] and wallet["csv"] == CSV
                and len(bytes.fromhex(xpub["envelope"]["ephemeralPubkey"])) == 33,
                "CANARY", "Pinned native/Python crypto protocol did not round-trip.")
        return {"source": receipt["source"], "binary_sha256": receipt["sha256"], "actions": 4,
                "scope": "offline public vectors; no live accounts, funding, network or Keychain"}
    finally:
        run.close()


def available_message(raw, *, recipient, label, not_before):
    """Validate an ACTUAL original downloaded from the scoped Gmail view."""
    message = BytesParser(policy=policy.default).parsebytes(raw)
    require(recipient in {address.lower() for _, address in getaddresses(message.get_all("to", []))},
            "MAIL_TO", "The available alert must be addressed to this run's heir alias.")
    require(str(message["subject"]) == "Recovery path open — " + label, "MAIL_SUBJECT", "OTP/invite/reminder/access notices cannot satisfy delivery.")
    require(message["message-id"] and message["date"] and parsedate_to_datetime(message["date"]).timestamp() >= not_before,
            "MAIL_DATE", "The original must be a new available alert after the saved baseline.")
    bodies = []
    for part in message.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            bodies.append(part.get_content())
    require("retrieve your recovery material" in "\n".join(bodies).lower() and label in "\n".join(bodies),
            "MAIL_BODY", "The original must contain the actual available-keyholder notification.")
    return {"message_id": str(message["message-id"]), "sha256": hashlib.sha256(raw).hexdigest(),
            "verification": "manual Gmail original export; parsed by pytest, not automated mailbox polling"}


class LiveMonitoring:
    def __init__(self, config, directory, receipt, *, deadline=90):
        self.config = validate_config(config)
        self.journal = Journal(directory, {"scenario": "live-recovery-monitoring-v1", "config": config})
        try:
            self.directory = self.journal.directory.resolve()
            self.artifacts = self.journal.data["artifacts"]
            self.deadline = deadline
            self.stop = False
            self.receipt = json.loads(private_read(receipt))
            source = source_binding(Path(__file__).resolve().parents[3])
            require(self.receipt.get("version") == 1 and self.receipt.get("source") == source
                    and self.receipt.get("binary") == str(self.directory / ("monitoring-native-" + source)),
                    "SOURCE_RECEIPT", "Live participant must match the current clean checkout and this run's archive.")
            require(not Path(self.receipt["binary"]).is_symlink(), "ARCHIVE", "Native archive cannot be a symlink.")
            require(file_hash(self.receipt["binary"]) == self.receipt["sha256"], "ARTIFACT_CHANGED", "Native artifact changed.")
            self.http = build_opener(ProxyHandler({}), NoRedirect())
            if "run_id" not in self.artifacts:
                self.save("run_id", str(uuid.uuid4()))
            self.run_id = self.artifacts["run_id"]
            self.label = "QA T4 recovery " + self.run_id[:12]
            self.profile = self.directory / "protected-keys"
            self.profile.mkdir(mode=0o700, exist_ok=True)
            require(not self.profile.is_symlink() and self.profile.stat().st_uid == os.getuid() and self.profile.stat().st_mode & 0o077 == 0,
                    "KEYCHAIN_DIRECTORY", "Protected-key scope must be owned, private and not a symlink.")
        except BaseException:
            self.journal.close()
            raise

    def save(self, key, value):
        self.journal.artifact(key, value)
        return value

    def save_all(self, values, *, remove=()):
        for key in remove:
            self.artifacts.pop(key, None)
        self.artifacts.update(values)
        self.journal.save()

    def close(self):
        self.journal.close()

    def call(self, method, path, body=None, *, role="owner", status=200):
        require(path.startswith("/") and not path.startswith("//"), "PATH", "Use a relative Connect path.")
        headers = {"Content-Type": "application/json", "User-Agent": "COINCUBE-Recovery-Monitoring-QA/1.0"}
        if role is not None:
            account = self.account(role)
            headers["Authorization"] = "Bearer " + account["token"]
        try:
            try:
                response = self.http.open(Request(REST + "/api/v1" + path, method=method, headers=headers,
                                                 data=None if body is None else json.dumps(body).encode()), timeout=30)
            except HTTPError as error:
                response = error
            with response:
                raw = response.read(4_000_001)
                require(len(raw) <= 4_000_000, "RESPONSE_SIZE", "Connect response exceeds the limit.")
                if response.code in (429, 502, 503, 504):
                    raise Blocked("RECOVERY_LIVE_SERVICE", "Connect is throttled/unavailable; preserve the checkpoint.")
                data = json.loads(raw) if raw else None
                if response.code != status:
                    error = data.get("error") if isinstance(data, dict) else None
                    error_code = error.get("code", "") if isinstance(error, dict) else ""
                    raise RequestRejected(method, path, response.code, status, error_code)
                return data
        except (OSError, URLError, TimeoutError):
            raise Blocked("RECOVERY_LIVE_SERVICE", "Connect request uncertain/unavailable; preserve the checkpoint.") from None

    def account_path(self, role):
        return self.directory / (role + "-connect.json")

    def account(self, role):
        path = self.account_path(role)
        account = json.loads(private_read(path))
        # Decode only expiry; actual /user always verifies authorization/identity.
        import base64
        claims = json.loads(base64.urlsafe_b64decode(account["token"].split(".")[1] + "=="))
        pending_key = role + "_refresh_pending"
        fingerprint = digest({key: account[key] for key in ("token", "refresh_token")})
        pending = self.artifacts.get(pending_key)
        if (isinstance(pending, dict) and set(pending) == {"session_sha256"}
                and isinstance(pending["session_sha256"], str)
                and re.fullmatch(r"[0-9a-f]{64}", pending["session_sha256"])
                and pending["session_sha256"] != fingerprint):
            # Replacement session was saved before the interrupted intent clear.
            self.save(pending_key, False)
            pending = False
        if claims["exp"] <= time.time() + 60:
            if pending_key in self.artifacts and pending is not False:
                raise Blocked("RECOVERY_LIVE_AUTH_UNCERTAIN", "An auth refresh had uncertain outcome; reauthenticate this QA alias.")
            self.save(pending_key, {"session_sha256": fingerprint})
            account = self.call("POST", "/auth/token/refresh", {"refreshToken": account["refresh_token"]}, role=None)
            require(account["user"]["email"].lower() == alias(self.config["qa_mailbox"], role, self.run_id), "AUTH_IDENTITY", "Refreshed QA identity changed.")
            atomic_write(path, json.dumps(account).encode())
            self.save(pending_key, False)
        return account

    def native(self, operation):
        require(file_hash(self.receipt["binary"]) == self.receipt["sha256"], "ARTIFACT_CHANGED", "Native artifact changed.")
        nonce = str(uuid.uuid4())
        payload = {"nonce": nonce, "directory": str(self.directory), "operation": operation}
        record = {"nonce": nonce, "action": operation["action"], "source": self.receipt["source"], "binary_sha256": self.receipt["sha256"], "exited": False}
        processes = list(self.artifacts.get("native_processes", []))
        processes.append(record)
        self.save("native_processes", processes)
        with (self.directory / ("native-" + nonce + ".log")).open("wb") as output:
            try:
                child = subprocess.Popen([self.receipt["binary"], "--exact", NATIVE, "--ignored"], stdin=subprocess.PIPE,
                                         stdout=output, stderr=subprocess.STDOUT, start_new_session=True,
                                         env=dict(os.environ, COINCUBE_RECOVERY_LIVE="1", RUST_BACKTRACE="0"))
            except OSError:
                record.update(launch_failed=True, exited=True)
                values = {"native_processes": processes}
                if operation["action"] == "report":
                    values["report_started"] = False
                self.save_all(values)
                raise Blocked("RECOVERY_LIVE_NATIVE_LAUNCH", "Native process definitely did not start; fix the executable and retry this same run.") from None
            timed_out = False
            try:
                record["pid"] = child.pid
                self.save("native_processes", processes)
                # Reporting includes three bounded Connect reads (20s each),
                # a 180s full scan and 30s heartbeat, plus daemon startup/stop.
                # Keep a larger parent budget so it cannot preempt those phases.
                timeout = REPORT_PROCESS_TIMEOUT_SECONDS if operation["action"] == "report" else 240
                child.communicate(json.dumps(payload).encode(), timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
            finally:
                if child.poll() is None:
                    try:
                        if os.getpgid(child.pid) == child.pid:
                            os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        timed_out = True
                record.update(exited=child.poll() is not None, returncode=child.returncode,
                              exited_at=time.time() if child.poll() is not None else None)
                self.save("native_processes", processes)
        if timed_out:
            raise Blocked("RECOVERY_LIVE_NATIVE_TIMEOUT", "Owned native participant timed out after cleanup; report intent retained, do not restart an uncertain owner.")
        require(child.returncode == 0, "NATIVE", "Native live participant failed; retain private diagnostics and uncertain report evidence.")
        reply_path = self.directory / ("native-" + nonce + ".json")
        result = json.loads(private_read(reply_path))
        require(result["nonce"] == nonce, "NATIVE_BINDING", "Native reply has the wrong challenge.")
        if operation["action"] == "report":
            self.save("report_candidate", self.candidate_from_reply(record, result, reply_path))
        return result["result"]

    def candidate_from_reply(self, record, reply, path):
        if not (record.get("action") == "report" and record.get("exited") is True
                and record.get("returncode") == 0 and isinstance(record.get("exited_at"), (int, float))):
            raise Blocked("RECOVERY_LIVE_REPORT_PROOF", "Owner success requires complete durable process exit evidence; do not restart the owner.")
        require(reply.get("nonce") == record["nonce"] and isinstance(reply.get("result"), dict),
                "REPORT_PROOF", "Owner reply does not match its successful process.")
        return {"report": reply["result"], "nonce": record["nonce"], "source": record["source"],
                "binary_sha256": record["binary_sha256"], "exited_at": record["exited_at"],
                "reply_sha256": file_hash(path)}

    def report_candidate(self):
        records = [row for row in self.artifacts.get("native_processes", [])
                   if row.get("action") == "report" and row.get("exited") is True and row.get("returncode") == 0]
        candidate = self.artifacts.get("report_candidate")
        if not records:
            if candidate or self.artifacts.get("report_started") or "report" in self.artifacts:
                raise Blocked("RECOVERY_LIVE_REPORT_UNCERTAIN", "Owner outcome has no confirmed successful process proof; retain the fixture and reconcile before any restart.")
            return None
        require(len(records) == 1, "REPORT_PROOF", "Multiple successful owner reports invalidate the offline scenario.")
        record = records[0]
        require(re.fullmatch(r"[0-9a-f]{40}", record["source"]) and str(uuid.UUID(record["nonce"])) == record["nonce"],
                "REPORT_PROOF", "Invalid owner source/nonce binding.")
        receipt = json.loads(private_read(self.directory / ("native-build-" + record["source"] + ".json")))
        binary = self.directory / ("monitoring-native-" + record["source"])
        require(receipt.get("version") == 1 and receipt.get("source") == record["source"]
                and receipt.get("binary") == str(binary) and not binary.is_symlink()
                and receipt.get("sha256") == record["binary_sha256"] == file_hash(binary),
                "REPORT_PROOF", "Owner process archive no longer matches its retained source/hash evidence.")
        path = self.directory / ("native-" + record["nonce"] + ".json")
        recovered = self.candidate_from_reply(record, json.loads(private_read(path)), path)
        require(not candidate or candidate == recovered, "REPORT_PROOF", "Retained owner reply or completion evidence changed.")
        if not candidate:
            self.save("report_candidate", recovered)
        return recovered

    def mutate(self, name, method, path, body, *, role="owner", status=200):
        if name in self.artifacts:
            if (self.artifacts.get("pending_mutation") or {}).get("name") == name:
                self.save("pending_mutation", None)
            return self.artifacts[name]
        if self.artifacts.get("pending_mutation"):
            raise Blocked("RECOVERY_LIVE_MUTATION_UNCERTAIN", "A mutation has uncertain outcome; reconcile it before continuing. Do not create replacement QA objects.")
        self.save("pending_mutation", {"name": name, "method": method, "path": path, "body_sha256": digest(body)})
        result = self.call(method, path, body, role=role, status=status)
        self.save(name, result)
        self.save("pending_mutation", None)
        return result

    def identities(self):
        users = {}
        for role in ("owner", "heir"):
            user = self.call("GET", "/user", role=role)
            require(user["email"].lower() == alias(self.config["qa_mailbox"], role, self.run_id), "IDENTITY", "QA identity changed.")
            require(user.get("email_verified", user.get("emailVerified")), "VERIFIED", "QA accounts must be verified.")
            users[role] = user["id"]
        require(users["owner"] != users["heir"], "SAME_ACCOUNT", "Owner and heir must be distinct API users.")
        require(not self.artifacts.get("users") or self.artifacts["users"] == users, "IDENTITY", "Pinned QA user IDs changed.")
        self.save("users", users)
        if "report" not in self.artifacts:
            plan = self.call("GET", "/connect/plan")
            plan = plan.get("data", plan)
            needed = ("recoveryAlerts", "collaborativeInvitations", "inheritanceEscrow")
            if any(plan.get("entitlements", {}).get(name) is not True for name in needed):
                raise Blocked("RECOVERY_LIVE_ESTATE", "Fresh owner lacks actual Estate recovery, invitation or escrow capabilities; stop before fixture/funding. No billing change is authorized.")

    def accounts(self):
        if self.artifacts.get("report_started") or "report" in self.artifacts:
            if self.report_candidate() is not None:
                return  # Durable owner exit proof selects read-only offline resume.
        codes_path = Path(self.config["signup_codes"])
        codes = json.loads(private_read(codes_path)) if codes_path.exists() else {}
        if codes:
            require(codes.get("run_id") == self.run_id and codes.get("version") == 1, "OTP_BINDING", "Signup codes belong to a different live run.")
        missing = []
        for role in ("owner", "heir"):
            if self.account_path(role).exists():
                continue
            address = alias(self.config["qa_mailbox"], role, self.run_id)
            if not self.artifacts.get(role + "_signup_requested"):
                self.mutate(role + "_signup_requested", "POST", "/auth/signup/request-otp", {"email": address}, role=None)
            if self.artifacts.get(role + "_signup_resend_needed"):
                generation = self.artifacts[role + "_signup_resend_generation"]
                self.mutate(f"{role}_signup_resend_{generation}", "POST", "/auth/resend-otp",
                            {"email": address, "otp_type": "signup_otp"}, role=None)
                self.save(role + "_signup_resend_needed", False)
            code = codes.get("codes", {}).get(role)
            if not code or digest(code) == self.artifacts.get(role + "_signup_rejected_hash"):
                missing.append(role)
                continue
            require(re.fullmatch(r"[0-9]{6}", code), "OTP_FORMAT", "Use the actual signup code from the authorized QA inbox.")
            try:
                result = self.mutate(role + "_signup_verified", "POST", "/auth/signup/verify-otp", {"email": address, "otp": code}, role=None)
            except RequestRejected as error:
                if error.status != 401 or error.error_code != "OTP_INVALID":
                    raise
                # This response precedes verification/session creation. The
                # unverified account already exists: resend, never sign up anew.
                self.save_all({"pending_mutation": None, role + "_signup_rejected_hash": digest(code),
                               role + "_signup_resend_needed": True,
                               role + "_signup_resend_generation": self.artifacts.get(role + "_signup_resend_generation", 0) + 1})
                raise Blocked("RECOVERY_LIVE_SIGNUP_CODE_REJECTED", "Signup code definitively rejected; repeat this run to resend for the same alias, then replace its private OTP. No account replaced.") from None
            require(result["user"]["email"].lower() == address and result.get("token") and not result.get("requires_2fa"), "SIGNUP", "Signup did not produce the expected QA session.")
            atomic_write(self.account_path(role), json.dumps(result).encode())
        if missing:
            raise Blocked("RECOVERY_LIVE_SIGNUP_CODES", "Fresh account signup codes are awaited for: " + ", ".join(missing) + ". Aliases/run ID are in the private checkpoint; preserve this run.")
        self.identities()

    def protected_roots(self, roles=("owner", "heir")):
        """Use the existing signed helper's CAS/readback, never seed files."""
        root = Path(__file__).resolve().parents[3]
        build = root / "tests/e2e/build-native"
        with (self.directory / "keychain-helper-build.log").open("ab") as log:
            try:
                subprocess.run([str(build)], cwd=root, stdout=log, stderr=log, check=True, timeout=1800)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                raise Blocked("RECOVERY_LIVE_KEYCHAIN_HELPER", "Existing signed Keychain helper build/canaries failed; inspect private diagnostics and restore the prerequisite. No plaintext-key fallback or replacement fixture.") from None
        stamp = json.loads(private_read(root / "tests/e2e/.local/native-build.json"))
        require(stamp["head"] == self.receipt["source"], "KEYCHAIN_SOURCE", "Signed Keychain helper source differs from the live participant.")
        helper = root / "tests/e2e/.local/Provision.app/Contents/MacOS/testnet4_provision"
        require(file_hash(helper) == stamp["provision_sha256"], "KEYCHAIN_ARTIFACT", "Signed Keychain helper changed.")
        from bip32 import BIP32
        roots = {}
        for role in roles:
            profile = self.profile / role
            profile.mkdir(mode=0o700, exist_ok=True)
            require(not profile.is_symlink() and profile.stat().st_mode & 0o077 == 0,
                    "KEYCHAIN_DIRECTORY", "Use fresh private per-role protected-key scopes.")
            scope = str(uuid.uuid5(uuid.NAMESPACE_URL, "live-monitoring/" + self.run_id + "/" + role))
            store = Provision(str(helper), profile, self.directory, scope)
            snapshot = store.call("secret_get", secret_name="provision_backup")
            binding = {"scenario": "live-recovery-monitoring-v1", "run_id": self.run_id,
                       "role": role, "user_id": self.artifacts["users"][role]}
            saved = dict(self.artifacts.get("keys_protected", {}))
            if snapshot["value"] is None:
                require(role not in saved and not any(key in self.artifacts for key in ("wallet", "cube", "funding", "report")),
                        "KEYCHAIN_MISSING", "Previously protected QA roots are missing; do not regenerate after exposing a wallet.")
                value = {"binding": binding, "seed": os.urandom(32).hex()}
                store.call("secret_put", secret_name="provision_backup", secret_value=value, expected_previous_sha256=None)
                reread = store.call("secret_get", secret_name="provision_backup")
                require(reread["value"] == value, "KEYCHAIN_READBACK", "Protected QA root readback differs.")
                snapshot = reread
            require(snapshot["value"]["binding"] == binding, "KEYCHAIN_BINDING", "Protected root belongs to another QA scope.")
            locator = {key: snapshot[key] for key in ("service", "account", "sha256")}
            require(role not in saved or saved[role] == locator, "KEYCHAIN_CHANGED", "Protected QA root changed.")
            saved[role] = locator
            self.save("keys_protected", saved)
            roots[role] = BIP32.from_seed(bytes.fromhex(snapshot["value"]["seed"]), network="test")
        return roots

    def fixture(self):
        self.identities()  # Real entitlement before seeds, Cube, invite or funding.
        roots = self.protected_roots()
        xpubs = {role: roots[role].get_xpub_from_path(ACCOUNT_PATH.replace("h", "'")) for role in roots}
        keys = {role: "[" + root_fingerprint(roots[role]) + "/48h/1h/0h/2h]" + xpubs[role] for role in roots}
        if "wallet" not in self.artifacts:
            self.save("wallet", self.native({"action": "prepare", "owner_key": keys["owner"] + "/<0;1>/*", "heir_key": keys["heir"] + "/<2;3>/*"}))
        wallet = self.artifacts["wallet"]
        require(wallet["csv"] == CSV and wallet["receive_address"].startswith("tb1"), "WALLET", "Native fixture must be ordinary Testnet4 with its fixed QA delay.")
        cube = self.mutate("cube", "POST", "/connect/cubes", {"uuid": self.run_id, "name": self.label, "network": "testnet4", "hasVault": True}, status=201)["data"]
        cube_id = cube["id"]
        actual = self.call("GET", f"/connect/cubes/{cube_id}")["data"]
        require(actual["uuid"] == self.run_id and actual["network"] == "testnet4" and actual["name"] == self.label, "CUBE", "Authoritative QA Cube changed.")
        enc_path = wallet["cube_encryption_path"].replace("h", "'")
        if not enc_path.startswith("m/"):
            enc_path = "m/" + enc_path
        require(enc_path == "m/7000'/1'/0'", "ENC_PATH", "Native Cube encryption path changed.")
        enc_pub = roots["owner"].get_pubkey_from_path(enc_path).hex()
        self.mutate("cube_encryption_key", "PUT", f"/connect/cubes/{cube_id}/encryption-pubkey", {"encryptionPubkey": enc_pub})
        self.mutate("vault", "POST", f"/connect/cubes/{cube_id}/vault", {"timelockDays": 1}, status=201)
        invite = self.mutate("invite", "POST", "/connect/invites", {"email": alias(self.config["qa_mailbox"], "heir", self.run_id), "role": "keyholder", "cubeIds": [cube_id]}, status=201)["data"]
        self.mutate("invite_accepted", "POST", f"/connect/invites/{invite['id']}/accept", {}, role="heir")
        keychains = self.call("GET", "/keychains", role="heir")["data"]["keychains"]
        expected_keys = 1 if "heir_key" in self.artifacts else 0
        testnet4_chains = [kc for kc in keychains if kc.get("network") == "testnet4"]
        if testnet4_chains:
            require(len(testnet4_chains) == 1 and testnet4_chains[0]["noOfKeys"] == expected_keys, "KEYCHAIN", "Fresh QA heir Testnet4 keychain has unexpected keys.")
            heir_keychain = testnet4_chains[0]
        else:
            unlocked = [kc for kc in keychains if kc.get("network") == ""]
            if unlocked:
                require(len(unlocked) == 1 and unlocked[0]["noOfKeys"] == 0 and expected_keys == 0, "KEYCHAIN", "Fresh QA heir unlocked keychain has unexpected keys.")
                heir_keychain = unlocked[0]
            else:
                require(expected_keys == 0, "KEYCHAIN", "Expected existing heir Testnet4 keychain on resume.")
                heir_keychain = self.mutate("heir_keychain", "POST", "/keychains", {"name": self.label + " heir testnet4", "network": "testnet4"}, role="heir", status=201)["data"]
        if "xpub_envelope" not in self.artifacts:
            sealed = self.native({"action": "seal_xpub", "recipient_pubkey": enc_pub, "xpub": xpubs["heir"], "cube_id": cube_id})["envelope"]
            self.save("xpub_envelope", {key: sealed[key] for key in ("scheme", "ephemeralPubkey", "nonce", "ciphertext")})
        key = self.mutate("heir_key", "POST", "/keys", {"name": self.label + " heir", "fingerprint": root_fingerprint(roots["heir"]),
            "derivationPath": ACCOUNT_PATH.replace("h", "'"), "network": "testnet4", "keychainId": heir_keychain["id"], "inviteId": invite["id"], "xpubEnvelope": self.artifacts["xpub_envelope"]}, role="heir", status=201)["data"]
        self.mutate("monitoring", "POST", f"/connect/cubes/{cube_id}/vault/monitoring", {"gapLimit": 20})
        if "sealed_descriptor" not in self.artifacts:
            self.save("sealed_descriptor", self.native({"action": "seal_descriptor", "descriptor": wallet["descriptor"], "cube_uuid": self.run_id, "cube_id": cube_id, "key_id": key["id"], "heir_xpub": xpubs["heir"]}))
        self.mutate("escrow", "PUT", f"/connect/cubes/{cube_id}/vault/escrow", {"envelopes": [self.artifacts["sealed_descriptor"]["envelope"]]})
        item = self.discovery()
        require(item["role"] == "keyholder" and item["monitoringLevel"] == "full" and not item["recoverable"], "MEMBERSHIP", "Fresh heir must have full-tier discovery without early release.")

    def funding(self):
        self.identities()
        self.protected_roots()  # Both role roots must still be protected before any payout.
        address = self.artifacts["wallet"]["receive_address"]
        explorer = Explorer()
        utxos = explorer.utxos(address)
        if not utxos and not self.artifacts.get("funding_claim_started"):
            faucet_claim(address, self.journal)
            utxos = explorer.utxos(address)
        if not utxos:
            raise Blocked("RECOVERY_LIVE_FUNDING", "Await the already requested Testnet4 funding; no duplicate claim or replacement fixture.")
        require(len(utxos) == 1 and 1000 <= utxos[0][2] <= 100000, "FUNDING", "Expected one bounded fresh Testnet4 funding UTXO.")
        txid, vout, value = utxos[0]
        tx = public_transaction(txid)
        if not tx or not tx["status"]["confirmed"]:
            raise Blocked("RECOVERY_LIVE_CONFIRMATION", "Wait for actual Testnet4 confirmation; the target is not fabricated.")
        require(tx["vout"][vout]["scriptpubkey_address"] == address and tx["vout"][vout]["value"] == value, "FUNDING_OUTPUT", "Funding output differs from the native descriptor's address.")
        funding = {"outpoint": f"{txid}:{vout}", "height": tx["status"]["block_height"], "value": value, "block_hash": tx["status"]["block_hash"]}
        require(not self.artifacts.get("funding") or self.artifacts["funding"] == funding, "REORG", "Confirmed funding changed; retain the fixture and reconcile, do not move the target.")
        self.save("funding", funding)

    def audit(self, action):
        rows, offset, expected_total = [], 0, None
        while True:
            page = self.call("GET", "/audit?" + urlencode({"action": action, "limit": 1000, "offset": offset}))
            require(page["offset"] == offset and page["limit"] == 1000 and isinstance(page["auditLogs"], list), "AUDIT_PAGE", "Invalid audit pagination.")
            if expected_total is None:
                expected_total = page["total"]
            if page["total"] != expected_total:
                raise Blocked("RECOVERY_LIVE_AUDIT_MOVED", "Audit changed during pagination; repeat observation without a new heartbeat.")
            rows.extend(page["auditLogs"])
            offset += len(page["auditLogs"])
            if offset >= expected_total:
                break
            require(bool(page["auditLogs"]) and offset < 100000, "AUDIT_INCOMPLETE", "Audit pagination did not finish.")
        require(len({row["id"] for row in rows}) == expected_total, "AUDIT_INCOMPLETE", "Audit pages were missing/duplicated.")
        cube_id = self.artifacts["cube"]["data"]["id"]
        return sorted([row for row in rows if row.get("details", {}).get("cubeId") == cube_id], key=lambda row: row["id"])

    def discovery(self):
        cube_id = self.artifacts["cube"]["data"]["id"]
        rows = self.call("GET", "/connect/cubes/recoverable", role="heir")["data"]
        matches = [row for row in rows if row["cubeId"] == cube_id]
        require(len(matches) == 1 and matches[0]["ownerUserId"] == self.artifacts["users"]["owner"], "DISCOVERY", "Heir discovery does not match the fresh owner/Cube.")
        return matches[0]

    def tips(self):
        values = []
        for endpoint in EXPLORERS:
            require(http(endpoint + "/block-height/0").decode().strip() == GENESIS, "CHAIN", "Explorer is not ordinary Testnet4.")
            values.append(int(http(endpoint + "/blocks/tip/height").decode().strip()))
        return values

    def report(self):
        if all(key in self.artifacts for key in ("report", "frozen_reports", "offline_at")):
            if self.artifacts.get("premature_denial"):
                self.frozen_report()
            else:
                require(self.audit("vault_heartbeat_reported") == self.artifacts["frozen_reports"], "OWNER_REPORT_CHANGED", "Owner report changed before the resumed baseline.")
                self.premature_baseline()  # Read-only retry; no owner restart or new report.
            return  # Never restart the owner or slide its target on resume.
        candidate = self.report_candidate()
        if candidate is None:
            self.identities()
            self.funding()  # Confirmed outpoint/reorg binding before native sync.
            maturity = self.artifacts["funding"]["height"] + CSV
            require(max(self.tips()) < maturity, "MISSED_BASELINE", "The new fixture matured before its premature-release baseline; retain it, do not fake a younger height.")
            require(not self.audit("vault_heartbeat_reported"), "EXISTING_REPORT", "Fresh QA Cube unexpectedly has an owner report.")
            funding = {key: self.artifacts["funding"][key] for key in ("outpoint", "height", "value")}
            request = {"action": "report", "descriptor": self.artifacts["wallet"]["descriptor"], "cube_uuid": self.run_id,
                "cube_id": self.artifacts["cube"]["data"]["id"], "vault_id": self.artifacts["vault"]["data"]["id"],
                "owner_id": self.artifacts["users"]["owner"], "owner_token": self.account("owner")["token"], "funding": funding,
                "funding_block_hash": self.artifacts["funding"]["block_hash"]}
            self.save("report_started", True)  # All fallible inputs resolved before intent.
            self.native(request)
            candidate = self.report_candidate()
        require(candidate is not None, "REPORT_PROOF", "Owner report has no successful reply evidence.")
        report = candidate["report"]
        funding = {key: self.artifacts["funding"][key] for key in ("outpoint", "height", "value")}
        require(report.get("reported") is True and report.get("network") == "bitcoin-testnet4"
                and report.get("cube_id") == self.artifacts["cube"]["data"]["id"] and report.get("cube_uuid") == self.run_id
                and report.get("maturity") == funding["height"] + CSV and report.get("funding_outpoint") == funding["outpoint"]
                and report.get("funding_height") == funding["height"] and report.get("funding_value") == funding["value"]
                and report.get("funding_block_hash") == self.artifacts["funding"]["block_hash"],
                "REPORT", "Actual daemon/owner report does not match the pinned Cube and public funding.")
        require("report" not in self.artifacts or self.artifacts["report"] == report,
                "REPORT_PROOF", "Incomplete legacy report differs from its successful native reply.")
        for endpoint in EXPLORERS:
            require(http(endpoint + "/block-height/" + str(report["tip"])).decode().strip() == report["tip_hash"], "DAEMON_TIP", "Independent Testnet4 explorers do not confirm the native daemon tip.")
        self.verify_funding()  # Includes the pinned block, including report-only runs.
        rows = self.audit("vault_heartbeat_reported")
        require("frozen_reports" not in self.artifacts or self.artifacts["frozen_reports"] == rows,
                "OWNER_REPORT_CHANGED", "Previously frozen owner reports changed during report recovery.")
        require(len(rows) == 1 and rows[0]["details"].get("network") == "bitcoin-testnet4", "REPORT_AUDIT", "Live API did not audit the canonical Testnet4 report.")
        self.save_all({"report": report, "frozen_reports": rows, "offline_at": candidate["exited_at"]})
        self.premature_baseline()

    def premature_baseline(self):
        maturity = self.artifacts["report"]["maturity"]
        self.save("premature_tips", self.tips())
        require(max(self.artifacts["premature_tips"]) < maturity, "MISSED_BASELINE", "Maturity arrived before a premature-release observation.")
        item = self.discovery()
        require(not item["recoverable"] and item["state"] not in ("available", "reminding"), "EARLY_RELEASE", "Recovery opened before ordinary Testnet4 maturity.")
        denied = self.call("GET", f"/connect/cubes/{self.artifacts['cube']['data']['id']}/vault/recovery-envelope", role="heir", status=403)
        require(denied.get("error", {}).get("code") == "RECOVERY_NOT_AVAILABLE", "EARLY_DENIAL", "Premature release must fail specifically because recovery is not available.")
        require(max(self.tips()) < maturity, "MISSED_BASELINE", "Maturity arrived during the premature-release observation; do not claim a pre-maturity baseline.")
        self.save("premature_denial", True)

    def frozen_report(self):
        require(self.audit("vault_heartbeat_reported") == self.artifacts["frozen_reports"], "OWNER_REPORT_CHANGED", "An owner report changed after shutdown; this run no longer proves offline monitoring.")
        require(self.artifacts.get("premature_denial"), "BASELINE", "Premature release was not observed; do not replace it with a mature-only check.")

    def verify_funding(self):
        expected = self.artifacts["funding"]
        txid, vout = expected["outpoint"].split(":")
        utxos = Explorer().utxos(self.artifacts["wallet"]["receive_address"])
        require(utxos == [(txid, int(vout), expected["value"])], "FUNDING_CHANGED", "Live funding was spent/changed after owner shutdown; retain the fixture.")
        tx = public_transaction(txid)
        if tx is None or not tx["status"].get("confirmed"):
            raise Blocked("RECOVERY_LIVE_FUNDING_VIEW", "Independent funding confirmation view is temporarily unavailable or split.")
        require(tx["status"].get("confirmed") and tx["status"].get("block_hash") == expected["block_hash"]
                and tx["status"].get("block_height") == expected["height"], "REORG", "Funding confirmation changed; do not slide the frozen target.")

    def observe(self):
        self.frozen_report()
        maturity = self.artifacts["report"]["maturity"]
        wrong = [int(http(endpoint + "/blocks/tip/height").decode().strip()) for endpoint in ("https://mempool.space/api", "https://mempool.space/testnet/api")]
        require(min(wrong) >= maturity, "CHAIN_SEPARATION", "Wrong-chain tips must already exceed this fixture's Testnet4 target.")
        stop = time.monotonic() + self.deadline
        while True:
            self.frozen_report()
            self.verify_funding()
            tips = self.tips()
            item = self.discovery()
            require(item["role"] == "keyholder" and item["monitoringLevel"] == "full", "DISCOVERY", "Live heir membership/tier changed.")
            opened = item["state"] in ("available", "reminding") or item["recoverable"]
            before = tips
            if opened:
                tips = self.tips()
                surrounding = before + tips
                if min(surrounding) < maturity <= max(surrounding):
                    raise Blocked("RECOVERY_LIVE_TIMING_UNCERTAIN", "Discovery tip reads straddle maturity; repeat read-only observation without accepting release timing.")
            require(not (opened and max(tips) < maturity), "EARLY_RELEASE", "Recovery became available while both real Testnet4 tips were below maturity.")
            self.save("latest_observation", {"tips": tips, "tips_before_discovery": before, "wrong_chain_tips": wrong, "state": item["state"], "at": time.time()})
            if min(tips) >= maturity and item["recoverable"]:
                cube_id = self.artifacts["cube"]["data"]["id"]
                rows = self.audit("recovery_state_available")
                require(len(rows) == 1 and rows[0]["details"].get("escrowCount") == 1, "AVAILABLE_AUDIT", "Expected one actual available transition targeting the escrowed heir.")
                if "released" not in self.artifacts:
                    released = self.call("GET", f"/connect/cubes/{cube_id}/vault/recovery-envelope", role="heir")["data"]["envelopes"]
                    expected = self.artifacts["sealed_descriptor"]["envelope"]
                    require(len(released) == 1 and all(released[0].get(key) == value for key, value in expected.items()), "RELEASE", "Release must contain only this heir's exact ciphertext.")
                    self.save("released", released)
                roots = self.protected_roots(("heir",))
                opened = self.native({"action": "open_descriptor", "envelope": self.artifacts["released"][0], "cube_id": cube_id,
                    "key_id": self.artifacts["heir_key"]["data"]["id"], "child_secret": roots["heir"].get_privkey_from_path(ACCOUNT_PATH.replace("h", "'") + "/7000").hex()})
                require(opened["plaintext_sha256"] == self.artifacts["sealed_descriptor"]["plaintext_sha256"], "DECRYPT", "Actual released descriptor failed native heir ECIES decryption.")
                self.save("available_audit", rows)
                self.save("heir_decryption", opened)
                self.frozen_report()
                return
            if time.monotonic() >= stop:
                raise Blocked("RECOVERY_LIVE_WAIT", "Await real Testnet4 maturity and the natural deployed sweep; checkpoint retained, owner not restarted.")
            time.sleep(min(30, max(0, stop - time.monotonic())))

    def mailbox(self):
        self.frozen_report()
        path = Path(self.config["mail_original"])
        provenance = Path(self.config["mail_provenance"])
        if not path.exists() or not provenance.exists():
            raise Blocked("RECOVERY_LIVE_MAIL", "Export the actual heir available-alert original from the scoped Gmail view and record its observed URL/ID privately; audit counts are not delivery proof.")
        observed = json.loads(private_read(provenance))
        require(observed.get("version") == 1 and observed.get("run_id") == self.run_id
                and observed.get("source") == "gmail_browser_original_export"
                and re.fullmatch(r"https://mail\.google\.com/mail/u/[0-9]+/[^\s]+", observed.get("url", "")),
                "MAIL_PROVENANCE", "Mailbox verification needs the actual observed scoped Gmail original-export provenance.")
        proof = available_message(private_read(path), recipient=alias(self.config["qa_mailbox"], "heir", self.run_id), label=self.label, not_before=self.artifacts["offline_at"])
        self.save("mailbox", dict(proof, provenance=observed))

    def run(self, stage):
        if self.stop:
            raise Blocked("RECOVERY_LIVE_PREVIOUS_BLOCKED", "An earlier stage is incomplete; preserve this same run.")
        try:
            pending = self.artifacts.get("pending_mutation")
            if pending:
                if pending["name"] in self.artifacts:
                    self.save("pending_mutation", None)  # Success receipt was durable before the interrupted clear.
                else:
                    raise Blocked("RECOVERY_LIVE_MUTATION_UNCERTAIN", "A mutation has uncertain outcome; inspect its actual API state before continuing.")
            # Completed mutation stages are never repeated; critical identity,
            # report and chain bindings are revalidated by downstream stages.
            if stage in ("fixture", "funding") and self.journal.data["stages"].get(stage, {}).get("status") == "passed":
                return
            getattr(self, stage)()
            self.journal.outcome(stage, "passed")
        except Blocked as error:
            self.stop = True
            self.journal.outcome(stage, "failed" if isinstance(error, Failed) else "blocked", error.code)
            raise


def pytest_addoption(parser):
    group = parser.getgroup("recovery-monitoring-live")
    group.addoption("--qa-recovery-live", action="store_true")
    group.addoption("--qa-recovery-live-config")
    group.addoption("--qa-recovery-live-run-dir")
    group.addoption("--qa-recovery-live-binaries")
    group.addoption("--qa-recovery-live-through", choices=STAGES, default="mailbox")


def pytest_configure(config):
    config.addinivalue_line("markers", "recovery_monitoring_live: fresh production Connect QA accounts and real ordinary Testnet4 monitoring")


@pytest.fixture(scope="session")
def live_monitoring(request):
    __tracebackhide__ = True
    if not request.config.getoption("--qa-recovery-live"):
        pytest.skip("Live recovery monitoring is opt-in.")
    directory = request.config.getoption("--qa-recovery-live-run-dir")
    config = request.config.getoption("--qa-recovery-live-config")
    receipt = request.config.getoption("--qa-recovery-live-binaries")
    deadline = request.config.getoption("--qa-deadline")
    if not directory or not config or not receipt or not 1 <= deadline <= 3600:
        pytest.fail("Use the live launcher with private config/run paths and a deadline of 1–3600 seconds.", pytrace=False)
    if getattr(request.config.option, "numprocesses", None) or request.config.getoption("showlocals"):
        pytest.fail("Live recovery requires one serial worker without showlocals.", pytrace=False)
    try:
        runner = LiveMonitoring(json.loads(private_read(config)), directory, receipt, deadline=deadline)
    except Failed as error:
        pytest.fail(error.code + ": " + str(error), pytrace=False)
    except Blocked as error:
        request.config._testnet4_blocked = True
        pytest.skip(error.code + ": " + str(error))
    try:
        yield runner
    finally:
        runner.close()


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    if config.getoption("--qa-recovery-live") and config.getoption("--qa-recovery-live-through") != "mailbox":
        terminalreporter.write_line("LIVE RECOVERY SETUP ONLY — deferred stages are not full live acceptance.")
