"""Adverse live-runner cases with offline service/Keychain doubles only."""
from copy import deepcopy
from email.message import EmailMessage
from email.utils import formatdate
import json
import uuid
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from harness import recovery_monitoring_live as live
from harness.state import Blocked, Failed


@pytest.fixture
def runner(tmp_path):
    run = live.LiveMonitoring.__new__(live.LiveMonitoring)
    run.config = {"version": 1, "qa_mailbox": "offlineqa@gmail.com", "signup_codes": str(tmp_path / "codes.json"),
                  "mail_original": str(tmp_path / "alert.eml"), "mail_provenance": str(tmp_path / "mail.json")}
    run.artifacts = {}
    def artifact(key, value):
        run.artifacts[key] = deepcopy(value)
        run.journal.save()
    def outcome(stage, status, code=""):
        run.journal.data["stages"][stage] = {"status": status, "code": code}
        run.journal.save()
    run.journal = SimpleNamespace(data={"stages": {}, "artifacts": run.artifacts}, save=lambda: None,
                                  artifact=artifact, outcome=outcome)
    run.directory = tmp_path
    run.profile = tmp_path / "protected-keys"
    run.profile.mkdir(mode=0o700)
    run.receipt = {"source": "offline-source", "sha256": "offline-hash"}
    run.run_id = "e2e00000-0000-4000-8000-000000000001"
    run.label = "QA T4 recovery " + run.run_id[:12]
    run.deadline = 0
    run.stop = False
    return run


def forbidden(*args, **kwargs):
    pytest.fail("This operation must not reach a native process or service")


@pytest.mark.parametrize("damage", [None, "bytes", "source", "path", "symlink"])
def test_resume_uses_only_original_verified_archive(tmp_path, monkeypatch, damage):
    directory = tmp_path / "run"
    directory.mkdir(mode=0o700)
    source = "offline-source"
    binary = directory / ("monitoring-native-" + source)
    binary.write_bytes(b"original participant")
    binary.chmod(0o700)
    receipt = {"version": 1, "source": source, "binary": str(binary), "sha256": live.file_hash(binary)}
    if damage == "bytes":
        binary.write_bytes(b"replaced participant")
    elif damage == "source":
        receipt["source"] = "other-head"
    elif damage == "path":
        receipt["binary"] = str(tmp_path / "other-binary")
    elif damage == "symlink":
        original = directory / "original"
        binary.rename(original)
        binary.symlink_to(original)
    receipt_path = directory / ("native-build-" + source + ".json")
    live.atomic_write(receipt_path, json.dumps(receipt).encode())
    monkeypatch.setattr(live, "source_binding", lambda root: source)
    monkeypatch.setattr(live, "git", lambda *args: source)
    monkeypatch.setattr(live.subprocess, "run", forbidden)
    seen = []
    monkeypatch.setattr(live, "native_crypto_canary", lambda record, path: seen.append(record) or {"passed": True})
    if damage:
        with pytest.raises(Failed):
            live.build_live(tmp_path, directory)
        assert not seen
    else:
        assert live.build_live(tmp_path, directory) == receipt_path
        assert seen == [receipt]
        assert binary.read_bytes() == b"original participant"


def test_config_refuses_endpoint_override(runner):
    with pytest.raises(Failed, match="version1"):
        live.validate_config(dict(runner.config, connect_rest="http://local.fake"))


def signup_fixture(run):
    live.atomic_write(run.account_path("heir"), b"{}")
    live.atomic_write(run.config["signup_codes"], json.dumps({"version": 1, "run_id": run.run_id,
                                                           "codes": {"owner": "123456"}}).encode())
    run.identities = lambda: None


def test_rejected_signup_resends_same_account_once_then_accepts_new_code(runner):
    signup_fixture(runner)
    calls = []
    def call(method, path, body, **kwargs):
        calls.append((path, body))
        if path.endswith("verify-otp"):
            if body["otp"] == "123456":
                raise live.RequestRejected(method, path, 401, 200, "OTP_INVALID")
            return {"user": {"email": body["email"]}, "token": "offline"}
        return {"ok": True}
    runner.call = call
    with pytest.raises(Blocked) as error: runner.accounts()
    assert type(error.value) is Blocked
    assert runner.artifacts["pending_mutation"] is None
    for _ in range(2):
        with pytest.raises(Blocked) as error: runner.accounts()
        assert type(error.value) is Blocked
    assert [path for path, _ in calls] == ["/auth/signup/request-otp", "/auth/signup/verify-otp", "/auth/resend-otp"]
    assert calls[-1][1] == {"email": live.alias(runner.config["qa_mailbox"], "owner", runner.run_id), "otp_type": "signup_otp"}
    live.atomic_write(runner.config["signup_codes"], json.dumps({"version": 1, "run_id": runner.run_id,
                                                              "codes": {"owner": "654321"}}).encode())
    runner.accounts()
    runner.accounts()
    assert len(calls) == 4
    assert runner.account_path("owner").exists()


@pytest.mark.parametrize("failure", ["unavailable", "other-rejection"])
def test_unknown_signup_outcome_keeps_intent_and_never_resends(runner, failure):
    signup_fixture(runner)
    runner.artifacts["owner_signup_requested"] = {"ok": True}
    calls = []
    def call(method, path, body, **kwargs):
        calls.append(path)
        if failure == "unavailable": raise Blocked("OFFLINE", "unknown outcome")
        raise live.RequestRejected(method, path, 403, 200, "OTHER")
    runner.call = call
    with pytest.raises((Blocked, Failed)): runner.accounts()
    assert runner.artifacts["pending_mutation"]["name"] == "owner_signup_verified"
    with pytest.raises(Blocked): runner.accounts()
    assert calls == ["/auth/signup/verify-otp"]
    assert not runner.artifacts.get("owner_signup_resend_needed")


@pytest.mark.parametrize("height", [200000, 200001])
def test_explorers_must_agree_on_confirmation_height(monkeypatch, height):
    from harness import clients
    transactions = iter([{"txid": "offline", "status": {"confirmed": True, "block_hash": "same", "block_height": h}}
                         for h in (200000, height)])
    monkeypatch.setattr(clients, "http", lambda url, **kwargs: clients.GENESIS.encode() if url.endswith("/block-height/0")
                        else json.dumps(next(transactions)).encode())
    if height != 200000:
        with pytest.raises(Blocked) as error: clients.public_transaction("offline")
        assert type(error.value) is Blocked
    else:
        assert clients.public_transaction("offline")["status"]["block_height"] == height


def test_signed_helper_failure_blocks_before_root_access(runner, monkeypatch):
    def refused(*args, **kwargs):
        raise live.subprocess.CalledProcessError(2, args[0])
    monkeypatch.setattr(live.subprocess, "run", refused)
    monkeypatch.setattr(live, "Provision", forbidden)
    with pytest.raises(Blocked, match="signed Keychain helper") as error:
        runner.protected_roots()
    assert type(error.value) is Blocked
    assert not runner.artifacts


def test_aliases_are_fresh_distinct_roles_in_one_mailbox(runner):
    owner = live.alias(runner.config["qa_mailbox"], "owner", runner.run_id)
    heir = live.alias(runner.config["qa_mailbox"], "heir", runner.run_id)
    assert owner != heir
    assert owner.startswith("offlineqa+")
    assert heir.endswith("@gmail.com")
    assert live.alias(runner.config["qa_mailbox"], "owner", "other-run-uuid") != owner


def user_call(run, *, same=False, estate=True, forbid_plan=False):
    def call(method, path, **kwargs):
        assert method == "GET"
        if path == "/user":
            role = kwargs["role"]
            return {"id": 1 if same or role == "owner" else 2, "email_verified": True,
                    "email": live.alias(run.config["qa_mailbox"], role, run.run_id)}
        assert path == "/connect/plan"
        assert not forbid_plan
        return {"data": {"entitlements": {name: estate for name in
                ("recoveryAlerts", "collaborativeInvitations", "inheritanceEscrow")}}}
    return call


def test_fresh_free_owner_blocks_before_keys_fixture_or_funding(runner):
    runner.call = user_call(runner, estate=False)
    runner.protected_roots = forbidden
    with pytest.raises(Blocked, match="lacks actual Estate") as error:
        runner.fixture()
    assert type(error.value) is Blocked
    assert "wallet" not in runner.artifacts
    assert "cube" not in runner.artifacts


@pytest.mark.parametrize("missing", ["collaborativeInvitations", "inheritanceEscrow"])
def test_alert_entitlement_alone_cannot_provision_live_heir_fixture(runner, missing):
    actual_call = user_call(runner)
    def call(method, path, **kwargs):
        result = actual_call(method, path, **kwargs)
        if path == "/connect/plan":
            result["data"]["entitlements"][missing] = False
        return result
    runner.call = call
    runner.protected_roots = forbidden
    with pytest.raises(Blocked, match="invitation or escrow") as error:
        runner.fixture()
    assert type(error.value) is Blocked
    assert not runner.artifacts.get("cube")


def test_one_inbox_must_still_produce_distinct_api_users(runner):
    runner.call = user_call(runner, same=True)
    with pytest.raises(Failed, match="distinct API users"):
        runner.identities()


def test_owner_plan_lapse_does_not_add_a_new_live_release_gate(runner):
    runner.artifacts["report"] = {"maturity": 200144}
    runner.call = user_call(runner, forbid_plan=True)
    runner.identities()
    assert runner.artifacts["users"] == {"owner": 1, "heir": 2}


def test_uncertain_mutation_is_not_retried(runner):
    runner.artifacts["pending_mutation"] = {"name": "cube"}
    runner.call = forbidden
    with pytest.raises(Blocked, match="uncertain outcome") as error:
        runner.mutate("new-cube", "POST", "/connect/cubes", {})
    assert type(error.value) is Blocked


@pytest.mark.parametrize("pending", [None, {"name": "cube"}])
def test_completed_mutation_does_not_send_again(runner, pending):
    runner.artifacts["cube"] = {"data": {"id": 7}}
    runner.artifacts["pending_mutation"] = pending
    runner.call = forbidden
    assert runner.mutate("cube", "POST", "/connect/cubes", {}) == {"data": {"id": 7}}
    assert runner.artifacts["pending_mutation"] is None


def test_resume_never_restarts_owner_or_recomputes_target(runner):
    runner.artifacts.update(report={"maturity": 200144}, premature_denial=True, frozen_reports=[], offline_at=1)
    seen = []
    runner.frozen_report = lambda: seen.append(True)
    runner.native = forbidden
    runner.funding = forbidden
    runner.identities = forbidden
    runner.report()
    assert seen == [True]
    assert runner.artifacts["report"]["maturity"] == 200144


@pytest.mark.parametrize("action,phase_seconds", [("report", 300), ("prepare", 1)])
def test_native_parent_allows_report_phases_without_relaxing_other_operations(runner, monkeypatch, action, phase_seconds):
    # Three Connect reads, scan and heartbeat can use 270s before startup/stop.
    # Model a healthy 300s report without sleeping or accessing live services.
    runner.receipt["binary"] = str(runner.directory / "offline-native")
    monkeypatch.setattr(live, "file_hash", lambda path: "offline-hash")
    budgets = []
    class Child:
        pid = 123
        returncode = 0
        def communicate(self, payload, timeout):
            budgets.append(timeout)
            if timeout < phase_seconds:
                raise live.subprocess.TimeoutExpired("offline-native", timeout)
            request = json.loads(payload)
            live.atomic_write(runner.directory / ("native-" + request["nonce"] + ".json"),
                              json.dumps({"nonce": request["nonce"], "result": {"finished": True}}).encode())
        def poll(self):
            return self.returncode
    monkeypatch.setattr(live.subprocess, "Popen", lambda *args, **kwargs: Child())
    assert runner.native({"action": action}) == {"finished": True}
    assert len(budgets) == 1
    assert budgets[0] >= phase_seconds
    if action != "report":
        assert budgets == [240]
    assert runner.artifacts["native_processes"][-1]["exited"]


def test_uncertain_owner_report_still_refuses_automatic_restart(runner):
    runner.artifacts.update(report_started=True, funding={"height": 200000})
    runner.identities = lambda: None
    runner.funding = lambda: None
    runner.tips = lambda: [200001, 200001]
    runner.audit = lambda action: []
    runner.native = forbidden
    with pytest.raises(Blocked, match="no confirmed successful process proof") as error:
        runner.report()
    assert type(error.value) is Blocked
    assert runner.artifacts["report_started"] is True


def completed_owner(runner, monkeypatch):
    source, nonce = "a" * 40, str(uuid.uuid4())
    binary = runner.directory / ("monitoring-native-" + source)
    binary.write_bytes(b"offline source-bound participant")
    binary.chmod(0o700)
    checksum = live.file_hash(binary)
    live.atomic_write(runner.directory / ("native-build-" + source + ".json"),
                      json.dumps({"version": 1, "source": source, "binary": str(binary), "sha256": checksum}).encode())
    funding = {"height": 200000, "value": 10000, "outpoint": "b" * 64 + ":0", "block_hash": "d" * 64}
    report = {"reported": True, "network": "bitcoin-testnet4", "cube_id": 7, "cube_uuid": runner.run_id,
              "tip": 200001, "tip_hash": "c" * 64, "funding_height": funding["height"],
              "funding_value": funding["value"], "funding_outpoint": funding["outpoint"], "maturity": 200144,
              "funding_block_hash": funding["block_hash"]}
    path = runner.directory / ("native-" + nonce + ".json")
    live.atomic_write(path, json.dumps({"nonce": nonce, "result": report}).encode())
    process = {"nonce": nonce, "action": "report", "source": source, "binary_sha256": checksum,
               "exited": True, "returncode": 0, "exited_at": 1234.0}
    runner.artifacts.update(report_started=True, native_processes=[process], funding=funding, cube={"data": {"id": 7}})
    runner.native = runner.identities = runner.funding = forbidden
    runner.verify_funding = lambda: None
    runner.audit = lambda action: [{"id": 91, "details": {"network": "bitcoin-testnet4"}}]
    runner.premature_baseline = lambda: runner.save("premature_denial", True)
    monkeypatch.setattr(live, "http", lambda url: report["tip_hash"].encode())
    return process, report, path


@pytest.mark.parametrize("legacy", [(), ("report",), ("report", "frozen_reports")])
def test_successful_exit_reply_recovers_without_owner_even_from_partial_legacy_checkpoint(runner, monkeypatch, legacy):
    process, report, _ = completed_owner(runner, monkeypatch)
    for name in legacy:
        runner.artifacts[name] = report if name == "report" else [{"id": 91, "details": {"network": "bitcoin-testnet4"}}]
    snapshots = []
    runner.journal.save = lambda: snapshots.append(deepcopy(runner.artifacts))
    runner.report()
    assert runner.artifacts["report"] == report
    assert runner.artifacts["offline_at"] == process["exited_at"]
    assert runner.artifacts["frozen_reports"][0]["id"] == 91
    if not legacy:
        assert all(all(key in row for key in ("frozen_reports", "offline_at")) for row in snapshots if "report" in row)


@pytest.mark.parametrize("phase", ["explorer", "audit", "publication"])
def test_completed_report_resumes_verification_after_interruption_without_moving_offline_time(runner, monkeypatch, phase):
    _, report, _ = completed_owner(runner, monkeypatch)
    durable = deepcopy(runner.artifacts)
    broken = True
    def save():
        nonlocal durable
        if phase == "publication" and broken and "report" in runner.artifacts:
            raise OSError("offline interrupted checkpoint")
        durable = deepcopy(runner.artifacts)
    runner.journal.save = save
    def request(url):
        if phase == "explorer" and broken:
            raise Blocked("OFFLINE_EXPLORER", "offline explorer unavailable")
        return report["tip_hash"].encode()
    monkeypatch.setattr(live, "http", request)
    def audit(action):
        if phase == "audit" and broken:
            raise Blocked("OFFLINE_AUDIT", "offline audit unavailable")
        return [{"id": 91, "details": {"network": "bitcoin-testnet4"}}]
    runner.audit = audit
    with pytest.raises((Blocked, OSError)):
        runner.report()
    # Model loading the last atomic on-disk snapshot after the crash.
    runner.artifacts.clear()
    runner.artifacts.update(durable)
    assert "report_candidate" in runner.artifacts
    assert "report" not in runner.artifacts
    broken = False
    runner.report()
    assert runner.artifacts["report"] == report
    assert runner.artifacts["offline_at"] == 1234.0


@pytest.mark.parametrize("damage", ["no_exit", "nonzero", "reply_missing", "nonce", "funding", "archive"])
def test_missing_or_changed_success_proof_never_restarts_owner(runner, monkeypatch, damage):
    process, report, path = completed_owner(runner, monkeypatch)
    expected = Blocked
    if damage == "no_exit": process["exited"] = False
    if damage == "nonzero": process["returncode"] = 1
    if damage == "reply_missing": path.unlink()
    if damage == "nonce":
        live.atomic_write(path, json.dumps({"nonce": str(uuid.uuid4()), "result": report}).encode())
        expected = Failed
    if damage == "funding":
        report["funding_height"] += 1
        live.atomic_write(path, json.dumps({"nonce": process["nonce"], "result": report}).encode())
        expected = Failed
    if damage == "archive":
        (runner.directory / ("monitoring-native-" + process["source"])).write_bytes(b"changed")
        expected = Failed
    with pytest.raises(expected) as error:
        runner.report()
    assert type(error.value) is expected
    assert runner.artifacts["report_started"]


def test_auth_failure_before_native_report_does_not_publish_report_intent(runner):
    runner.artifacts.update(funding={"height": 200000, "value": 10000, "outpoint": "offline:0", "block_hash": "d" * 64},
                            wallet={"descriptor": "offline"}, cube={"data": {"id": 7}},
                            vault={"data": {"id": 8}}, users={"owner": 1})
    runner.identities = runner.funding = lambda: None
    runner.tips = lambda: [200001, 200001]
    runner.audit = lambda action: []
    def refresh(role):
        raise Blocked("OFFLINE_REFRESH", "offline refresh throttled")
    runner.account = refresh
    runner.native = forbidden
    with pytest.raises(Blocked): runner.report()
    assert "report_started" not in runner.artifacts


def test_owned_native_timeout_records_blocked_and_stops_later_stages(runner, monkeypatch):
    runner.artifacts["report_started"] = True
    runner.receipt["binary"] = str(runner.directory / "offline-native")
    monkeypatch.setattr(live, "file_hash", lambda path: "offline-hash")
    class Child:
        pid = 123
        returncode = None
        def communicate(self, payload, timeout): raise live.subprocess.TimeoutExpired("offline", timeout)
        def poll(self): return self.returncode
        def wait(self, timeout): self.returncode = -9; return self.returncode
    child = Child()
    monkeypatch.setattr(live.subprocess, "Popen", lambda *args, **kwargs: child)
    monkeypatch.setattr(live.os, "getpgid", lambda pid: pid)
    killed = []
    monkeypatch.setattr(live.os, "killpg", lambda pid, sig: killed.append(pid))
    runner.report = lambda: runner.native({"action": "report"})
    with pytest.raises(Blocked) as error: runner.run("report")
    assert type(error.value) is Blocked
    assert killed == [123]
    assert runner.stop
    assert runner.journal.data["stages"]["report"]["status"] == "blocked"
    assert runner.artifacts["report_started"]
    assert runner.artifacts["native_processes"][-1]["exited"]


def test_changed_report_invalidates_offline_acceptance(runner):
    runner.artifacts.update(frozen_reports=[{"id": 1}], premature_denial=True)
    runner.audit = lambda action: [{"id": 1}, {"id": 2}]
    with pytest.raises(Failed, match="after shutdown"):
        runner.frozen_report()


def observation(runner, monkeypatch, *, tips, state, recoverable):
    runner.artifacts["report"] = {"maturity": 200144}
    runner.frozen_report = lambda: None
    runner.verify_funding = lambda: None
    runner.tips = lambda: tips
    runner.discovery = lambda: {"role": "keyholder", "monitoringLevel": "full", "state": state, "recoverable": recoverable}
    runner.native = forbidden
    runner.call = forbidden
    monkeypatch.setattr(live, "http", lambda url: b"4000000")


def test_real_chain_before_maturity_never_releases(runner, monkeypatch):
    observation(runner, monkeypatch, tips=[200140, 200141], state="available", recoverable=True)
    with pytest.raises(Failed, match="below maturity"):
        runner.observe()


def test_natural_block_or_sweep_wait_is_blocked_not_passed(runner, monkeypatch):
    observation(runner, monkeypatch, tips=[200140, 200140], state="approaching", recoverable=False)
    with pytest.raises(Blocked, match="natural deployed sweep") as error:
        runner.observe()
    assert type(error.value) is Blocked
    assert error.value.code == "RECOVERY_LIVE_WAIT"
    assert "released" not in runner.artifacts
    assert runner.artifacts["latest_observation"]["wrong_chain_tips"] == [4000000, 4000000]


def test_ambiguous_explorer_tips_do_not_release(runner, monkeypatch):
    observation(runner, monkeypatch, tips=[200143, 200144], state="available", recoverable=True)
    with pytest.raises(Blocked, match="straddle maturity") as error:
        runner.observe()
    assert type(error.value) is Blocked
    assert error.value.code == "RECOVERY_LIVE_TIMING_UNCERTAIN"
    assert "released" not in runner.artifacts


def test_live_heir_decrypt_uses_only_heir_protected_root(runner, monkeypatch):
    observation(runner, monkeypatch, tips=[200144, 200145], state="available", recoverable=True)
    # Both tip reads must show maturity before release can pass.
    tips = iter(([200144, 200144], [200144, 200145]))
    runner.tips = lambda: next(tips)
    envelope = {"keyholderKeyId": 42, "ciphertext": "offline-ciphertext"}
    runner.artifacts.update(cube={"data": {"id": 7}}, heir_key={"data": {"id": 42}},
                            sealed_descriptor={"envelope": envelope, "plaintext_sha256": "offline-plaintext"})
    runner.audit = lambda action: [{"id": 99, "details": {"escrowCount": 1}}]
    calls = []
    def roots(roles):
        calls.append(roles)
        assert roles == ("heir",)
        return {"heir": SimpleNamespace(get_privkey_from_path=lambda path: b"\x01" * 32)}
    runner.protected_roots = roots
    runner.call = lambda method, path, role: {"data": {"envelopes": [dict(envelope, harmless_metadata=True)]}}
    def native(operation):
        assert operation["action"] == "open_descriptor"
        assert "owner_token" not in operation
        return {"plaintext_sha256": "offline-plaintext"}
    runner.native = native
    runner.observe()
    assert calls == [("heir",)]
    assert runner.artifacts["heir_decryption"]["plaintext_sha256"] == "offline-plaintext"


def test_missing_protected_root_after_wallet_exposure_never_regenerates(runner, monkeypatch):
    import bip32  # Initialize its public secp context before trapping seed generation.
    assert bip32.BIP32
    runner.artifacts.update(wallet={"descriptor": "offline-wallet"}, users={"owner": 1, "heir": 2})
    monkeypatch.setattr(live.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(returncode=0))
    monkeypatch.setattr(live, "private_read", lambda path: json.dumps({"head": "offline-source", "provision_sha256": "offline-hash"}).encode())
    monkeypatch.setattr(live, "file_hash", lambda path: "offline-hash")
    monkeypatch.setattr(live.os, "urandom", forbidden)
    class Store:
        def __init__(self, *args):
            pass
        def call(self, action, **kwargs):
            assert action == "secret_get"
            return {"value": None}
    monkeypatch.setattr(live, "Provision", Store)
    with pytest.raises(Failed, match="do not regenerate"):
        runner.protected_roots()


def test_audit_reads_all_pages_and_filters_exact_cube(runner):
    runner.artifacts["cube"] = {"data": {"id": 7}}
    rows = [{"id": index, "details": {"cubeId": 7 if index % 2 else 9}} for index in range(1, 1002)]
    offsets = []
    def call(method, path):
        query = parse_qs(urlsplit(path).query)
        offset = int(query["offset"][0]); offsets.append(offset)
        return {"auditLogs": rows[offset:offset + 1000], "limit": 1000, "offset": offset, "total": 1001}
    runner.call = call
    result = runner.audit("vault_heartbeat_reported")
    assert offsets == [0, 1000]
    assert len(result) == 501
    assert all(row["details"]["cubeId"] == 7 for row in result)


def test_audit_refuses_a_truncated_page(runner):
    runner.artifacts["cube"] = {"data": {"id": 7}}
    runner.call = lambda method, path: {"auditLogs": [], "total": 1, "limit": 1000, "offset": 0}
    with pytest.raises(Failed, match="did not finish"):
        runner.audit("vault_heartbeat_reported")


def original(run, *, recipient=None, subject=None, at=200):
    message = EmailMessage()
    message["To"] = recipient or live.alias(run.config["qa_mailbox"], "heir", run.run_id)
    message["From"] = "COINCUBE <test@example.invalid>"
    message["Subject"] = subject or "Recovery path open — " + run.label
    message["Date"] = formatdate(at, usegmt=True)
    message["Message-ID"] = "<offline-only@example.invalid>"
    message.set_content(run.label + " — retrieve your recovery material")
    return message.as_bytes()


@pytest.mark.parametrize("change", ["wrong-heir", "otp", "old"])
def test_other_mail_cannot_satisfy_live_delivery(runner, change):
    kwargs = {"recipient": "other@example.invalid"} if change == "wrong-heir" else ({"subject": "Your signup OTP"} if change == "otp" else {"at": 50})
    raw = original(runner, **kwargs)
    recipient = live.alias(runner.config["qa_mailbox"], "heir", runner.run_id)
    with pytest.raises(Failed):
        live.available_message(raw, recipient=recipient, label=runner.label, not_before=100)


def test_original_mail_receipt_is_labeled_manual_and_hashed(runner):
    raw = original(runner)
    proof = live.available_message(raw, recipient=live.alias(runner.config["qa_mailbox"], "heir", runner.run_id), label=runner.label, not_before=100)
    assert proof["sha256"] == live.hashlib.sha256(raw).hexdigest()
    assert "manual" in proof["verification"]
    assert "not automated" in proof["verification"]


def test_live_launcher_routes_to_the_native_live_suite_without_local_participant(tmp_path, monkeypatch):
    import ast
    import os
    from pathlib import Path
    monkeypatch.setenv("PYTEST_ADDOPTS", "-m 'not recovery_monitoring_live'")
    script = Path(__file__).parents[1] / "run"
    tree = ast.parse(script.read_text())
    block = next(node for node in tree.body if isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
                 and isinstance(node.test.left, ast.Constant) and node.test.left.value == "--qa-recovery-live")
    code = compile(ast.Module(body=[block], type_ignores=[]), str(script), "exec")
    receipt = tmp_path / "native-build.json"
    builds = []
    monkeypatch.setattr(live, "build_live", lambda root, directory: builds.append((root, directory)) or receipt)
    class ExecIntercept(Exception):
        def __init__(self, argv): self.argv = argv
    def replace(executable, argv): raise ExecIntercept(argv)
    venv = Path("/offline/pinned-venv")
    args = ["--qa-recovery-live", "--qa-recovery-live-config", "/private/config.json",
            "--qa-recovery-live-run-dir", str(tmp_path), "--qa-recovery-live-through", "accounts"]
    namespace = {"sys": SimpleNamespace(argv=[str(script), *args], prefix=str(venv), path=[]), "Path": Path,
                 "root": script.parent, "venv": venv, "python": venv / "bin/python", "__file__": str(script),
                 "os": SimpleNamespace(execv=replace, umask=lambda mode: None, environ=dict(os.environ))}
    with pytest.raises(ExecIntercept) as selected:
        exec(code, namespace)
    assert builds == [(script.parent.parent.parent, tmp_path)]
    assert str(script.parent / "test_recovery_monitoring_live.py") in selected.value.argv
    assert "harness.recovery_monitoring_live" in selected.value.argv
    assert "--qa-api-checkout" not in selected.value.argv
    assert "PYTEST_ADDOPTS" not in namespace["os"].environ
    assert namespace["os"].environ["PYTHONPATH"] == str(script.parent)
    # Run the actual new interpreter import/collection from the repository root;
    # an in-process sys.path insertion does not survive execv.
    import os
    import subprocess
    import sys
    collected = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q",
                                "-p", "harness.recovery_monitoring_live",
                                str(script.parent / "test_recovery_monitoring_live.py")],
                               cwd=script.parent.parent.parent,
                               env=namespace["os"].environ,
                               capture_output=True, text=True, timeout=30)
    assert collected.returncode == 0, collected.stdout + collected.stderr
    assert "6 tests collected" in collected.stdout
    builds.clear()
    namespace["sys"].argv.append("-l")
    with pytest.raises(SystemExit, match="without showlocals"):
        exec(code, namespace)
    assert builds == []


def test_canary_uses_real_pinned_bip32_origins_but_never_owner_report(tmp_path, monkeypatch):
    requests = []
    def native(self, operation):
        requests.append(operation)
        action = operation["action"]
        assert "owner_token" not in operation
        assert action != "report"
        if action == "prepare":
            assert operation["owner_key"].startswith("[")
            assert "/48h/1h/0h/2h]tpub" in operation["owner_key"]
            assert operation["owner_key"] != operation["heir_key"]
            return {"descriptor": "offline-native-placeholder", "csv": 144, "cube_encryption_path": "7000'/1'/0'"}
        if action == "seal_xpub":
            return {"envelope": {"ephemeralPubkey": "02" + "11" * 32}}
        if action == "seal_descriptor":
            return {"envelope": {"ciphertext": "offline-placeholder"}, "plaintext_sha256": "offline-plaintext"}
        assert action == "open_descriptor"
        return {"plaintext_sha256": "offline-plaintext"}
    monkeypatch.setattr(live.LiveMonitoring, "native", native)
    proof = live.native_crypto_canary({"source": "offline-source", "sha256": "offline-binary"}, tmp_path / "canary")
    assert [request["action"] for request in requests] == ["prepare", "seal_xpub", "seal_descriptor", "open_descriptor"]
    assert proof["actions"] == 4
    assert "no live accounts" in proof["scope"]


def test_source_change_never_publishes_an_unverified_native_archive(tmp_path, monkeypatch):
    source = "a" * 40
    artifact = tmp_path / "built-native"
    artifact.write_bytes(b"participant")
    directory = tmp_path / "run"
    dirty = True
    monkeypatch.setattr(live, "source_binding", lambda root: source)
    monkeypatch.setattr(live, "git", lambda root, *args: (" M changed.rs" if dirty else "") if args[0] == "status" else source)
    def build(*args, **kwargs):
        row = {"reason": "compiler-artifact", "executable": str(artifact),
               "target": {"name": "coincube_gui"}, "profile": {"test": True}}
        kwargs["stdout"].write(json.dumps(row).encode() + b"\n")
    monkeypatch.setattr(live.subprocess, "run", build)
    monkeypatch.setattr(live, "native_crypto_canary", lambda *args: {"passed": True})
    with pytest.raises(Failed, match="Source changed"):
        live.build_live(tmp_path, directory)
    assert not (directory / ("monitoring-native-" + source)).exists()
    assert not (directory / ("native-build-" + source + ".json")).exists()
    dirty = False
    receipt = live.build_live(tmp_path, directory)
    assert json.loads(live.private_read(receipt))["sha256"] == live.file_hash(artifact)


@pytest.mark.parametrize("mutation", [False, True])
def test_connect_body_timeout_is_blocked_and_preserves_mutation_intent(runner, mutation):
    class Response:
        code = 200
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def read(self, limit): raise TimeoutError("offline body timeout")
    runner.http = SimpleNamespace(open=lambda *args, **kwargs: Response())
    if mutation:
        with pytest.raises(Blocked) as error:
            runner.mutate("offline-create", "POST", "/offline", {}, role=None)
    else:
        with pytest.raises(Blocked) as error:
            runner.call("GET", "/offline", role=None)
    assert type(error.value) is Blocked
    assert error.value.code == "RECOVERY_LIVE_SERVICE"
    if mutation:
        assert runner.artifacts["pending_mutation"]["name"] == "offline-create"


def session(run, role, generation, *, expiry=0):
    import base64
    claims = base64.urlsafe_b64encode(json.dumps({"exp": expiry}).encode()).decode().rstrip("=")
    return {"token": generation + "." + claims + ".offline", "refresh_token": generation + "-refresh",
            "user": {"email": live.alias(run.config["qa_mailbox"], role, run.run_id)}}


def test_refresh_intent_recognizes_durable_replacement_before_next_expiry(runner, monkeypatch):
    original = session(runner, "owner", "first")
    replacement = session(runner, "owner", "second")
    third = session(runner, "owner", "third", expiry=10**12)
    live.atomic_write(runner.account_path("owner"), json.dumps(original).encode())
    runner.call = lambda *args, **kwargs: replacement
    durable = {}
    def save():
        nonlocal durable
        if runner.artifacts.get("owner_refresh_pending") is False:
            raise OSError("offline interrupt after session replacement")
        durable = deepcopy(runner.artifacts)
    runner.journal.save = save
    with pytest.raises(OSError): runner.account("owner")
    assert json.loads(live.private_read(runner.account_path("owner"))) == replacement
    runner.artifacts.clear(); runner.artifacts.update(durable)
    assert "first-refresh" not in json.dumps(durable)
    runner.journal.save = lambda: None
    runner.call = lambda *args, **kwargs: third
    assert runner.account("owner") == third
    assert runner.artifacts["owner_refresh_pending"] is False


def test_refresh_intent_for_unchanged_session_remains_blocked(runner):
    account = session(runner, "owner", "first")
    live.atomic_write(runner.account_path("owner"), json.dumps(account).encode())
    runner.artifacts["owner_refresh_pending"] = {"session_sha256": live.digest({key: account[key] for key in ("token", "refresh_token")})}
    runner.call = forbidden
    with pytest.raises(Blocked) as error: runner.account("owner")
    assert type(error.value) is Blocked
    assert error.value.code == "RECOVERY_LIVE_AUTH_UNCERTAIN"


def test_failed_pid_checkpoint_still_kills_and_reaps_owned_child(runner, monkeypatch):
    runner.receipt["binary"] = str(runner.directory / "offline-native")
    monkeypatch.setattr(live, "file_hash", lambda path: "offline-hash")
    class Child:
        pid, returncode = 123, None
        def poll(self): return self.returncode
        def wait(self, timeout): self.returncode = -9
        def communicate(self, *args, **kwargs): pytest.fail("PID save failed before payload")
    child = Child()
    monkeypatch.setattr(live.subprocess, "Popen", lambda *args, **kwargs: child)
    monkeypatch.setattr(live.os, "getpgid", lambda pid: pid)
    killed = []
    monkeypatch.setattr(live.os, "killpg", lambda pid, sig: killed.append(pid))
    original_save = runner.save
    def save(key, value):
        if key == "native_processes" and value[-1].get("pid") and not value[-1].get("exited"):
            raise OSError("offline PID save failure")
        return original_save(key, value)
    runner.save = save
    with pytest.raises(OSError): runner.native({"action": "report"})
    assert killed == [123]
    assert child.returncode == -9
    assert runner.artifacts["native_processes"][-1]["exited"]


def test_definitive_launch_failure_allows_retry_without_uncertain_owner(runner, monkeypatch):
    runner.receipt["binary"] = str(runner.directory / "missing-native")
    runner.artifacts["report_started"] = True
    monkeypatch.setattr(live, "file_hash", lambda path: "offline-hash")
    def launch(*args, **kwargs): raise FileNotFoundError("offline executable missing")
    monkeypatch.setattr(live.subprocess, "Popen", launch)
    with pytest.raises(Blocked) as error: runner.native({"action": "report"})
    assert type(error.value) is Blocked
    assert error.value.code == "RECOVERY_LIVE_NATIVE_LAUNCH"
    assert runner.artifacts["native_processes"][-1]["launch_failed"]
    assert runner.artifacts["report_started"] is False
    assert runner.report_candidate() is None


@pytest.mark.parametrize("published", [False, True])
def test_accounts_resume_completed_owner_proof_without_any_authentication(runner, monkeypatch, published):
    _, report, _ = completed_owner(runner, monkeypatch)
    if published: runner.artifacts["report"] = report
    runner.account = runner.call = forbidden
    runner.accounts()
    assert "report_candidate" in runner.artifacts


def test_report_revalidates_funding_before_publishing_success(runner, monkeypatch):
    completed_owner(runner, monkeypatch)
    def changed(): raise Failed("RECOVERY_LIVE_REORG", "offline changed funding block")
    runner.verify_funding = changed
    with pytest.raises(Failed, match="changed funding block"): runner.report()
    assert "report" not in runner.artifacts
    assert "offline_at" not in runner.artifacts


def test_partial_report_recovery_never_replaces_existing_frozen_audit(runner, monkeypatch):
    _, report, _ = completed_owner(runner, monkeypatch)
    original = [{"id": 91, "details": {"network": "bitcoin-testnet4"}}]
    runner.artifacts.update(report=report, frozen_reports=deepcopy(original))
    runner.audit = lambda action: [{"id": 92, "details": {"network": "bitcoin-testnet4"}}]
    with pytest.raises(Failed, match="Previously frozen"): runner.report()
    assert runner.artifacts["frozen_reports"] == original
    assert "offline_at" not in runner.artifacts


def test_split_confirmation_view_blocks_without_claiming_reorg(runner, monkeypatch):
    funding = {"outpoint": "b" * 64 + ":0", "value": 10000, "height": 200000, "block_hash": "d" * 64}
    runner.artifacts.update(funding=funding, wallet={"receive_address": "offline"})
    monkeypatch.setattr(live, "Explorer", lambda: SimpleNamespace(utxos=lambda address: [("b" * 64, 0, 10000)]))
    monkeypatch.setattr(live, "public_transaction", lambda txid: {"status": {"confirmed": False}})
    with pytest.raises(Blocked) as error: runner.verify_funding()
    assert type(error.value) is Blocked
    assert error.value.code == "RECOVERY_LIVE_FUNDING_VIEW"


@pytest.mark.parametrize("before,after", [
    ([200143, 200143], [200144, 200144]),
    ([200143, 200143], [200143, 200144]),
    ([200143, 200144], [200144, 200144]),
    ([200143, 200144], [200143, 200144]),
    ([200144, 200144], [200143, 200144]),
])
def test_discovery_straddling_maturity_is_unresolved_not_accepted(runner, monkeypatch, before, after):
    observation(runner, monkeypatch, tips=[], state="available", recoverable=True)
    tips = iter((before, after))
    runner.tips = lambda: next(tips)
    with pytest.raises(Blocked) as error: runner.observe()
    assert type(error.value) is Blocked
    assert error.value.code == "RECOVERY_LIVE_TIMING_UNCERTAIN"
    assert "released" not in runner.artifacts
    assert "heir_decryption" not in runner.artifacts


def test_new_native_report_request_includes_pinned_funding_block(runner):
    runner.artifacts.update(funding={"height": 200000, "value": 10000, "outpoint": "offline:0", "block_hash": "d" * 64},
                            wallet={"descriptor": "offline"}, cube={"data": {"id": 7}},
                            vault={"data": {"id": 8}}, users={"owner": 1})
    runner.identities = runner.funding = lambda: None
    runner.tips = lambda: [200001, 200001]
    runner.audit = lambda action: []
    runner.account = lambda role: {"token": "offline-owner"}
    class ReachedNative(Exception): pass
    def native(operation):
        assert operation["funding_block_hash"] == "d" * 64
        assert operation["funding"] == {"height": 200000, "value": 10000, "outpoint": "offline:0"}
        raise ReachedNative
    runner.native = native
    with pytest.raises(ReachedNative): runner.report()


def test_native_report_reply_must_match_pinned_funding_block(runner, monkeypatch):
    process, report, path = completed_owner(runner, monkeypatch)
    report["funding_block_hash"] = "e" * 64
    live.atomic_write(path, json.dumps({"nonce": process["nonce"], "result": report}).encode())
    with pytest.raises(Failed, match="public funding"): runner.report()
    assert "report" not in runner.artifacts


@pytest.mark.parametrize("pending", [{}, [], None, 0, "", {"session_sha256": "invalid"}])
def test_malformed_refresh_intent_never_retries_expired_session(runner, pending):
    account = session(runner, "owner", "first")
    live.atomic_write(runner.account_path("owner"), json.dumps(account).encode())
    runner.artifacts["owner_refresh_pending"] = pending
    runner.call = forbidden
    with pytest.raises(Blocked) as error:
        runner.account("owner")
    assert type(error.value) is Blocked
    assert error.value.code == "RECOVERY_LIVE_AUTH_UNCERTAIN"


@pytest.mark.parametrize("case,keychains,expected_id,expect_create", [
    ("existing_testnet4", [{"id": 11, "network": "testnet4", "noOfKeys": 0}], 11, False),
    ("unlocked_empty", [{"id": 22, "network": "", "noOfKeys": 0}], 22, False),
    ("mainnet_only", [{"id": 33, "network": "mainnet", "noOfKeys": 0}], 44, True),
])
def test_fixture_heir_keychain_never_calls_retired_network_switch(runner, monkeypatch, case, keychains, expected_id, expect_create):
    runner.identities = lambda: None
    root = SimpleNamespace(
        get_xpub_from_path=lambda path: "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwbptfnP4r7oK4hP2wV7g5L8k7Q9V9m4f8b2a1c3d5e7f9g1h3j5k7m9n1p3",
        get_pubkey_from_path=lambda path: b"\x02" + b"\x11" * 32,
    )
    runner.protected_roots = lambda: {"owner": root, "heir": root}
    monkeypatch.setattr(live, "root_fingerprint", lambda r: "aabbccdd")
    runner.native = lambda op: (
        {"csv": live.CSV, "receive_address": "tb1qoffline", "cube_encryption_path": "m/7000'/1'/0'", "descriptor": "wsh(offline)"}
        if op["action"] == "prepare"
        else {"envelope": {"scheme": "s", "ephemeralPubkey": "e", "nonce": "n", "ciphertext": "c"}}
    )
    calls = []
    def call(method, path, body=None, **kwargs):
        calls.append((method, path, body, kwargs))
        assert path != "/keychains/active/network"
        if method == "POST" and path == "/connect/cubes":
            return {"data": {"id": 7}}
        if method == "GET" and path == "/connect/cubes/7":
            return {"data": {"uuid": runner.run_id, "network": "testnet4", "name": runner.label}}
        if method == "POST" and path == "/connect/invites":
            return {"data": {"id": 9}}
        if method == "GET" and path == "/keychains":
            return {"data": {"keychains": keychains}}
        if method == "POST" and path == "/keychains":
            assert body == {"name": runner.label + " heir testnet4", "network": "testnet4"}
            assert kwargs.get("role") == "heir"
            assert kwargs.get("status") == 201
            return {"data": {"id": 44, "network": "testnet4", "noOfKeys": 0}}
        if method == "POST" and path == "/keys":
            assert body["keychainId"] == expected_id
            return {"data": {"id": 55}}
        return {"data": {}}
    runner.call = call
    runner.discovery = lambda: {"role": "keyholder", "monitoringLevel": "full", "recoverable": False}
    runner.fixture()
    post_keychains = [c for c in calls if c[0] == "POST" and c[1] == "/keychains"]
    assert len(post_keychains) == (1 if expect_create else 0)
    assert not any("/keychains/active" in c[1] for c in calls)
