"""Adverse live-runner cases with offline service/Keychain doubles only."""
from copy import deepcopy
from email.message import EmailMessage
from email.utils import formatdate
import json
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
    run.journal = SimpleNamespace(data={"stages": {}}, artifact=lambda key, value: run.artifacts.__setitem__(key, deepcopy(value)))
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


def test_signed_helper_failure_blocks_before_root_access(runner, monkeypatch):
    def refused(*args, **kwargs):
        raise live.subprocess.CalledProcessError(2, args[0])
    monkeypatch.setattr(live.subprocess, "run", refused)
    monkeypatch.setattr(live, "Provision", forbidden)
    with pytest.raises(Blocked, match="signed Keychain helper"):
        runner.protected_roots()
    assert not runner.artifacts


def test_aliases_are_fresh_distinct_roles_in_one_mailbox(runner):
    owner = live.alias(runner.config["qa_mailbox"], "owner", runner.run_id)
    heir = live.alias(runner.config["qa_mailbox"], "heir", runner.run_id)
    assert owner != heir and owner.startswith("offlineqa+") and heir.endswith("@gmail.com")
    assert live.alias(runner.config["qa_mailbox"], "owner", "other-run-uuid") != owner


def user_call(run, *, same=False, estate=True, forbid_plan=False):
    def call(method, path, **kwargs):
        assert method == "GET"
        if path == "/user":
            role = kwargs["role"]
            return {"id": 1 if same or role == "owner" else 2, "email_verified": True,
                    "email": live.alias(run.config["qa_mailbox"], role, run.run_id)}
        assert path == "/connect/plan" and not forbid_plan
        return {"data": {"entitlements": {name: estate for name in
                ("recoveryAlerts", "collaborativeInvitations", "inheritanceEscrow")}}}
    return call


def test_fresh_free_owner_blocks_before_keys_fixture_or_funding(runner):
    runner.call = user_call(runner, estate=False)
    runner.protected_roots = forbidden
    with pytest.raises(Blocked, match="lacks actual Estate"):
        runner.fixture()
    assert "wallet" not in runner.artifacts and "cube" not in runner.artifacts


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
    with pytest.raises(Blocked, match="invitation or escrow"):
        runner.fixture()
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
    with pytest.raises(Blocked, match="uncertain outcome"):
        runner.mutate("new-cube", "POST", "/connect/cubes", {})


@pytest.mark.parametrize("pending", [None, {"name": "cube"}])
def test_completed_mutation_does_not_send_again(runner, pending):
    runner.artifacts["cube"] = {"data": {"id": 7}}
    runner.artifacts["pending_mutation"] = pending
    runner.call = forbidden
    assert runner.mutate("cube", "POST", "/connect/cubes", {}) == {"data": {"id": 7}}
    assert runner.artifacts["pending_mutation"] is None


def test_resume_never_restarts_owner_or_recomputes_target(runner):
    runner.artifacts.update(report={"maturity": 200144}, premature_denial=True)
    seen = []
    runner.frozen_report = lambda: seen.append(True)
    runner.native = forbidden
    runner.funding = forbidden
    runner.identities = forbidden
    runner.report()
    assert seen == [True] and runner.artifacts["report"]["maturity"] == 200144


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
    assert len(budgets) == 1 and budgets[0] >= phase_seconds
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
    with pytest.raises(Failed, match="uncertain outcome"):
        runner.report()
    assert runner.artifacts["report_started"] is True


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
    with pytest.raises(Blocked, match="natural deployed sweep"):
        runner.observe()
    assert "released" not in runner.artifacts
    assert runner.artifacts["latest_observation"]["wrong_chain_tips"] == [4000000, 4000000]


def test_ambiguous_explorer_tips_do_not_release(runner, monkeypatch):
    observation(runner, monkeypatch, tips=[200143, 200144], state="available", recoverable=True)
    with pytest.raises(Blocked, match="natural deployed sweep"):
        runner.observe()
    assert "released" not in runner.artifacts


def test_live_heir_decrypt_uses_only_heir_protected_root(runner, monkeypatch):
    observation(runner, monkeypatch, tips=[200144, 200145], state="available", recoverable=True)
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
        assert operation["action"] == "open_descriptor" and "owner_token" not in operation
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
    assert len(result) == 501 and all(row["details"]["cubeId"] == 7 for row in result)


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
    with pytest.raises(Failed):
        live.available_message(original(runner, **kwargs), recipient=live.alias(runner.config["qa_mailbox"], "heir", runner.run_id), label=runner.label, not_before=100)


def test_original_mail_receipt_is_labeled_manual_and_hashed(runner):
    raw = original(runner)
    proof = live.available_message(raw, recipient=live.alias(runner.config["qa_mailbox"], "heir", runner.run_id), label=runner.label, not_before=100)
    assert proof["sha256"] == live.hashlib.sha256(raw).hexdigest()
    assert "manual" in proof["verification"] and "not automated" in proof["verification"]


def test_live_launcher_routes_to_the_native_live_suite_without_local_participant(tmp_path, monkeypatch):
    import ast
    from pathlib import Path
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
                 "os": SimpleNamespace(execv=replace, umask=lambda mode: None, environ={"PYTEST_ADDOPTS": "--showlocals"})}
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
                               env=dict(os.environ, **namespace["os"].environ),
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
        assert "owner_token" not in operation and action != "report"
        if action == "prepare":
            assert operation["owner_key"].startswith("[") and "/48h/1h/0h/2h]tpub" in operation["owner_key"]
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
    assert proof["actions"] == 4 and "no live accounts" in proof["scope"]
