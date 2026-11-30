"""Source-backed V3 adapter boundaries. No device, network or credential I/O."""
from copy import deepcopy
import json
from types import SimpleNamespace
from xml.etree import ElementTree

import pytest

from harness.phone import Phone
from harness.onboarding import Onboarding
from harness import provisioning
from harness.state import Blocked, Failed


PROCESS = {"pid": 42, "bundle_id": "io.coincube.keychainApp"}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("V3 self-tests cannot use external I/O")
    monkeypatch.setattr(provisioning, "http", refuse)
    monkeypatch.setattr(provisioning.subprocess, "run", refuse)
    monkeypatch.setattr("harness.phone.time.sleep", lambda _: None)


def journal(artifacts=None):
    result = SimpleNamespace(data={"artifacts": deepcopy(artifacts or {})})
    result.artifact = lambda name, value: result.data["artifacts"].__setitem__(name, deepcopy(value))
    return result


def phone(views):
    p = Phone(SimpleNamespace(), 51)
    p.labels = lambda: set(views[0])
    return p


def review_xml(rows, fee=1000, *, details=(), network="Testnet4"):
    root = ElementTree.Element("Application", visible="true")
    for texts in [("Network fee", f"{fee:,} sats"), ("Network", network), *rows, *details]:
        row = ElementTree.SubElement(root, "Other", visible="true", label="\n".join(texts))
        for text in texts:
            ElementTree.SubElement(row, "StaticText", visible="true", label=text)
    return ElementTree.tostring(root, encoding="unicode")


@pytest.mark.parametrize("labels,buttons,expected", [
    ({"More"}, 1, True), ({"More", "Back"}, 1, False),
    ({"More", "Back, More"}, 1, False), ({"More", "Enter your PIN"}, 1, False),
    ({"More", "Create key"}, 1, False), ({"More"}, 0, False), ({"More"}, 2, False),
])
def test_v3_home_is_actual_button_not_more_heading_or_modal(labels, buttons, expected):
    p = phone([labels])
    p.driver.find_elements = lambda *a: [object()] * buttons
    assert p.public_home(labels) is expected


def test_v3_back_navigation_never_approves_or_restarts():
    p = phone([])
    views = iter([{"Account", "Back, More"}, {"Account", "Back, More"},
                  {"More", "Back"}, {"More", "Back"}, {"More", "Back"}, {"More"}, {"More"}])
    p.labels = lambda: next(views)
    p.public_home = lambda labels: labels == {"More"}
    p.matching_buttons = lambda _: [object()]
    clicks = []
    p.click = clicks.append
    p.restore_navigation()
    assert clicks == ["Back, More", "Back"]


@pytest.mark.parametrize("caption,labels,code", [
    (0, {"QA Cube, Testnet4"}, None), (1, {"QA Cube, mainnet"}, "PHONE_NETWORK"),
    (2, {"QA Cube, Testnet4"}, "PHONE_CUBE"),
])
def test_neighbour_label_is_not_current_caption_and_wrong_network_refuses(caption, labels, code):
    p = phone([])
    p.driver.find_elements = lambda *a: [object()] * caption
    if code:
        with pytest.raises(Blocked) as error:
            p.current_v3_cube("QA Cube", labels)
        assert error.value.code == code
    else:
        assert not p.current_v3_cube("QA Cube", labels)


@pytest.mark.parametrize("count,purpose", [("1 of 6 digits entered", True),
                                           (None, True), ("0 of 6 digits entered", False)])
def test_v3_creation_pin_requires_visible_exact_zero_and_purpose(count, purpose):
    labels = {"Enter your PIN"}
    if count:
        labels.add(count)
    if purpose:
        labels.add("Create a key on this phone")
    p = phone([labels])
    p.matching_controls = lambda _: [object()]
    with pytest.raises(Blocked, match="visibly empty"):
        p.require_v3_empty_key_pin()


def test_v3_creation_dispatch_is_durable_and_does_not_edit_name_or_replay_pin():
    j = journal()
    clicks = []
    p = SimpleNamespace(device_digest="device", select_v3_cube=lambda *a, **k: None, process_identity=lambda: PROCESS,
                        require_v3_empty_key_pin=lambda **k: None, restore_navigation=lambda: None)
    def click(label):
        if label == "Create key":
            assert j.data["artifacts"]["phone_key_creation_started"] is True
        clicks.append(label)
    p.click = click
    o = Onboarding(p, None, "account", 1)
    answers = iter([{"Create key", "This key is made on Testnet4."}, {"Enter your PIN"}, {"Key added"}])
    o.wait = lambda *a: next(answers)
    o.pin_attempt = lambda _: "123456"  # Synthetic, never a stored/live PIN.
    o.create_v3_key("QA Cube", "key:QA run", j)
    assert clicks == ["Add your key", "Create key", *"123456", "Done"]
    assert j.data["artifacts"]["phone_key_pin_entered"] is True
    answers = iter([{"Create key", "This key is made on Testnet4."}, {"Enter your PIN"}])
    with pytest.raises(Blocked) as error:
        o.create_v3_key("QA Cube", "key:QA run", j)
    assert error.value.code == "KEY_PIN_UNCERTAIN"
    assert clicks.count("1") == 1


def queue_phone():
    p = phone([])
    p.process_identity = lambda: dict(PROCESS)
    p.public_home = lambda labels: "More" in labels
    p.current_v3_cube = lambda *a: True
    p.matching_controls = lambda label: [object()]
    p.matching_buttons = lambda label: [object()]
    p.strict = SimpleNamespace(require_delivery=lambda *a: None)
    j = journal({"cube_name": "QA Cube", "cube_id": 7, "cube_uuid": "uuid",
                 "phone_validation": {"source": "v3_cube_ui_api", "process": PROCESS,
                     "cube_name": "QA Cube", "cube_id": 7, "cube_uuid": "uuid"}})
    j.data["artifacts"]["strict_request"] = {"binding": {"phone_validation": deepcopy(j.data["artifacts"]["phone_validation"])}}
    views = iter([{"More", "Review"}, {"Approve this payment?", "Back"}, {"Pending Requests"}])
    p.labels = lambda: next(views)
    return p, j


def test_candidate_review_back_only_opens_queue_never_authorizes_approval():
    p, j = queue_phone()
    clicks = []
    def click(label, **kwargs):
        assert j.data["artifacts"]["v3_queue_entry"]["phase"] == (
            "review_dispatched" if label == "Review" else "back_dispatched")
        clicks.append(label)
    p.click = click
    p.open_v3_queue("request", "session", j, 5, before_queue=lambda: True)
    assert clicks == ["Review", "Back"]
    assert j.data["artifacts"]["v3_queue_entry"]["phase"] == "completed"
    with pytest.raises(Blocked, match="cannot replay"):
        p.open_v3_queue("request", "session", j, 5, before_queue=lambda: True)


@pytest.mark.parametrize("failure", ["delivery", "process", "cube", "back", "lost_back", "deadline"])
def test_queue_guards_fail_without_approval_or_pin(failure):
    p, j = queue_phone()
    clicks = []
    p.click = lambda label, **kwargs: clicks.append(label)
    if failure == "delivery":
        p.strict.require_delivery = lambda *a: (_ for _ in ()).throw(Blocked("STRICT_DELIVERY", "missing"))
    if failure == "process":
        p.process_identity = lambda: {**PROCESS, "pid": 99}
    if failure == "cube":
        p.current_v3_cube = lambda *a: False
    if failure == "back":
        p.matching_controls = lambda _: [object(), object()]
    if failure == "lost_back":
        def click(label, **kwargs):
            clicks.append(label)
            if label == "Back":
                raise Blocked("TRANSPORT", "uncertain")
        p.click = click
    with pytest.raises(Blocked):
        p.open_v3_queue("request", "session", j, 0 if failure == "deadline" else 5, before_queue=lambda: True)
    assert all(c in {"Review", "Back"} for c in clicks)
    if failure == "lost_back":
        assert j.data["artifacts"]["v3_queue_entry"]["phase"] == "back_dispatched"


def test_blocking_remote_precheck_consumes_original_queue_interval(monkeypatch):
    p, j = queue_phone()
    elapsed = [0.0]
    monkeypatch.setattr("harness.phone.time.monotonic", lambda: elapsed[0])
    actions = []
    p.click = lambda *a, **k: actions.append(a)
    def remote():
        elapsed[0] = 6.0
        return True
    with pytest.raises(Blocked) as error:
        p.open_v3_queue("request", "session", j, 5, before_queue=remote)
    assert error.value.code == "REQUEST_DELIVERY"
    assert actions == [] and "v3_queue_entry" not in j.data["artifacts"]


def test_missing_remote_pending_guard_or_swapped_cube_proof_blocks_before_dispatch():
    p, j = queue_phone()
    p.click = lambda *a, **k: pytest.fail("No dispatch without unchanged proof")
    with pytest.raises(Blocked):
        p.open_v3_queue("request", "session", j, 5, before_queue=None)
    j.data["artifacts"]["phone_validation"]["network"] = "mainnet"
    with pytest.raises(Blocked):
        p.open_v3_queue("request", "session", j, 5, before_queue=lambda: True)


def test_v3_amount_and_grouped_address_keep_every_digit_and_unit():
    values = Phone.v3_review_values({"10,000 sats", "tb1q abcd", "0.0001 BTC"})
    assert Phone.v3_amount_values(10000) & values
    assert "tb1qabcd" in values
    assert not Phone.v3_amount_values(10001) & values


def test_v3_wrong_note_never_approves_or_requests_pin():
    p = phone([{"Pending Requests", "another request"}])
    p.strict = SimpleNamespace(require_delivery=lambda *a: None)
    p.public_home = lambda _: False
    actions = []
    p.click = p.click_line = actions.append
    with pytest.raises(Blocked) as error:
        p.approve("request", {"outputs": []}, 1000, None, journal(), 0,
                  session_id="session", before_approve=lambda: True, before_pin=lambda: True,
                  pin_provider=lambda: pytest.fail("No credential before exact note"))
    assert error.value.code == "REQUEST_DELIVERY" and actions == []


def test_v3_exact_note_then_exact_formatted_review_still_checks_before_approve():
    p = phone([])
    views = iter([{"Testnet4 QA request"}, {"Approve this payment?", "Testnet4", "1,000 sats",
        "10,000 sats", "99,000 sats", "tb1q aa", "tb1q bb"}])
    p.labels = lambda: next(views)
    p.strict = SimpleNamespace(require_delivery=lambda *a: None)
    p.matching_controls = lambda _: []
    p.process_identity = lambda: dict(PROCESS)
    p.driver.page_source = review_xml([("Output 1", "tb1q aa", "10,000 sats"),
                                      ("Output 2", "tb1q bb", "99,000 sats")])
    actions = []
    p.click = p.click_line = actions.append
    p.approve("request", {"outputs": [{"address": "tb1qaa", "sats": 10000},
        {"address": "tb1qbb", "sats": 99000}]}, 1000, None, journal(), 1,
        session_id="session", before_approve=lambda: False, before_pin=lambda: True,
        pin_provider=lambda: pytest.fail("Remote pending guard refused"))
    assert actions == ["Testnet4 QA request"]


@pytest.mark.parametrize("wrong", ["fee", "amount", "address"])
def test_v3_exact_note_does_not_excuse_wrong_payment_details(wrong):
    p = phone([])
    review = {"Approve this payment?", "Testnet4", "1,000 sats", "10,000 sats", "tb1q aa"}
    old, new = {"fee": ("1,000 sats", "1,001 sats"), "amount": ("10,000 sats", "10,001 sats"),
                "address": ("tb1q aa", "tb1q ab")}[wrong]
    review.remove(old)
    review.add(new)
    views = [{"Testnet4 QA request"}]
    p.labels = lambda: views.pop(0) if views else review
    p.strict = SimpleNamespace(require_delivery=lambda *a: None)
    p.matching_controls = lambda _: []
    p.driver.execute_script = lambda *a: None
    p.process_identity = lambda: dict(PROCESS)
    p.driver.page_source = review_xml([("tb1q ab" if wrong == "address" else "tb1q aa",
        "10,001 sats" if wrong == "amount" else "10,000 sats")], fee=1001 if wrong == "fee" else 1000)
    actions = []
    p.click = p.click_line = actions.append
    with pytest.raises(Failed) as error:
        p.approve("request", {"outputs": [{"address": "tb1qaa", "sats": 10000}]}, 1000,
            None, journal(), 1, session_id="session", before_approve=lambda: True,
            before_pin=lambda: True, pin_provider=lambda: pytest.fail("Wrong review must never request a PIN"))
    assert error.value.code == "PHONE_REVIEW" and actions == ["Testnet4 QA request"]


def test_qa51_signing_still_requires_original_session_empty_markers():
    labels = {"Enter PIN", "signing-pin-session:session", "signing-pin-entry:empty"}
    p = phone([labels])
    p.matching_controls = lambda _: [object()]
    p.require_empty_pin("session")
    labels.remove("signing-pin-entry:empty")
    labels.add("0 of 6 digits entered")  # Production sheet text is no QA probe substitute.
    with pytest.raises(Blocked) as error:
        p.require_empty_pin("session")
    assert error.value.code == "PIN_SESSION"


@pytest.mark.parametrize("initial", ["0", "1", "unknown"])
def test_visibility_switch_is_exact_and_never_network_proof(initial):
    p = phone([{"Advanced", "Test network Cubes"}])
    values = [initial]
    changes = []
    def toggle():
        changes.append(True)
        values[0] = "1"
    p.driver.find_elements = lambda *a: [SimpleNamespace(get_attribute=lambda _: values[0], click=toggle)]
    actions = []
    p.click = actions.append
    p.go_home = lambda: actions.append("home")
    if initial == "unknown":
        with pytest.raises(Blocked):
            p.ensure_v3_testnet_visibility()
        assert changes == []
    else:
        p.ensure_v3_testnet_visibility()
        assert changes == ([True] if initial == "0" else [])
        assert actions == ["More", "Advanced", "home"]


@pytest.fixture
def runner(tmp_path, monkeypatch):
    config = {"version": 2, "account_email": "qa@example.invalid", "profile_dir": str(tmp_path / "profile"),
              "connect_rest": provisioning.REST, "connect_grpc": provisioning.GRPC,
              "ios": {"minimum_build": 51}, "amount_sats": 10000, "fee_sats": 1000}
    r = provisioning.FreshRunner(config, tmp_path / "run", deadline=0)
    r.phone = SimpleNamespace(v3=True, build=51, device_digest="device", process_identity=lambda: dict(PROCESS))
    for name, value in {"cube_name": "QA Cube", "cube_id": 7, "cube_uuid": r.run_id,
                        "account_identity": "account"}.items():
        r.pin_artifact(name, value)
    r.require_v3_cube_validation = lambda: None
    r.account = {"email": "qa@example.invalid", "tokens": {"access_token": "synthetic"}}
    r.account_user_id = 98
    r.capacity_plan = {"success": True, "data": {"entitlements": {"personalKeyLimit": 10}}}
    r.capacity_chains = {"success": True, "data": {"count": 1, "keychains": [
        {"id": 5, "userId": 98, "network": "testnet4", "noOfKeys": 0, "keyLimit": 10}]}}
    def api(url, **kwargs):
        assert kwargs["headers"]["Authorization"] == "Bearer synthetic"
        if url.endswith("/connect/plan"):
            return json.dumps(r.capacity_plan).encode()
        assert url.endswith("/keychains")  # No global active network or POST.
        return json.dumps(r.capacity_chains).encode()
    monkeypatch.setattr(provisioning, "http", api)
    r.finish_deferred_phone_attempt = lambda _: None
    def create(*args):
        r.journal.artifact("phone_key_creation_started", True)
    r.onboarding = SimpleNamespace(create_v3_key=create, reconcile_pin=lambda _: None)
    yield r
    r.close()


def key():
    return {"id": 8, "name": "Generated phone name", "cubeId": 7, "network": "testnet4", "status": "active",
            "keychainId": 5,
            "fingerprint": "deadbeef", "derivationPath": "m/48'/1'/0'/2'"}


def test_generated_name_is_adopted_only_by_unique_new_id_and_cube_identity(runner):
    rows = iter([[{**key(), "id": 1}], [{**key(), "id": 1}, key()]])
    runner.keys = lambda: next(rows)
    runner.stage_v3_phone_key()
    assert runner.artifacts["target_key_id"] == "8"
    assert runner.phone_key_label() == "Generated phone name"
    assert runner.artifacts["baseline_key_ids"] == ["1"]
    # Same generated label on a pre-existing key is not an identity collision.


@pytest.mark.parametrize("change", [{"cubeId": 9}, {"keychainId": 6}, {"network": "mainnet"}, {"fingerprint": "bad"},
                                    {"derivationPath": "m/44'/1'/0'/0'"}, {"status": "inactive"}, "extra"])
def test_new_key_delta_refuses_wrong_identity_and_concurrent_extra_creation(runner, change):
    new = key()
    if isinstance(change, dict):
        new.update(change)
    rows = iter([[], [new] + ([{**key(), "id": 9}] if change == "extra" else [])])
    runner.keys = lambda: next(rows)
    with pytest.raises(Failed):
        runner.stage_v3_phone_key()
    assert "target_key_id" not in runner.artifacts


def test_missing_new_key_never_replays_create_on_resume(runner):
    runner.keys = lambda: []
    creates = []
    original = runner.onboarding.create_v3_key
    def create(*args):
        creates.append(True)
        original(*args)
    runner.onboarding.create_v3_key = create
    for _ in range(2):
        with pytest.raises(Blocked, match="unresolved"):
            runner.stage_v3_phone_key()
    assert creates == [True]


@pytest.mark.parametrize("mutation", [None, {"network": "mainnet"}, {"uuid": "other"},
                                      {"userId": 99}, {"id": 99}, "duplicate", "shared_name", "cleaned_name"])
def test_cube_network_proof_requires_exact_owned_api_identity_and_visible_context(runner, monkeypatch, mutation):
    runner.account = {"tokens": {"access_token": "synthetic"}}
    runner.account_user_id = 98
    row = {"name": "QA Cube", "id": 7, "uuid": runner.run_id, "userId": 98,
           "status": "active", "network": "testnet4"}
    if isinstance(mutation, dict):
        row.update(mutation)
    rows = [row, deepcopy(row)] if mutation == "duplicate" else [row]
    def reply(url, **kwargs):
        data = rows
        if url.endswith("shared-with-me"):
            data = [{**row, "id": 99, "uuid": "shared"}] if mutation in ("shared_name", "cleaned_name") else []
            if mutation == "cleaned_name":
                data[0]["name"] = "QA\u200b Cube"
        return json.dumps({"success": True, "data": data}).encode()
    monkeypatch.setattr(provisioning, "http", reply)
    visible = []
    runner.phone.check_fixture = lambda *a: visible.append(True)
    runner.journal.artifact("phone_account_validation", {"account": "account", "device": "device",
        "process": PROCESS, "source": "v3_account_ui"})
    if mutation is None:
        runner.validate_v3_cube()
        provisioning.FreshRunner.require_v3_cube_validation(runner)
        runner.phone.process_identity = lambda: {**PROCESS, "pid": 43}
        with pytest.raises(Failed, match="exact account"):
            provisioning.FreshRunner.require_v3_cube_validation(runner)
        assert visible == [True]
    else:
        with pytest.raises(Blocked):
            runner.validate_v3_cube()
        assert visible == [] and "phone_validation" not in runner.artifacts


def test_v3_missing_cube_proof_blocks_before_any_funding_or_request(runner, monkeypatch):
    from types import MethodType
    runner.require_v3_cube_validation = MethodType(provisioning.FreshRunner.require_v3_cube_validation, runner)
    actions = []
    monkeypatch.setattr(provisioning.native_recovery, "gate", lambda *_: actions.append("native"))
    for action in (runner.stage_funding, runner.stage_request):
        with pytest.raises(Failed, match="exact account"):
            action()
    assert actions == []


def test_v3_old_creation_or_target_cannot_be_retrofitted(runner):
    runner.keys = lambda: []
    runner.journal.artifact("target_key_id", "8")
    with pytest.raises(Failed, match="older key attempt"):
        runner.stage_v3_phone_key()


def test_v3_vault_uses_explicit_sealed_mode_not_plaintext_export(runner):
    rows = iter([[], [key()]])
    runner.keys = lambda: next(rows)
    runner.stage_v3_phone_key()
    runner.ensure_phone_key_attachment = lambda: None
    calls = []
    def call(action, **fields):
        calls.append((action, fields))
        return {"vault_id": 1, "descriptor_id": "descriptor", "descriptor_file": "public", "receive_address": "address"}
    runner.provision = SimpleNamespace(call=call)
    runner.phone.check_fixture = lambda *a: None
    runner.stage_vault_creation()
    fields = calls[0][1]
    assert "phone_key_file" not in fields
    assert fields["phone_key_enrollment"]["mode"] == "fresh_cube_v3"
    assert fields["phone_key_enrollment"]["key_id"] == "8"
    assert fields["phone_key_enrollment"]["cube_uuid"] == runner.run_id
    assert len(fields["phone_key_enrollment"]["phone_context_sha256"]) == 64


@pytest.mark.parametrize("phase", ["More", "Account", "Advanced", "Back", "Back, More"])
def test_public_navigation_uses_actual_button_not_decorative_alias(phase):
    p = phone([])
    p.labels = lambda: set()
    taps = []
    p.matching_controls = lambda _: pytest.fail("Public V3 navigation must select Buttons only")
    p.matching_buttons = lambda _: [SimpleNamespace(click=lambda: taps.append(phase))]
    p.click(phase)
    assert taps == [phase]
    p.matching_buttons = lambda _: [object(), object()]
    with pytest.raises(Blocked) as error:
        p.click(phase)
    assert error.value.code == "PHONE_SELECTOR" and "public_v3=" in str(error.value)


@pytest.mark.parametrize("blocking", ["journal", "lookup"])
def test_original_queue_deadline_includes_journal_and_control_lookup(monkeypatch, blocking):
    p, j = queue_phone()
    now = [0.0]
    monkeypatch.setattr("harness.phone.time.monotonic", lambda: now[0])
    taps = []
    element = SimpleNamespace(click=lambda: taps.append(True))
    if blocking == "journal":
        save = j.artifact
        def delayed(name, value):
            save(name, value)
            now[0] = 6
        j.artifact = delayed
    def lookup(_):
        if blocking == "lookup":
            now[0] = 6
        return [element]
    p.matching_buttons = lookup
    with pytest.raises(Blocked):
        p.open_v3_queue("request", "session", j, 5, before_queue=lambda: True)
    assert taps == []


def test_selector_context_never_echoes_arbitrary_or_pin_labels(monkeypatch):
    p = phone([])
    p.labels = lambda: set()
    p.matching_controls = lambda _: [object(), object()]
    for label in ("1", "private@example.invalid", "arbitrary-private-value"):
        with pytest.raises(Blocked) as error:
            p.click(label)
        assert label not in str(error.value) and "public_v3=" not in str(error.value)


@pytest.mark.parametrize("mutation", ["account", "network", "duplicate", "limit", "plan", "mixed", "count", "bool"])
def test_fresh_capacity_real_contract_refuses_unverified_state(runner, mutation):
    row = runner.capacity_chains["data"]["keychains"][0]
    keys = []
    if mutation == "account": row["userId"] = 99
    if mutation == "network": row["network"] = "mainnet"
    if mutation == "duplicate":
        runner.capacity_chains["data"]["keychains"].append({**row, "id": 6})
        runner.capacity_chains["data"]["count"] = 2
    if mutation == "limit": row["noOfKeys"] = row["keyLimit"]
    if mutation == "plan": runner.capacity_plan["data"] = {}
    if mutation == "mixed": keys = [{**key(), "keychainId": 6}]
    if mutation == "count": runner.capacity_chains["data"]["count"] = 2
    if mutation == "bool": row["id"] = True
    with pytest.raises(Blocked):
        runner.require_v3_creation_capacity(keys)


def test_fresh_capacity_needs_no_prior_signer_or_active_network(runner):
    assert runner.require_v3_creation_capacity([]) == 5
    row = runner.capacity_chains["data"]["keychains"][0]
    row["network"] = ""
    assert runner.require_v3_creation_capacity([]) == 5
    row["noOfKeys"] = 1
    with pytest.raises(Blocked): runner.require_v3_creation_capacity([])


def test_creation_binding_and_baseline_are_one_atomic_checkpoint(runner, monkeypatch):
    before = deepcopy(runner.journal.data)
    runner.keys = lambda: []
    snapshots = []
    def interrupted():
        snapshots.append(deepcopy(runner.journal.data))
        raise OSError("synthetic interruption before replace")
    monkeypatch.setattr(runner.journal, "save", interrupted)
    with pytest.raises(OSError): runner.stage_v3_phone_key()
    assert set(snapshots[0]["artifacts"]) >= {"v3_key_creation", "baseline_key_ids"}
    assert runner.journal.data == before
    assert "phone_key_creation_started" not in runner.artifacts


def test_existing_baseline_cannot_be_replaced(runner):
    runner.journal.artifact("baseline_key_ids", ["999"])
    runner.keys = lambda: []
    with pytest.raises(Failed): runner.stage_v3_phone_key()
    assert "v3_key_creation" not in runner.artifacts


def test_non_strict_account_receipt_requires_same_before_after_process(runner):
    runner.strict = None
    runner.deferred_phone_purpose = None
    runner.onboarding.setup = lambda: None
    runner.phone.check_account = lambda _: None
    processes = iter([PROCESS, {**PROCESS, "pid": 43}])
    runner.phone.process_identity = lambda: next(processes)
    with pytest.raises(Failed) as error: runner.stage_phone_setup()
    assert error.value.code == "PHONE_PROCESS" and "phone_account_validation" not in runner.artifacts


@pytest.mark.parametrize("mutation", [None, "swap", "wrong_detail", "duplicate", "fee_total", "crossframe"])
def test_review_rows_pair_outputs_and_only_join_proven_change_by_position(mutation):
    outputs = [{"address": "tb1qrecipient", "sats": 10000}, {"address": "tb1qchange", "sats": 99000}]
    rows = [("Output 1", "tb1qrecipient", "10,000 sats"), ("Output 2", "Back to this Vault", "99,000 sats")]
    details = [("Output 2 goes back to this Vault at", "tb1qchange")]
    if mutation == "swap": rows = [("Output 1", "tb1qrecipient", "99,000 sats"), ("Output 2", "Back to this Vault", "10,000 sats")]
    if mutation == "wrong_detail": details = [("Output 1 goes back to this Vault at", "tb1qchange")]
    if mutation == "duplicate": rows.append(rows[0])
    xml = review_xml(rows, details=details)
    if mutation == "fee_total": xml = xml.replace("Network fee", "Leaving this Vault")
    p = phone([])
    p.process_identity = lambda: dict(PROCESS)
    p.driver = SimpleNamespace(page_source=xml)
    if mutation in ("swap", "wrong_detail", "duplicate"):
        with pytest.raises(Failed): p.read_v3_review(outputs, 1000, {})
    elif mutation == "fee_total": assert not p.read_v3_review(outputs, 1000, {})
    elif mutation == "crossframe":
        observed = {}
        assert p.read_v3_review(outputs, 1000, observed)
        p.driver.page_source = xml.replace("99,000 sats", "98,000 sats")
        with pytest.raises(Failed): p.read_v3_review(outputs, 1000, observed)
    else: assert p.read_v3_review(outputs, 1000, {})


def test_review_button_can_coexist_with_non_route_approval_alert():
    p, j = queue_phone()
    views = iter([{"More", "Review", "A payment needs your approval"}, {"Approve this payment?", "Back"}, {"Pending Requests"}])
    p.labels = lambda: next(views)
    actions = []
    p.click = lambda label, **_: actions.append(label)
    p.open_v3_queue("request", "session", j, 5, before_queue=lambda: True)
    assert actions == ["Review", "Back"]


@pytest.mark.parametrize("changed", [None, "process", "api", "proof"])
def test_strict_resumed_cube_validation_never_navigates(runner, monkeypatch, changed):
    row = {"id": 7, "uuid": runner.run_id, "name": "QA Cube", "userId": 98, "network": "testnet4", "status": "active"}
    def api(url, **_):
        return json.dumps({"success": True, "data": [] if url.endswith("shared-with-me") else [row]}).encode()
    monkeypatch.setattr(provisioning, "http", api)
    runner.phone.check_fixture = lambda *_: pytest.fail("No navigation after strict request")
    validation = {**runner.phone_validation_identity(), "source": "v3_cube_ui_api", "cube_id": 7,
                  "cube_uuid": runner.run_id, "cube_name": "QA Cube", "process": dict(PROCESS)}
    runner.journal.artifact("phone_validation", validation)
    runner.journal.artifact("strict_request", {"binding": {"phone_validation": deepcopy(validation)}})
    runner.require_v3_cube_validation = lambda: provisioning.FreshRunner.require_v3_cube_validation(runner)
    runner.strict = SimpleNamespace(requested=True)
    if changed == "process": runner.phone.process_identity = lambda: {**PROCESS, "pid": 43}
    if changed == "api": row["network"] = "mainnet"
    if changed == "proof": runner.artifacts["strict_request"]["binding"]["phone_validation"]["cube_id"] = 8
    if changed:
        with pytest.raises(Blocked): runner.validate_v3_cube()
    else: runner.validate_v3_cube()


def test_capacity_after_baseline_never_calls_cleanup(runner, monkeypatch):
    runner.config['qa_cleanup'] = {'version': 1, 'preserve_runs': []}
    runner.keys = lambda: []
    runner.journal.artifact('baseline_key_ids', [])
    monkeypatch.setattr(provisioning.qa_cleanup, 'reconcile_capacity', lambda _: pytest.fail('No cleanup after baseline'))
    monkeypatch.setattr(provisioning.qa_cleanup, 'ensure_capacity', lambda _: pytest.fail('No cleanup after baseline'))
    row = runner.capacity_chains['data']['keychains'][0]
    row['noOfKeys'] = row['keyLimit']
    with pytest.raises(Blocked) as error: runner.preflight_capacity()
    assert error.value.code == 'SIGNER_LIMIT'


def test_single_output_cannot_join_unrelated_address_and_amount_nodes():
    p = phone([])
    p.process_identity = lambda: dict(PROCESS)
    root = ElementTree.fromstring(review_xml([]))
    ElementTree.SubElement(root, 'Other', visible='true', label='tb1qrecipient')
    ElementTree.SubElement(root, 'Other', visible='true', label='10,000 sats')
    p.driver = SimpleNamespace(page_source=ElementTree.tostring(root, encoding='unicode'))
    assert not p.read_v3_review([{'address': 'tb1qrecipient', 'sats': 10000}], 1000, {})


@pytest.mark.parametrize('invalid', ['plan_limit', 'plan_type', 'chains_type', 'empty'])
def test_fresh_capacity_missing_or_untyped_contract_refuses(runner, invalid):
    if invalid == 'plan_limit': runner.capacity_plan['data']['entitlements']['personalKeyLimit'] = 0
    if invalid == 'plan_type': runner.capacity_plan = []
    if invalid == 'chains_type': runner.capacity_chains = []
    if invalid == 'empty': runner.capacity_chains['data'] = {'count': 0, 'keychains': []}
    with pytest.raises(Blocked): runner.require_v3_creation_capacity([])


@pytest.mark.parametrize('changed', [None, 'stage', 'account', 'process', 'pinned'])
def test_postrequest_prepin_setup_reuses_only_passed_same_process_proof(runner, changed):
    observed = []
    runner.strict = SimpleNamespace(requested=True, observe=lambda: observed.append(True))
    runner.onboarding.setup = lambda: pytest.fail('No post-request setup UI')
    runner.phone.check_account = lambda *_: pytest.fail('No post-request account UI')
    runner.require_v3_cube_validation = lambda: provisioning.FreshRunner.require_v3_cube_validation(runner)
    validation = {**runner.phone_validation_identity(), 'source': 'v3_cube_ui_api', 'cube_id': 7,
                  'cube_uuid': runner.run_id, 'cube_name': 'QA Cube', 'process': dict(PROCESS)}
    runner.journal.artifact('phone_validation', validation)
    runner.journal.artifact('phone_account_validation', {'account': 'account', 'device': 'device', 'process': dict(PROCESS), 'source': 'v3_account_ui'})
    runner.journal.artifact('strict_request', {'binding': {'phone_validation': deepcopy(validation)}})
    runner.journal.data['stages']['phone_setup'] = {'status': 'passed'}
    if changed == 'stage': runner.journal.data['stages']['phone_setup']['status'] = 'blocked'
    if changed == 'account': runner.artifacts['phone_account_validation']['account'] = 'other'
    if changed == 'process': runner.phone.process_identity = lambda: {**PROCESS, 'pid': 43}
    if changed == 'pinned': runner.artifacts['strict_request']['binding']['phone_validation']['cube_id'] = 8
    before = deepcopy(runner.artifacts)
    if changed:
        with pytest.raises(Failed): runner.stage_phone_setup()
    else: runner.stage_phone_setup()
    assert observed == [True] and runner.artifacts == before


def test_created_key_reconciliation_does_not_require_another_free_slot(runner):
    runner.keys = lambda: []
    with pytest.raises(Blocked): runner.stage_v3_phone_key()
    assert runner.artifacts['phone_key_creation_started'] is True
    runner.keys = lambda: [key()]
    runner.capacity_chains['data']['keychains'][0]['noOfKeys'] = 10
    runner.onboarding.create_v3_key = lambda *_: pytest.fail('No repeated creation')
    runner.onboarding.reconcile_pin = lambda _: None
    runner.stage_v3_phone_key()
    assert runner.artifacts['target_key_id'] == '8'


@pytest.mark.parametrize('changed', [None, 'cube', 'keychain', 'baseline', 'unresolved'])
def test_whole_phone_setup_resume_reconciles_consumed_last_slot(runner, monkeypatch, changed):
    runner.keys = lambda: []
    with pytest.raises(Blocked): runner.stage_v3_phone_key()
    runner.keys = lambda: [key()]
    runner.onboarding.reconcile_pin = lambda _: None
    runner.stage_v3_phone_key()  # Genuine target adoption and cleared PIN purpose.
    assert runner.artifacts['target_key_id'] == '8'
    runner.config['ios']['qa_build'] = {'configured': True}
    runner.config['qa_cleanup'] = {'version': 1, 'preserve_runs': []}
    runner.strict = None
    runner.deferred_phone_purpose = None
    runner.onboarding.setup = lambda: None
    runner.phone.check_account = lambda _: None
    runner.onboarding.create_v3_key = lambda *_: pytest.fail('No Create on completed/unresolved resume')
    monkeypatch.setattr(provisioning.qa_cleanup, 'reconcile_capacity', lambda _: pytest.fail('No cleanup after attempt'))
    monkeypatch.setattr(provisioning.qa_cleanup, 'ensure_capacity', lambda _: pytest.fail('No cleanup after attempt'))
    runner.capacity_plan['data']['entitlements']['personalKeyLimit'] = 1
    runner.capacity_chains['data']['keychains'][0].update(noOfKeys=1, keyLimit=1)
    row = key()
    if changed == 'cube': row['cubeId'] = 9
    if changed == 'keychain': row['keychainId'] = 9
    if changed == 'baseline': runner.artifacts['baseline_key_ids'] = ['999']
    runner.keys = lambda: [] if changed == 'unresolved' else [row]
    if changed:
        with pytest.raises(Blocked): runner.stage_phone_setup()
    else:
        runner.stage_phone_setup()
        assert runner.artifacts['target_key_id'] == '8'
        assert runner.artifacts['phone_account_validation']['process'] == PROCESS


@pytest.mark.parametrize('observed,server,chain_limit,plan_limit,allowed', [
    (4, 2, 3, 5, False), (3, 2, 3, 5, False),
    (2, 1, 5, 2, False), (2, 2, 3, 5, True),
])
def test_observed_network_inventory_obeys_both_capacity_limits(runner, observed, server, chain_limit, plan_limit, allowed):
    runner.capacity_chains['data']['keychains'][0].update(noOfKeys=server, keyLimit=chain_limit)
    runner.capacity_plan['data']['entitlements']['personalKeyLimit'] = plan_limit
    keys = [{**key(), 'id': i + 1} for i in range(observed)]
    if allowed:
        assert runner.require_v3_creation_capacity(keys) == 5
    else:
        with pytest.raises(Blocked) as error: runner.require_v3_creation_capacity(keys)
        assert error.value.code == 'SIGNER_LIMIT'
        assert 'v3_key_creation' not in runner.artifacts
