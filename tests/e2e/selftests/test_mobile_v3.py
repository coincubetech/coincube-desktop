"""Source-backed V3 adapter boundaries. No device, network or credential I/O."""
from copy import deepcopy
import json
from types import SimpleNamespace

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
    views = iter([{"Account", "Back, More"}, {"More", "Back"}, {"More"}])
    p.labels = lambda: next(views)
    p.public_home = lambda labels: labels == {"More"}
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
    p.matching_controls = lambda label, **k: [object()]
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
        p.matching_controls = lambda label, **k: [object()] if k.get("button") else [object(), object()]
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


def test_merged_review_and_alert_strings_still_select_the_one_review_button():
    p, j = queue_phone()
    views = iter([{"More", "Review", "This Cube needs your approval"}, {"Approve this payment?"}, {"Pending Requests"}])
    p.labels = lambda: next(views)
    lookups = []
    p.matching_controls = lambda label, **k: lookups.append((label, k)) or [object()]
    clicks = []
    p.click = lambda label, **k: clicks.append((label, k.get("button", False)))
    p.open_v3_queue("request", "session", j, 5, before_queue=lambda: True)
    assert clicks == [("Review", True), ("Back", False)]
    assert ("Review", {"button": True}) in lookups


@pytest.mark.parametrize("reviews", [0, 2])
def test_review_button_must_be_unique_and_alert_text_alone_never_opens_signing(reviews):
    p, j = queue_phone()
    p.labels = lambda: {"More"}
    p.matching_controls = lambda label, **k: [object()] * reviews if label == "Review" else [object()]
    p.click = lambda *a, **k: pytest.fail("No tap without one Review button or the approval alert")
    with pytest.raises(Blocked) as error:
        p.open_v3_queue("request", "session", j, 5, before_queue=lambda: True)
    assert error.value.code == "REQUEST_QUEUE_CONTEXT" and "v3_queue_entry" not in j.data["artifacts"]


def test_approval_alert_only_turns_the_cube_then_review_is_tapped_once():
    p, j = queue_phone()
    views = iter([{"More", "This Cube needs your approval"}, {"More", "Review"},
                  {"Approve this payment?"}, {"Pending Requests"}])
    p.labels = lambda: next(views)
    turned = []
    p.matching_controls = lambda label, **k: [object()] if label != "Review" or turned else []
    clicks = []
    def click(label, **k):
        phase = j.data["artifacts"]["v3_queue_entry"]["phase"]
        clicks.append((label, phase))
        if label == "This Cube needs your approval":
            turned.append(True)
    p.click = click
    p.open_v3_queue("request", "session", j, 5, before_queue=lambda: True)
    assert clicks == [("This Cube needs your approval", "face_turn_dispatched"),
                      ("Review", "review_dispatched"), ("Back", "back_dispatched")]
    with pytest.raises(Blocked, match="cannot replay"):
        p.open_v3_queue("request", "session", j, 5, before_queue=lambda: True)


@pytest.mark.parametrize("deadline", [False, True])
def test_click_tests_absolute_deadline_after_lookup_immediately_before_dispatch(monkeypatch, deadline):
    p = phone([set()])
    now = [0.0]
    monkeypatch.setattr("harness.phone.time.monotonic", lambda: now[0])
    taps = []
    def lookup(label, **k):
        now[0] = 10.0  # The lookup itself consumes the remaining interval.
        return [SimpleNamespace(click=lambda: taps.append(label))]
    p.matching_controls = lookup
    if deadline:
        with pytest.raises(Blocked) as error:
            p.click("Review", deadline=5.0, button=True)
        assert error.value.code == "REQUEST_DELIVERY" and taps == []
    else:
        p.click("Review", timeout=0)  # Relative waits keep their legacy one-match dispatch.
        assert taps == ["Review"]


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


# QA51 signing_review_v3.dart: one MergeSemantics node per output, change
# address only under Details by position, and the fee in its own row.
def review_rows(recipient="10,000 sats", change="99,000 sats", fee="1,000 sats", details=True):
    rows = [["2 outputs", "Check every character"], ["Output 1", "tb1q aa", recipient, "$9.00"],
            ["Output 2", "Back to this Vault", change], ["Network fee", fee], ["Network", "Testnet4"]]
    if details:
        rows.append(["Output 2 goes back to this Vault at", "tb1q bb", "Change address 3"])
    return rows


INTENT = {"outputs": [{"address": "tb1qaa", "sats": 10000}, {"address": "tb1qbb", "sats": 99000}]}


@pytest.mark.parametrize("rows,expected", [
    (review_rows(), True),
    (review_rows(recipient="99,000 sats", change="10,000 sats"), False),  # swapped amounts
    (review_rows(fee="10,000 sats"), False),
    (review_rows(details=False), False),  # hidden change never approved
    (review_rows() + [["Output 1", "tb1q bb", "10,000 sats"]], False),  # address in another row
    (review_rows() + [["Output 2 goes back to this Vault at", "tb1q cc"]], False),
    ([["Output 1", "tb1q aa", "10,000 sats", "tb1q bb", "Output 2", "Back to this Vault", "99,000 sats",
       "Network fee", "1,000 sats"]], False),  # one flattened node is not row evidence
])
def test_v3_review_binds_each_address_to_its_amount_and_fee_separately(rows, expected):
    assert Phone.v3_review_bound(rows, INTENT, 1000) is expected


def test_v3_review_rows_are_each_visible_nodes_own_lines():
    p = phone([])
    p.driver.page_source = ('<r visible="true"><o visible="true" label="Output 1&#10;tb1q aa&#10;10,000 sats"/>'
                            '<o visible="false" label="hidden"/></r>')
    assert ["Output 1", "tb1q aa", "10,000 sats"] in p.v3_review_rows()
    assert all("hidden" not in row for row in p.v3_review_rows())


def test_v3_exact_note_then_exact_formatted_review_still_checks_before_approve():
    p = phone([])
    views = iter([{"Testnet4 QA request"}, {"Approve this payment?", "Testnet4", "1,000 sats",
        "10,000 sats", "99,000 sats", "tb1q aa", "tb1q bb"}])
    p.labels = lambda: next(views)
    p.v3_review_rows = lambda: review_rows()
    p.strict = SimpleNamespace(require_delivery=lambda *a: None)
    p.matching_controls = lambda _: []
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
    p.v3_review_rows = lambda: [["Output 1", "tb1q aa" if wrong != "address" else "tb1q ab",
                                 "10,001 sats" if wrong == "amount" else "10,000 sats"],
                                ["Network fee", "1,001 sats" if wrong == "fee" else "1,000 sats"]]
    p.strict = SimpleNamespace(require_delivery=lambda *a: None)
    p.matching_controls = lambda _: []
    p.driver.execute_script = lambda *a: None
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
def runner(tmp_path):
    config = {"version": 2, "account_email": "qa@example.invalid", "profile_dir": str(tmp_path / "profile"),
              "connect_rest": provisioning.REST, "connect_grpc": provisioning.GRPC,
              "ios": {"minimum_build": 51}, "amount_sats": 10000, "fee_sats": 1000}
    r = provisioning.FreshRunner(config, tmp_path / "run", deadline=0)
    r.phone = SimpleNamespace(v3=True, build=51, device_digest="device", process_identity=lambda: dict(PROCESS))
    for name, value in {"cube_name": "QA Cube", "cube_id": 7, "cube_uuid": r.run_id,
                        "account_identity": "account"}.items():
        r.pin_artifact(name, value)
    r.require_v3_cube_validation = lambda: None
    r.require_v3_key_capacity = lambda: None
    r.finish_deferred_phone_attempt = lambda _: None
    def create(*args):
        r.journal.artifact("phone_key_creation_started", True)
    r.onboarding = SimpleNamespace(create_v3_key=create, reconcile_pin=lambda _: None)
    yield r
    r.close()


def key():
    return {"id": 8, "name": "Generated phone name", "cubeId": 7, "network": "testnet4", "status": "active",
            "fingerprint": "deadbeef", "derivationPath": "m/48'/1'/0'/2'"}


def test_generated_name_is_adopted_only_by_unique_new_id_and_cube_identity(runner):
    rows = iter([[{**key(), "id": 1}], [{**key(), "id": 1}, key()]])
    runner.keys = lambda: next(rows)
    runner.stage_v3_phone_key()
    assert runner.artifacts["target_key_id"] == "8"
    assert runner.phone_key_label() == "Generated phone name"
    assert runner.artifacts["baseline_key_ids"] == ["1"]
    # Same generated label on a pre-existing key is not an identity collision.


@pytest.mark.parametrize("change", [{"cubeId": 9}, {"network": "mainnet"}, {"fingerprint": "bad"},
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


def test_fresh_v3_create_uses_real_read_only_capacity_without_legacy_receipt(runner, monkeypatch):
    from types import MethodType
    runner.require_v3_key_capacity = MethodType(provisioning.FreshRunner.require_v3_key_capacity, runner)
    runner.account = {"tokens": {"access_token": "synthetic"}}
    runner.account_user_id = 98
    active = {"id": 5, "userId": 98, "network": "testnet4", "noOfKeys": 1, "keyLimit": 5}
    def reply(url, **kwargs):
        if url.endswith("/connect/plan"):
            return json.dumps({"success": True, "data": {"status": "active", "entitlements": {"personalKeyLimit": 5}}}).encode()
        assert url.endswith("/keychains/active")
        return json.dumps({"success": True, "data": active}).encode()
    monkeypatch.setattr(provisioning, "http", reply)
    rows = iter([[{**key(), "id": 1}], [{**key(), "id": 1}], [{**key(), "id": 1}, key()]])
    runner.keys = lambda: next(rows)
    assert "key_generation_recovery" not in runner.artifacts
    runner.stage_v3_phone_key()  # Legacy require_key_generation_capacity would raise KeyError here.
    assert runner.artifacts["target_key_id"] == "8"


@pytest.mark.parametrize("limit", ["keychain", "plan", "other_user"])
def test_fresh_v3_capacity_refuses_before_create(runner, monkeypatch, limit):
    from types import MethodType
    runner.require_v3_key_capacity = MethodType(provisioning.FreshRunner.require_v3_key_capacity, runner)
    runner.account = {"tokens": {"access_token": "synthetic"}}
    runner.account_user_id = 98
    active = {"id": 5, "userId": 99 if limit == "other_user" else 98, "network": "testnet4",
              "noOfKeys": 5 if limit == "keychain" else 1, "keyLimit": 5}
    personal = 1 if limit == "plan" else 5
    def reply(url, **kwargs):
        if url.endswith("/connect/plan"):
            return json.dumps({"success": True, "data": {"status": "active", "entitlements": {"personalKeyLimit": personal}}}).encode()
        return json.dumps({"success": True, "data": active}).encode()
    monkeypatch.setattr(provisioning, "http", reply)
    runner.keys = lambda: [{**key(), "id": 1}]
    runner.onboarding.create_v3_key = lambda *a: pytest.fail("No Create without verified capacity")
    with pytest.raises(Blocked) as error:
        runner.stage_v3_phone_key()
    assert error.value.code in ("SIGNER_LIMIT", "SIGNER_CAPACITY")
    assert "phone_key_creation_started" not in runner.artifacts


def test_v3_creation_record_and_baseline_share_one_checkpoint(runner):
    import harness.state as state
    runner.keys = lambda: [{**key(), "id": 1}]
    writes = []
    original = runner.journal.artifact
    def artifact(name, value):
        assert name not in ("v3_key_creation", "baseline_key_ids"), "split checkpoint"
        original(name, value)
    runner.journal.artifact = artifact
    runner.journal.save = lambda: writes.append(set(runner.journal.data["artifacts"]))
    def create(*args):
        raise Blocked("TRANSPORT", "stopped before Create")  # Harness stops right after the checkpoint.
    runner.onboarding.create_v3_key = create
    with pytest.raises(Blocked):
        runner.stage_v3_phone_key()
    assert {"v3_key_creation", "baseline_key_ids"} <= writes[-1]
    assert runner.artifacts["v3_key_creation"]["baseline"] == runner.artifacts["baseline_key_ids"] == ["1"]
    assert hasattr(state.Journal, "checkpoint_artifacts")


def test_v3_conflicting_prior_baseline_still_refuses(runner):
    runner.keys = lambda: [{**key(), "id": 1}]
    runner.journal.artifact("baseline_key_ids", ["2"])
    runner.onboarding.create_v3_key = lambda *a: pytest.fail("No Create on a changed baseline")
    with pytest.raises(Failed) as error:
        runner.stage_v3_phone_key()
    assert error.value.code == "PROVISION_CHANGED" and "v3_key_creation" not in runner.artifacts


@pytest.mark.parametrize("restart", [False, True])
def test_v3_account_receipt_binds_the_process_that_showed_the_email(runner, restart):
    runner.account = {"email": "qa@example.invalid"}
    runner.onboarding = SimpleNamespace(setup=lambda: "123456")
    process = [dict(PROCESS)]
    def check(email):
        if restart:
            process[0] = {**PROCESS, "pid": 43}
    runner.phone.check_account = check
    runner.phone.process_identity = lambda: dict(process[0])
    if restart:
        with pytest.raises(Failed) as error:
            runner.stage_phone_setup()
        assert error.value.code == "PHONE_PROCESS" and "phone_account_validation" not in runner.artifacts
    else:
        runner.stage_phone_setup()
        assert runner.artifacts["phone_account_validation"]["process"] == PROCESS


@pytest.mark.parametrize("matches", [True, False])
def test_resumed_strict_run_reuses_pinned_cube_proof_without_navigation(runner, monkeypatch, matches):
    from types import MethodType
    runner.require_v3_cube_validation = MethodType(provisioning.FreshRunner.require_v3_cube_validation, runner)
    monkeypatch.setattr(provisioning.native_recovery, "gate", lambda *_: None)
    runner.provision = SimpleNamespace(call=lambda action: {"backup_verified": True, "cube_id": 7,
                                                            "cube_uuid": runner.run_id, "cube_name": "QA Cube"})
    proof = {"account": "account", "device": "device", "network": "testnet4", "source": "v3_cube_ui_api",
             "cube_id": 7, "cube_uuid": runner.run_id, "cube_name": "QA Cube", "process": PROCESS}
    runner.journal.artifact("phone_validation", proof)
    runner.journal.artifact("strict_request", {"binding": {"phone_validation": proof if matches else {**proof, "cube_id": 8}}})
    observed = []
    runner.strict = SimpleNamespace(requested=True, observe=lambda: observed.append(True))
    runner.validate_v3_cube = lambda: pytest.fail("No navigation after the strict request boundary")
    runner.phone.check_fixture = lambda *a: pytest.fail("No navigation after the strict request boundary")
    if matches:
        runner.stage_cube_creation()
        assert observed == [True]
    else:
        with pytest.raises(Failed) as error:
            runner.stage_cube_creation()
        assert error.value.code == "STRICT_PHONE_VALIDATION"


@pytest.mark.parametrize("route", ["auto_home", "go_to_home"])
def test_v3_setup_completion_accepts_v3_home_contract(route):
    words = ["abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
             "access", "accident"]
    store = SimpleNamespace(value={"identity": "account:device", "pin": "123456", "verified": False, "words": words,
                                   "entered_Create a PIN": True, "entered_Confirm your PIN": True})
    store.load = lambda: deepcopy(store.value)
    store.save = lambda value: setattr(store, "value", deepcopy(value))
    view = [{"Check what you wrote down"}]
    source = SimpleNamespace(page_source='<r><n visible="true" label="Word 2"/><n visible="true" label="Word 7"/>'
                                         '<n visible="true" label="Word 11"/></r>')
    clicks = []
    def click(label):
        clicks.append(label)
        if label == "Confirm and finish setup":
            view[0] = {"More"} if route == "auto_home" else {"Go to home"}
        elif label == "Go to home":
            assert store.value["verified"] is True
            view[0] = {"More"}
    p = SimpleNamespace(v3=True, device_digest="device", labels=lambda: set(view[0]), click=click, driver=source,
                        public_home=lambda labels: labels == {"More"})
    flow = Onboarding(p, store, "account", 1)
    fields = [SimpleNamespace(clear=lambda: None, send_keys=lambda v: None) for _ in range(3)]
    flow.fields = lambda: fields
    flow.reveal = lambda title: SimpleNamespace(click=lambda: click(title))
    assert flow.setup() == "123456"
    assert store.value["verified"] is True
    assert clicks == ["Confirm and finish setup"] + (["Go to home"] if route == "go_to_home" else [])
