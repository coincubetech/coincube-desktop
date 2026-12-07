"""Exercise the strict policy through synthetic Android accessibility frames."""
from xml.etree.ElementTree import Element

import pytest

from harness import android_phone, qa_build, strict
from harness.android_usb import QA_PACKAGE
from harness.provisioning import validate_config
from harness.state import Blocked, Failed, Journal

UID = ("ab12", b"42")
SESSION = "session"
REQUEST = "request"
CUBE = "QA Cube"
FEE = 1000
OUTPUT = {"address": "tb1qrecipient", "sats": 10000}


def node(text="", *, role="android.view.View", clickable=False, resource=""):
    return Element("node", {"package": QA_PACKAGE, "class": role, "content-desc": text,
                            "enabled": "true", "clickable": str(clickable).lower(),
                            "resource-id": resource, "bounds": "[40,50][180,210]"})


def button(text):
    return node(text, role="android.widget.Button", clickable=True)


class AndroidFixture:
    device = ("adb", "-t", "5")

    def __init__(self, network, failure=None):
        self.route = "home"
        self.network = network
        self.failure = failure
        self.taps = []
        self.entered = 0
        self.refreshed = False
        self.before_approval = False
        self.checking_pin_dispatch = False
        self.pin_authorized = False
        self.scrolls = 0

    def identity(self):
        return UID

    def command(self, *args):
        if args == ("get-serialno",):
            return b"ABCDEF120"
        if args == ("shell", "am", "get-current-user"):
            return b"0"
        if args[:4] == ("shell", "input", "touchscreen", "swipe") and self.failure == "multi_scroll":
            self.scrolls += 1
            return b""
        pytest.fail("No installer, screenshots, launch or extra commands are allowed.")

    def snapshot(self, identity, *, deadline=None):
        assert identity == UID
        if self.route == "home":
            return [button("More"), node(CUBE), node(f"{CUBE}, {self.network}"), button("Review")]
        if self.route == "queue":
            return [node("Pending Requests"), button(f"{self.network} QA {REQUEST}")]
        if self.route == "review":
            network = "Signet" if self.failure == "network" else self.network
            amount_changed = self.failure == "amount" or (self.before_approval and self.failure == "late_amount")
            amount = 11000 if amount_changed else OUTPUT["sats"]
            controls = [node("Approve this payment?"), button("Back"), button("Approve"), button("Reject")]
            if self.failure == "multi_scroll":
                scroll = node(role="android.widget.ScrollView")
                scroll.set("scrollable", "true")
                fields = [node(f"Output 1\n{OUTPUT['address']}\n{amount} sats"),
                          node(f"Network\n{network}"), node(f"Network fee\n{FEE} sats")]
                return (controls if not self.scrolls else controls[1:]) + [scroll, fields[min(self.scrolls, 2)]]
            if self.before_approval and self.failure == "late_control":
                controls[2].set("bounds", "[60,50][180,210]")
            if self.before_approval and self.failure == "late_review_missing":
                return controls
            return controls + [node(f"Output 1\n{OUTPUT['address']}\n{amount} sats"),
                               node(f"Network\n{network}"), node(f"Network fee\n{FEE} sats")]
        if self.route == "signed":
            return [node("Signature Submitted")]
        keypad = [button(str(n)) for n in range(10)]
        if self.route == "enrollment":
            counts = [node(f"{self.entered} of 6 digits entered")]
            if self.failure == "enrollment_count":
                counts.append(node("1 of 6 digits entered"))
            return [node("Enter your PIN"), node("Create a key on this phone"), *counts, *keypad]
        entry = "nonempty" if self.entered else "empty"
        state, counts = ("completed", (1, 1, 1, 0)) if self.refreshed else ("idle", (0, 0, 0, 0))
        wrong_session = self.failure == "session" or (self.pin_authorized and self.failure == "late_pin_session")
        session = "wrong" if wrong_session else SESSION
        if self.pin_authorized and self.failure == "late_pin_control":
            keypad[1].set("bounds", "[60,50][180,210]")
        if self.pin_authorized and self.failure == "late_pin_other_key":
            keypad[2].set("bounds", "[60,50][180,210]")
        mount = 2 if self.pin_authorized and self.failure == "late_pin_mount" else 1
        trigger = node(resource=f"{QA_PACKAGE}:id/qa-home-refresh-trigger")
        refresh = button("QA refresh")
        trigger.append(refresh)
        return [node("Enter PIN"), node(resource=f"signing-pin-session:{session}"),
                node(resource=f"signing-pin-entry:{entry}"),
                node(resource=f"qa-home-refresh-scope:{SESSION}:{mount}"),
                node(resource=f"qa-home-refresh-status:{state}"),
                node(resource="qa-home-refresh-counts:" + ":".join(
                    f"{name}={value}" for name, value in zip(("requested", "started", "completed", "failed"), counts))),
                trigger, refresh, *keypad]

    def require_secure(self, identity, *, deadline=None):
        assert identity == UID
        if ((self.failure == "capture" and self.route == "pin")
                or (self.failure == "late_capture" and self.before_approval and self.route == "review")):
            raise Blocked("ANDROID_SECURE_WINDOW", "Fixture capture protection is absent.")
        if self.checking_pin_dispatch:
            if self.pin_authorized and self.failure == "late_pin_capture":
                raise Blocked("ANDROID_SECURE_WINDOW", "Fixture capture protection is absent.")
            self.pin_authorized = True

    def tap(self, n, identity, *, deadline=None):
        assert identity == UID
        title = n.get("content-desc")
        self.taps.append(title)
        if title == "Review" or title == f"{self.network} QA {REQUEST}":
            self.route = "review"
        elif title == "Back":
            self.route = "queue"
        elif title == "Approve":
            self.route = "pin"
        elif title == "QA refresh":
            self.refreshed = True
        elif self.route == "enrollment" and title.isdigit():
            self.entered += 1
        elif self.route == "pin" and title.isdigit():
            assert self.refreshed
            self.entered += 1
            if self.entered == 6:
                self.route = "signed"
        else:
            pytest.fail("Unexpected Android control.")


@pytest.mark.parametrize("network", ["testnet4", "bitcoin-blake2b-testnet4"])
def test_android_already_visible_cube_needs_no_home_swipe(monkeypatch, network):
    display = android_phone.NETWORKS[network]
    ui = AndroidFixture(display)
    phone = android_phone.AndroidPhone(ui, UID, 52, "ABCDEF120", "0", network=network)
    monkeypatch.setattr(phone, "go_home", lambda: None)
    monkeypatch.setattr(phone, "ensure_v3_testnet_visibility", lambda: None)

    assert phone.check_fixture(CUBE) == {"build": 52, "network": network, "cube_visible": True}
    assert not ui.taps
    assert ui.scrolls == 0

    ui.network = "Signet"
    with pytest.raises(Failed) as caught:
        phone.check_fixture(CUBE)
    assert caught.value.code == "PHONE_NETWORK"


@pytest.mark.parametrize("network,failure,code", [
    ("testnet4", None, None),
    ("testnet4", "multi_scroll", None),
    ("bitcoin-blake2b-testnet4", None, None),
    ("testnet4", "capture", "ANDROID_SECURE_WINDOW"),
    ("testnet4", "late_capture", "ANDROID_SECURE_WINDOW"),
    ("testnet4", "late_amount", "PHONE_REVIEW"),
    ("testnet4", "late_review_missing", "PHONE_REVIEW"),
    ("testnet4", "late_control", "ANDROID_CONTROL_CHANGED"),
    ("testnet4", "late_pin_capture", "ANDROID_SECURE_WINDOW"),
    ("testnet4", "late_pin_control", "ANDROID_CONTROL_CHANGED"),
    ("testnet4", "late_pin_other_key", "PIN_SESSION"),
    ("testnet4", "late_pin_session", "PIN_SESSION"),
    ("testnet4", "late_pin_mount", "STRICT_SCOPE"),
    ("testnet4", "session", "PIN_SESSION"),
    ("bitcoin-blake2b-testnet4", "network", "PHONE_REVIEW"),
    ("testnet4", "amount", "PHONE_REVIEW"),
    ("testnet4", "not_delivered", "STRICT_DELIVERY"),
])
def test_android_uses_the_existing_strict_signing_and_pin_contract(tmp_path, monkeypatch, network, failure, code):
    monkeypatch.setattr(android_phone, "wired_transport", lambda _: "5")
    now = [0.0]
    monkeypatch.setattr(strict.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(strict.time, "sleep", lambda seconds: now.__setitem__(0, now[0] + seconds))
    ui = AndroidFixture(android_phone.NETWORKS[network], failure)
    phone = android_phone.AndroidPhone(ui, UID, 52, "ABCDEF120", "0", network=network)
    journal = Journal(tmp_path / "run", {"fixture": "offline"})
    try:
        policy = strict.StrictPolicy(journal)
        policy.bind_phone(phone)
        validation = {"source": "v3_cube_ui_api", "process": phone.process_identity(), "cube_name": CUBE,
                      "cube_uuid": "cube-uuid", "cube_id": 88}
        journal.artifact_batch({"phone_validation": validation, "cube_name": CUBE, "cube_uuid": "cube-uuid", "cube_id": 88})
        intent = {"txid": "a" * 64, "outputs": [OUTPUT]}
        binding = {"request_id": REQUEST, "intent": intent, "fee_sats": FEE, "phone_validation": validation}
        policy.begin_request(binding)
        policy.bind_session(SESSION)
        policy.pin("approval_binding", {"session_id": SESSION, "intent": intent})
        if failure != "not_delivered":
            policy.wait_delivery(REQUEST, SESSION, lambda: {"ready": False, "status": 2, "submitted_signature_count": 0}, 1)
        accesses = []

        def pin():
            accesses.append(True)
            return "123456"

        def before_approve():
            ui.before_approval = True
            return True

        original_digit = phone.enter_signing_digit

        def enter_digit(digit, session_id, index):
            ui.checking_pin_dispatch = True
            original_digit(digit, session_id, index)

        monkeypatch.setattr(phone, "enter_signing_digit", enter_digit)

        def approve():
            phone.approve(REQUEST, intent, FEE, None, journal, 25, pin_provider=pin,
                          session_id=SESSION, before_approve=before_approve, before_pin=lambda: True, before_queue=lambda: True)

        if code:
            with pytest.raises(Blocked) as error:
                approve()
            assert error.value.code == code
            assert ui.entered == 0
            if failure.startswith("late_pin_"):
                assert accesses == [True]
                assert "pin_dispatch_started" in journal.data["artifacts"]
                assert "strict_pin_input" not in journal.data["artifacts"]
                assert ui.taps.count("Approve") == 1
                with pytest.raises(Blocked, match="earlier approval attempt"):
                    approve()
                assert ui.entered == 0
                assert accesses == [True]
            else:
                assert accesses == []
            if failure not in ("capture", "session") and not failure.startswith("late_pin_"):
                assert "Approve" not in ui.taps
            if failure == "not_delivered":
                assert ui.taps == []
        else:
            approve()
            if failure == "multi_scroll":
                assert ui.scrolls == 2
            policy.require_completion(REQUEST, SESSION)
            assert accesses == [True]
            assert ui.taps.count("QA refresh") == 1
            assert ui.taps.count("Approve") == 1
            assert ui.entered == 6
            with pytest.raises(Blocked):
                approve()
            assert ui.entered == 6
    finally:
        journal.close()


def test_android_approval_rejects_a_generic_button_dispatch():
    ui = AndroidFixture("Testnet4")
    ui.route = "review"
    phone = android_phone.AndroidPhone(ui, UID, 52, "ABCDEF120", "0")
    with pytest.raises(Blocked, match="requires the verified payment review"):
        phone.click("Approve")
    assert ui.taps == []


def test_android_enrollment_digit_rejects_a_conflicting_progress_row():
    ui = AndroidFixture("Testnet4")
    ui.route = "enrollment"
    phone = android_phone.AndroidPhone(ui, UID, 52, "ABCDEF120", "0")
    phone.require_v3_empty_key_pin()
    ui.failure = "enrollment_count"
    with pytest.raises(Blocked) as error:
        phone.click("1")
    assert error.value.code == "KEY_PIN_UNCERTAIN"
    assert ui.taps == []


def test_android_configuration_is_explicit_and_strict(tmp_path):
    config = {"version": 2, "account_email": "qa@example.invalid", "profile_dir": str(tmp_path / "profile"),
              "connect_rest": "https://api.coincube.io", "connect_grpc": "https://grpc.coincube.io:443",
              "amount_sats": 10000, "fee_sats": 1000, "android": {
                  "apk": str(tmp_path / "qa.apk"), "sdk": str(tmp_path / "sdk"), "minimum_build": 52,
                  "apk_sha256": "b" * 64,
              }}
    assert validate_config(qa_build.configure_fresh(config))["strict_acceptance"] == {"version": 1}
    with pytest.raises(Failed, match="Compatibility mode"):
        qa_build.configure_fresh(config, compatibility=True)
    config["ios"] = {"minimum_build": 52}
    with pytest.raises(Failed, match="exactly one phone transport"):
        qa_build.configure_fresh(config)
