"""Strict V3 observation and input on an already-provisioned Android QA app."""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import time
from xml.etree import ElementTree

from .android_usb import AndroidUI, QA_PACKAGE, V3_BUILDS, _preflight, bounds, require_foreground_build, wired_transport
from .phone import Phone
from .qa_build import DEFINE
from .state import Blocked, Failed, digest

NETWORKS = {"testnet4": "Testnet4", "bitcoin-blake2b-testnet4": "Bitcoin Blake2b Testnet4"}
BUTTON = "android.widget.Button"
HOOKS = ("qa-home-refresh-", "signing-pin-session:", "signing-pin-entry:")


def validate_android(config):
    if (not isinstance(config, dict)
            or set(config) != {"apk", "apk_sha256", "sdk", "minimum_build"}
            or not isinstance(config.get("apk_sha256"), str)
            or not re.fullmatch("[0-9a-f]{64}", config["apk_sha256"])
            or type(config.get("minimum_build")) is not int or config["minimum_build"] not in V3_BUILDS
            or not all(isinstance(config.get(name), str) and Path(config[name]).is_absolute()
                       for name in ("apk", "sdk"))):
        raise Failed("ANDROID_CONFIG", "Android strict QA needs an absolute APK and SDK path, its approved SHA-256 and a reviewed V3 minimum build.")


def _writable(node):
    return node.get("clickable") == node.get("enabled") == "true"


def _marker(node):
    # Flutter Semantics(identifier:) becomes the Android resource ID.
    identifier = node.get("resource-id", "").removeprefix(QA_PACKAGE + ":id/")
    return identifier if identifier.startswith(HOOKS) else ""


def _labels(nodes):
    return set().union(*(AndroidUI.values(n) | ({marker} if (marker := _marker(n)) else set()) for n in nodes))


def _leaves(nodes):
    candidates = set(nodes)
    return [node for node in nodes if not any(child is not node and child in candidates for child in node.iter())]


class _Control:
    def __init__(self, phone, selected, query, *, marker="", guard=None):
        self.phone = phone
        self.selected = dict(selected.attrib)
        self.query = query
        self.marker = marker
        self.guard = guard

    def get_attribute(self, name):
        if name in ("label", "name"):
            return self.marker
        if name == "value":
            return {"true": "1", "false": "0"}.get(self.selected.get("checked"))

    def click(self, *, deadline=None):
        self.phone.tap(self, deadline=deadline)


class AndroidPhone(Phone):
    platform = "android"
    bundle_id = QA_PACKAGE

    def __init__(self, ui, identity, build, serial, user, *, network="testnet4"):
        if network not in NETWORKS:
            raise Failed("PHONE_NETWORK", "Android QA signing requires one of the two approved Testnet4 chains.")
        super().__init__(None, build)
        self.ui, self.identity, self.serial, self.user = ui, identity, serial, user
        self.network = NETWORKS[network]
        self.device_digest = android_device_digest(serial, user)
        self.nodes = []
        self.enrollment_pin = None

    def process_identity(self):
        transport = wired_transport(self.ui.device[0])
        if (transport != self.ui.device[2] or self.ui.command("get-serialno").decode().strip() != self.serial
                or self.ui.command("shell", "am", "get-current-user").decode().strip() != self.user
                or self.ui.identity() != self.identity):
            raise Blocked("ANDROID_PROCESS", "The authorized USB device, Android user or foreground app changed.")
        return {"pid": int(self.identity[1]), "bundle_id": QA_PACKAGE, "window": self.identity[0]}

    def labels(self):
        if self.strict:
            self.strict.observe()
        self.nodes = self.ui.snapshot(self.identity)
        values = _labels(self.nodes)
        if "Key limit reached" in values:
            raise Blocked("SIGNER_LIMIT", "The QA account has reached the Mobile signer-key limit.")
        return values

    def modal_visible(self):
        return any(n.get("class") == "android.app.Dialog" for n in self.nodes)

    def _controls(self, query):
        return [_Control(self, node, query) for node in query(self.nodes)]

    @staticmethod
    def _matching(title, *, cls=None):
        return lambda nodes: [n for n in nodes if _writable(n)
                              and (cls is None or n.get("class") == cls)
                              and title in AndroidUI.values(n)]

    def matching_controls(self, label):
        return self._controls(self._matching(label))

    def matching_buttons(self, label):
        return self._controls(self._matching(label, cls=BUTTON))

    def matching_testnet_switches(self):
        return self._controls(self._matching("Test network Cubes", cls="android.widget.Switch"))

    def click_line(self, line):
        if not line or line.isdigit() or "\n" in line:
            raise Failed("PHONE_LINE", "A request control requires one complete nonnumeric label line.")
        if line.startswith(f"{self.network} QA ") and "Pending Requests" not in _labels(self.nodes):
            raise Blocked("REQUEST_QUEUE_CONTEXT", "Android must identify the exact request in its authenticated queue.")
        query = self._matching(line)
        choices = self._controls(lambda nodes: _leaves(query(nodes)))
        if len(choices) != 1:
            raise Blocked("PHONE_SELECTOR", "The exact request line must identify one tappable leaf.")
        choices[0].click()

    def dispatch(self, control, until):
        control.click(deadline=until)

    def tap(self, control, *, deadline=None):
        # A subsequent snapshot invalidates a stale coordinate target. Never
        # replay if the accessibility check or physical dispatch is uncertain.
        nodes = self.ui.snapshot(self.identity, deadline=deadline)
        matches = control.query(nodes)
        if len(matches) != 1 or dict(matches[0].attrib) != control.selected:
            raise Blocked("ANDROID_CONTROL_CHANGED", "The intended control changed during USB input verification.")
        visible = _labels(nodes)
        values = AndroidUI.values(matches[0])
        approval = "Approve" in values
        digit = any(re.fullmatch("[0-9]", value) for value in values)
        if control.guard is not None:
            control.guard(nodes)
        elif approval:
            raise Blocked("PHONE_REVIEW", "Android approval requires the verified payment review.")
        elif digit:
            enrollment = self.enrollment_pin
            self.enrollment_pin = None
            if enrollment is None or self._enrollment_frame(nodes, enrollment[0]) != enrollment[1]:
                raise Blocked("KEY_PIN_UNCERTAIN", "The protected Android signer-creation PIN route or keypad changed.")
        if control.marker:
            proof = self.strict.artifacts.get("strict_home_refresh", {})
            scopes = [_marker(n) for n in nodes if _marker(n).startswith("qa-home-refresh-scope:")]
            if (proof.get("phase") != "attempted" or scopes != [proof.get("scope")]
                    or not {"Enter PIN", "signing-pin-entry:empty"} <= visible):
                raise Blocked("STRICT_SCOPE", "The protected Android refresh trigger is no longer on the original empty PIN screen.")
        if digit or approval or control.marker or visible & {"Enter PIN", "Enter your PIN"}:
            self.ui.require_secure(self.identity, deadline=deadline)
        self.ui.tap(matches[0], self.identity, deadline=deadline)
        self.nodes = []

    @staticmethod
    def _pin_route(nodes):
        return bool(_labels(nodes) & {"Enter PIN", "Enter your PIN"})

    def current_v3_cube(self, cube_label, labels):
        if not isinstance(cube_label, str) or not cube_label or "\n" in cube_label:
            raise Failed("PHONE_CUBE", "Cube observation requires the exact run-bound label.")
        captions = [n for n in self.nodes if n.get("class") in ("android.view.View", "android.widget.TextView")
                    and n.get("clickable") == "false" and AndroidUI.values(n) == {cube_label}]
        if len(captions) > 1:
            raise Blocked("PHONE_CUBE", "The Android current Cube caption is ambiguous.")
        if captions and f"{cube_label}, {self.network}" not in labels:
            raise Failed("PHONE_NETWORK", "The intended Cube must visibly identify the expected Testnet4 chain.")
        return len(captions) == 1

    def swipe(self, direction):
        if direction not in {"up", "down"}:
            raise Blocked("ANDROID_SCROLL", "Android signing supports only a verified vertical scroll.")
        labels = self.labels()
        home = self.public_home(labels)
        payment = (self.strict is not None and self.strict.requested
                   and len(self.matching_buttons("Approve")) == len(self.matching_buttons("Reject")) == 1)
        if self._pin_route(self.nodes) or not (home or payment):
            raise Blocked("ANDROID_SCROLL", "The exact Home or payment-review scroll surface is required.")
        scrolls = [n for n in self.nodes if n.get("class") == "android.widget.ScrollView"
                   and n.get("scrollable") == "true"]
        if len(scrolls) != 1:
            raise Blocked("ANDROID_SCROLL", "The expected single Android vertical scroll surface is unavailable.")
        x1, y1, x2, y2 = bounds(scrolls[0])
        play = (y2 - y1) // 4
        if play < 40 or self.ui.identity() != self.identity:
            raise Blocked("ANDROID_SCROLL", "The verified scroll area or process changed.")
        x = (x1 + x2) // 2
        low, high = y1 + play, y2 - play
        start, end = (high, low) if direction == "up" else (low, high)
        if payment:
            self.ui.require_secure(self.identity)
        self.ui.command("shell", "input", "touchscreen", "swipe", str(x), str(start), str(x), str(end), "350")
        self.nodes = []

    def review_xml(self):
        self.ui.require_secure(self.identity)
        return self._review_xml(self.nodes)

    @staticmethod
    def _review_xml(nodes):
        rows = ElementTree.Element("android-review")
        mapped = {n: ElementTree.Element("node", visible="true", label=n.get("content-desc", ""),
                                         value=n.get("text", "")) for n in nodes}
        children = {child for node in nodes for child in node if child in mapped}
        for node in nodes:
            mapped[node].extend(mapped[child] for child in node if child in mapped)
            if node not in children:
                rows.append(mapped[node])
        return ElementTree.tostring(rows)

    def prepare_v3_approval(self, outputs, payment_rows):
        if self.strict is None:
            raise Blocked("STRICT_BINDING", "Android approval requires a strict request binding.")
        approve = self._matching("Approve", cls=BUTTON)
        reject = self._matching("Reject", cls=BUTTON)
        controls = approve(self.nodes)
        rows = self.v3_review_rows(self._review_xml(self.nodes), outputs)
        # The review title can scroll out of view while the approval bar stays fixed.
        title_visible = "Approve this payment?" in _labels(self.nodes)
        if (len(controls) != 1 or len(reject(self.nodes)) != 1 or not rows
                or any(payment_rows.get(key) != value for key, value in rows.items())):
            raise Blocked("PHONE_REVIEW", "The verified Android payment frame must contain the exact review controls and rows.")

        def same_review(nodes):
            if (len(reject(nodes)) != 1 or ("Approve this payment?" in _labels(nodes)) != title_visible
                    or self.v3_review_rows(self._review_xml(nodes), outputs) != rows):
                raise Blocked("PHONE_REVIEW", "The verified Android payment frame changed before approval.")

        control = _Control(self, controls[0], approve, guard=same_review)

        def dispatch():
            deadline = time.monotonic() + 15
            self.strict.observe()
            control.click(deadline=deadline)

        return dispatch

    def marker_control(self, key, *, button=False):
        def query(nodes):
            marks = [n for n in nodes if (_marker(n) == key if button else _marker(n).startswith(key))]
            if len(marks) != 1 or not button:
                return marks
            # Flutter places the actual TextButton inside the identifier.
            # Only the uniquely associated native button may dispatch.
            return [n for n in marks[0].iter("node") if n in nodes and _writable(n) and n.get("class") == BUTTON]
        selected = query(self.nodes)
        if len(selected) != 1 or (button and sum(_marker(n) == key for n in self.nodes) != 1):
            raise Blocked("STRICT_HOOK", "The exact Android QA refresh marker or button is missing or ambiguous.")
        return _Control(self, selected[0], query, marker=key if button else _marker(selected[0]))

    def require_empty_pin(self, session_id):
        self._signing_prompt(session_id, empty=True)

    def require_v3_empty_key_pin(self, *, entered=0):
        self.enrollment_pin = None
        self.labels()
        frame = self._enrollment_frame(self.nodes, entered)
        self.ui.require_secure(self.identity)
        self.enrollment_pin = entered, frame

    def observe_pin_probe(self, session_id, *, empty):
        self._signing_prompt(session_id, empty=empty)

    def _keypad(self, nodes, code):
        selections = [self._matching(str(digit))(nodes) for digit in range(10)]
        if len({matches[0] for matches in selections if len(matches) == 1}) != 10:
            raise Blocked(code, "The protected Android PIN prompt must have one unique control per digit.")
        return tuple(matches[0] for matches in selections)

    def _enrollment_frame(self, nodes, entered):
        labels = _labels(nodes)
        self.reject_pin_error(labels)
        counts = {v for v in labels if re.fullmatch(r"[0-9]+ of [0-9]+ digits entered", v)}
        if ("Enter PIN" in labels or not {"Enter your PIN", "Create a key on this phone"} <= labels
                or counts != {f"{entered} of 6 digits entered"}):
            raise Blocked("KEY_PIN_UNCERTAIN", "The protected Android signer-creation PIN progress changed.")
        return tuple(dict(node.attrib) for node in self._keypad(nodes, "KEY_PIN_UNCERTAIN"))

    def _signing_keypad(self, nodes, session_id, *, empty):
        labels = _labels(nodes)
        self.reject_pin_error(labels)
        expected = "empty" if empty else "nonempty"
        markers = [_marker(node) for node in nodes]
        if ("Enter PIN" not in labels or "Enter your PIN" in labels
                or [v for v in markers if v.startswith("signing-pin-session:")] != ["signing-pin-session:" + session_id]
                or [v for v in markers if v.startswith("signing-pin-entry:")] != ["signing-pin-entry:" + expected]):
            raise Blocked("PIN_SESSION", "The protected Android PIN challenge or its entry state changed.")
        return self._keypad(nodes, "PIN_SESSION")

    def _signing_prompt(self, session_id, *, empty):
        self.labels()
        keypad = self._signing_keypad(self.nodes, session_id, empty=empty)
        self.ui.require_secure(self.identity)
        return keypad

    @staticmethod
    def _require_signing_scope(nodes, scope):
        markers = [_marker(node) for node in nodes]
        expected = {
            "qa-home-refresh-scope:": scope,
            "qa-home-refresh-status:": "qa-home-refresh-status:completed",
            "qa-home-refresh-counts:": "qa-home-refresh-counts:requested=1:started=1:completed=1:failed=0",
        }
        if any([v for v in markers if v.startswith(prefix)] != [value] for prefix, value in expected.items()):
            raise Blocked("STRICT_SCOPE", "The Android PIN mount is no longer bound to the completed refresh.")

    def enter_signing_digit(self, digit, session_id, index):
        if self.strict is None or not re.fullmatch("[0-9]", digit):
            raise Blocked("PIN_SESSION", "Android signing PIN input requires a strict challenge and a valid keypad digit.")
        artifacts = self.strict.artifacts
        proof = artifacts.get("strict_home_refresh", {})
        dispatch = artifacts.get("pin_dispatch_started", {})
        context = artifacts.get("approval_context", {})
        scope = proof.get("scope")
        if (not scope or proof.get("phase") != "completed" or dispatch.get("strict_scope") != scope
                or dispatch.get("context") != context or context.get("session_id") != session_id):
            raise Blocked("STRICT_SCOPE", "The Android PIN mount has no durable approval and refresh binding.")
        empty = index == 0
        keypad = self._signing_prompt(session_id, empty=empty)
        self._require_signing_scope(self.nodes, scope)
        frame = tuple(dict(node.attrib) for node in keypad)

        def same_pin(nodes):
            current = self._signing_keypad(nodes, session_id, empty=empty)
            self._require_signing_scope(nodes, scope)
            if tuple(dict(node.attrib) for node in current) != frame:
                raise Blocked("PIN_SESSION", "The protected Android signing keypad changed before input.")

        control = _Control(self, keypad[int(digit)], self._matching(digit), guard=same_pin)
        control.click(deadline=time.monotonic() + 15)


def android_device_digest(serial, user):
    return digest({"usb_serial": serial, "app": QA_PACKAGE, "android_user": user})


def _require_local_usb(config):
    validate_android(config)
    if any(os.environ.get(key) for key in ("ADB_SERVER_SOCKET", "ANDROID_ADB_SERVER_ADDRESS", "ANDROID_ADB_SERVER_PORT")):
        raise Blocked("ANDROID_USB_SERVER", "Use the local Android USB server for strict acceptance.")


def _approved_usb(config):
    receipt, device = _preflight(config["apk"], config["sdk"])
    if (receipt["package"] != QA_PACKAGE or not receipt["installed_matches_candidate"]
            or receipt["apk_sha256"] != config["apk_sha256"] or receipt["build"] < config["minimum_build"]):
        raise Blocked("ANDROID_STRICT_BUILD", "The approved V3 APK must already be installed as the isolated QA app.")
    return receipt, AndroidUI(device)


def _usb_identity(ui):
    serial = ui.command("get-serialno").decode().strip()
    user = ui.command("shell", "am", "get-current-user").decode().strip()
    if not re.fullmatch("[A-Za-z0-9]{8,32}", serial) or user != "0":
        raise Blocked("ANDROID_DEVICE", "Strict QA requires one authorized primary-user Android device.")
    return serial, user


def admit_android(config):
    """Identify the approved installed signer without foregrounding an app or sending input."""
    _require_local_usb(config)
    _, ui = _approved_usb(config)
    serial, user = _usb_identity(ui)
    adb, _, transport = ui.device
    if wired_transport(adb) != transport:
        raise Blocked("ANDROID_USB_CHANGED", "The USB transport changed during admission.")
    return android_device_digest(serial, user)


@contextmanager
def attach_android(config, strict, *, network="testnet4", expected_device=None):
    if strict is None:
        raise Failed("ANDROID_CONFIG", "The isolated Android app requires strict acceptance.")
    _require_local_usb(config)
    # CUA and Terminal processes can have different TMPDIR values. Both
    # entry points must lock the same device lease before using ADB input.
    lease_path = Path("/tmp").resolve() / f"coincube-testnet4-android-{os.getuid()}.lock"
    fd = os.open(lease_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Blocked("PHONE_LOCK", "The Android USB lease has unsafe ownership or permissions.")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Blocked("PHONE_BUSY", "Another run owns Android USB input.") from None
        receipt, ui = _approved_usb(config)
        identity = ui.identity()
        require_foreground_build(config["apk"], config["sdk"], ui, identity, receipt)
        serial, user = _usb_identity(ui)
        phone = AndroidPhone(ui, identity, receipt["build"], serial, user, network=network)
        if expected_device is not None and phone.device_digest != expected_device:
            raise Blocked("ANDROID_USB_CHANGED", "The attached Pixel differs from the restored Vault's admitted signer.")
        strict.pin("qa_build", {"define": DEFINE, "platform": "android", "app": {
            "build": receipt["build"], "package": QA_PACKAGE, "apk_sha256": receipt["apk_sha256"]}})
        strict.bind_phone(phone)
        yield phone
    finally:
        os.close(fd)
