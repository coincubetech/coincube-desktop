import errno
import json
import os
from types import SimpleNamespace

import pytest

from harness import mac2_public
from harness.mac2_public import observation_ready


def test_mac2_requires_an_observation_after_the_action():
    receipt = {
        "sequence": 3,
        "owns_foreground": True,
        "layout": {"ambiguous": False},
        "captured_unix_ms": 1200,
        "written_unix_ms": 1210,
    }
    assert observation_ready(receipt, 2, 1199, 1220)
    assert not observation_ready(receipt, 3, 1199, 1220)
    assert not observation_ready(receipt, 2, 1200, 1220)


@pytest.mark.parametrize("foreground, ambiguous, written, now", [
    (False, False, 1210, 1220),
    (True, True, 1210, 1220),
    (True, False, 1190, 1220),
    (True, False, 1230, 1220),
    (True, False, 1210, 3201),
])
def test_mac2_rejects_stale_or_unbound_observations(foreground, ambiguous, written, now):
    receipt = {
        "sequence": 3,
        "owns_foreground": foreground,
        "layout": {"ambiguous": ambiguous},
        "captured_unix_ms": 1200,
        "written_unix_ms": written,
    }
    assert not observation_ready(receipt, 2, 1199, now)


def test_mac2_waits_for_its_own_listener(monkeypatch):
    listeners = iter(("", "23", "42"))
    delays = []
    requests = []

    def request(route, *, timeout):
        requests.append((route, timeout))
        return {"ready": True}

    monkeypatch.setattr(mac2_public.subprocess, "run", lambda *_, **__: SimpleNamespace(stdout=next(listeners)))
    monkeypatch.setattr(mac2_public.time, "sleep", delays.append)
    driver = SimpleNamespace(request=request)
    server = SimpleNamespace(pid=42, poll=lambda: None)
    mac2_public.wait_for_appium(driver, server, 4723)
    assert delays == [0.2, 0.2]
    assert requests == [("/status", 1)]


def test_mac2_waits_for_delayed_webdriveragent_shutdown(monkeypatch):
    replies = iter((errno.ECONNREFUSED, 0, errno.ECONNREFUSED, errno.ECONNREFUSED))
    delays = []

    class ProbeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def settimeout(self, timeout):
            assert timeout == 1

        def connect_ex(self, address):
            assert address in {("127.0.0.1", 1234), ("127.0.0.1", 5678)}
            return next(replies)

    monkeypatch.setattr(mac2_public.socket, "socket", ProbeSocket)
    monkeypatch.setattr(mac2_public.time, "sleep", delays.append)
    mac2_public.wait_for_closed_listeners(1234, 5678)
    assert delays == [0.2]


@pytest.mark.parametrize("replace_on_stat", [1, 2])
def test_mac2_retries_an_atomically_replaced_receipt(tmp_path, monkeypatch, replace_on_stat):
    current = tmp_path / mac2_public.RECEIPT
    replacement = tmp_path / "next.json"
    for sequence, path in enumerate((current, replacement), start=1):
        path.write_text(json.dumps({"version": 1, "sequence": sequence, "layout": {}}))
        path.chmod(0o600)
    fstat = os.fstat
    calls = 0

    def replace_while_open(fd):
        nonlocal calls
        calls += 1
        if calls == replace_on_stat:
            replacement.replace(current)
        return fstat(fd)

    with monkeypatch.context() as patch:
        patch.setattr(mac2_public.os, "fstat", replace_while_open)
        stale = mac2_public.read_observation(tmp_path)
    assert stale is None
    assert mac2_public.read_observation(tmp_path)["sequence"] == 2


def test_mac2_refuses_a_hard_linked_receipt(tmp_path):
    current = tmp_path / mac2_public.RECEIPT
    current.write_text(json.dumps({"version": 1, "sequence": 1, "layout": {}}))
    current.chmod(0o600)
    os.link(current, tmp_path / "alias.json")

    with pytest.raises(mac2_public.Blocked, match="observation file is not private"):
        mac2_public.read_observation(tmp_path)
