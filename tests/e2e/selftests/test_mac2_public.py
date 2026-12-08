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
