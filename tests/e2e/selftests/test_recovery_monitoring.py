"""Keep synthetic monitoring participants away from public services."""
import pytest

from harness.recovery_monitoring import local_url


@pytest.mark.parametrize("url", [
    "https://api.coincube.com", "http://localhost:8080", "http://127.0.0.1",
    "http://127.0.0.1:8080/api", "http://user:secret@127.0.0.1:8080",
    "http://127.0.0.1:8080?token=value", "http://127.0.0.1:8080#fragment",
    "http://127.0.0.1:8080//external.example",
])
def test_local_fixture_refuses_nonlocal_or_ambiguous_origins(url):
    with pytest.raises(ValueError):
        local_url(url)


def test_local_fixture_accepts_its_bare_ephemeral_origin():
    assert local_url("http://127.0.0.1:49876") == "http://127.0.0.1:49876"
