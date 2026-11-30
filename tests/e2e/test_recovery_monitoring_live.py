"""Real Testnet4/deployed Connect monitoring; explicit, private, resumable QA."""
import pytest

from harness.recovery_monitoring_live import STAGES
from harness.state import Blocked, Failed


@pytest.mark.recovery_monitoring_live
@pytest.mark.parametrize("stage", STAGES)
def test_live_testnet4_recovery(stage, live_monitoring, request, record_property):
    __tracebackhide__ = True
    through = request.config.getoption("--qa-recovery-live-through")
    if STAGES.index(stage) > STAGES.index(through):
        pytest.skip("Later live stage explicitly deferred; not full live acceptance.")
    record_property("scope", "real Testnet4/deployed Connect; native emission; manual Gmail original verification")
    record_property("stage", stage)
    record_property("source", live_monitoring.receipt["source"])
    try:
        live_monitoring.run(stage)
    except Failed as error:
        record_property("outcome", "failed")
        record_property("code", error.code)
        pytest.fail(error.code + ": " + str(error), pytrace=False)
    except Blocked as error:
        request.config._testnet4_blocked = True
        record_property("outcome", "blocked")
        record_property("code", error.code)
        pytest.skip(error.code + ": " + str(error))
    except Exception:
        live_monitoring.stop = True
        checkpoint_updated = False
        try:
            live_monitoring.journal.outcome(stage, "failed", "RECOVERY_LIVE_UNEXPECTED")
            checkpoint_updated = True
        except Exception:
            pass  # Report the original failure even when the journal is unavailable.
        record_property("checkpoint_updated", checkpoint_updated)
        message = "RECOVERY_LIVE_UNEXPECTED: stage failed; no fixture replaced."
        if not checkpoint_updated:
            message += " The checkpoint could not be updated; retain the private run directory."
        pytest.fail(message, pytrace=False)
    record_property("outcome", "passed")
