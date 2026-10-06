"""Regression checks for mandatory fiber-model verification semantics."""
from srv6obs.fiber import verify_fiber_model


def _expected(loss=0.0):
    return [{"node": "R1", "interface": "eth1",
             "requested": {"delay_ms": 1.0, "jitter_ms": 0.1, "loss_pct": loss}}]


def test_fiber_verification_requires_live_netem_and_interface():
    observed = [{"node": "R1", "interface": "eth1", "qdisc_returncode": 0,
                 "interface_returncode": 0,
                 "qdisc": "qdisc netem 1: root refcnt 2 limit 1000 delay 1.0ms 0.1ms",
                 "interface_state": "2: eth1: <BROADCAST,UP,LOWER_UP>"}]
    assert verify_fiber_model(_expected(), observed)["status"] == "PASS"


def test_fiber_verification_fails_closed_when_qdisc_is_missing():
    observed = [{"node": "R1", "interface": "eth1", "qdisc_returncode": 0,
                 "interface_returncode": 0, "qdisc": "qdisc noqueue 0: root",
                 "interface_state": "2: eth1: <BROADCAST,UP,LOWER_UP>"}]
    result = verify_fiber_model(_expected(), observed)
    assert result["status"] == "FAIL"
    assert result["checks"][0]["status"] == "FAIL"
