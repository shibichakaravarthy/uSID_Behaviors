"""orchestration/selftest_offline.py — pipeline validation without a lab.

Synthesizes run evidence for BH001 and drives the real pipeline over it:

    positive control  egress evidence transformed exactly as a correct uN
                      would (DA shift, HL-1, SRH semantics)  -> VERIFIED
    negative control  egress evidence with a deliberate defect (hop limit
                      not decremented, wrong DA on the shift vector)
                      -> FAILED

Generators, characterization, verification and reporting are the real
modules; only deployment/observation are replaced by synthetic evidence
(they need a live rig). Self-test results live under results/selftest/
and never touch the real Verified Behavior Library.

Usage:  python3 -m orchestration.selftest_offline
"""

import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import RESULTS_ROOT, read_json, utc_now, write_json
from generation.generator import generate_experiment, generate_expected
from execution.injector import build_frame, write_pcap
from characterization.characterize import characterize
from verification.verify import verify
from reporting.report import (update_library, write_evidence_index,
                              write_manifest, write_report)

MAC_TESTER, MAC_DUT1 = "aa:c1:ab:00:00:01", "aa:c1:ab:00:00:02"
MAC_DUT2, MAC_HELPER = "aa:c1:ab:00:00:03", "aa:c1:ab:00:00:04"


def _egress_spec(vec: dict, next_sid: str, defect: bool) -> dict | None:
    """The packet spec as a correct uN would emit it (or defective)."""
    spec = {k: (dict(v) if isinstance(v, dict) else v)
            for k, v in vec["packet"].items()}
    name = vec["name"]
    if name == "negative_no_srh":
        return None  # dropped: no egress frames at all
    spec["outer"]["dst"] = next_sid if not defect else \
        "fcbb:3000:ffff::"                       # defect: wrong DA
    spec["outer"]["hop_limit"] = 63 if not defect else 64  # defect: no -1
    if name == "end_of_container":
        spec["outer"]["dst"] = next_sid          # DA from SRH either way
        spec["srh"] = dict(spec["srh"])
        spec["srh"]["segments_left"] = 0
    return spec


def synthesize_run(run_dir: Path, defect: bool) -> Path:
    experiment_path = generate_experiment("BH001")
    experiment = read_json(experiment_path)
    next_sid = experiment["sid_plan"]["next_sid"]
    rig = experiment["rig"]

    run_dir.mkdir(parents=True, exist_ok=True)
    generate_expected(experiment_path, run_dir, "iproute2")

    # pcaps: ingress exactly as injected; egress as the DUT would emit
    ingress_frames, egress_frames, injection_vectors = [], [], {}
    for vec in experiment["vectors"]:
        for seq in range(1, vec["count"] + 1):
            ingress_frames.append(build_frame(
                MAC_TESTER, MAC_DUT1, vec["packet"], vec["icmp_id"], seq))
            spec = _egress_spec(vec, next_sid, defect)
            if spec:
                egress_frames.append(build_frame(
                    MAC_DUT2, MAC_HELPER, spec, vec["icmp_id"], seq))
        injection_vectors[vec["name"]] = {
            "icmp_id": vec["icmp_id"], "count": vec["count"],
            "seq_range": [1, vec["count"]], "pcap": f"{vec['name']}.pcap",
            "replay_rc": 0, "replay_result": {"sent": vec["count"], "synthetic": True}}
    pcap_dir = run_dir / "pcaps"
    pcap_dir.mkdir(exist_ok=True)
    write_pcap(pcap_dir / "dut_eth1.pcap", ingress_frames)
    write_pcap(pcap_dir / "dut_eth2.pcap", egress_frames)
    write_json(run_dir / "injection.json",
               {"node": "tester", "iface": "eth1", "synthetic": True,
                "vectors": injection_vectors, "all_rc_zero": True})

    # state snapshots
    total_in = sum(v["count"] for v in experiment["vectors"])
    total_out = len(egress_frames)
    pre = {"dut": {"eth1": {"mac": MAC_DUT1, "up": True, "rx_packets": 100,
                            "tx_packets": 50, "rx_bytes": 0, "tx_bytes": 0},
                   "eth2": {"mac": MAC_DUT2, "up": True, "rx_packets": 40,
                            "tx_packets": 90, "rx_bytes": 0,
                            "tx_bytes": 0}}}
    post = {"dut": {"eth1": dict(pre["dut"]["eth1"],
                                 rx_packets=100 + total_in),
                    "eth2": dict(pre["dut"]["eth2"],
                                 tx_packets=90 + total_out)}}
    state = run_dir / "state"
    for phase, data in (("pre", pre), ("post", post)):
        write_json(state / f"interfaces_{phase}.json",
                   {"observer": "interfaces", "phase": phase,
                    "stamp": {"utc": utc_now(), "synthetic": True},
                    "data": data})
    locator = experiment["behavior"]["locator"]
    route_line = (f"{locator} encap seg6local action End flavors "
                  f"next-csid lblen 32 nflen 16 dev eth1")
    for name in ("routing", "system", "topology"):
        write_json(state / f"{name}_post.json",
                   {"observer": name, "phase": "post",
                    "stamp": {"utc": utc_now(), "synthetic": True},
                    "data": {"synthetic": True,
                             "seg6local": [route_line]}})

    # installation gate (synthetic PASS: the gate itself needs a rig)
    write_json(run_dir / "install_verification.json",
               {"timestamp": utc_now(), "node": "dut", "synthetic": True,
                "gate_passed": True,
                "checks": [{"check": "synthetic-gate",
                            "description": "offline self-test stand-in",
                            "expected": route_line,
                            "observed": route_line, "result": "PASS"}]})
    write_manifest(run_dir, "BH001", "iproute2",
                   {"kernel": "<synthetic>", "frr_version": "<synthetic>",
                    "image": "<synthetic>"},
                   {"containerlab_version": "<synthetic>"},
                   experiment_path)

    # real pipeline from here on
    characterize(run_dir, "dut:eth1", "dut:eth2")
    verify(run_dir)
    write_evidence_index(run_dir)
    write_report(run_dir)
    update_library(run_dir, run_dir.parents[1])
    return run_dir


def main() -> int:
    root = RESULTS_ROOT / "selftest"
    if root.exists():
        shutil.rmtree(root)
    failures = 0
    for label, defect, want in (("positive-control", False, "VERIFIED"),
                                ("negative-control", True, "FAILED")):
        run_dir = synthesize_run(root / "BH001" / label, defect)
        got = read_json(run_dir / "comparison.json")["verdict"]
        ok = got == want
        failures += not ok
        print(f"{label}: verdict {got} (expected {want}) "
              f"{'OK' if ok else '** SELF-TEST FAILURE **'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
