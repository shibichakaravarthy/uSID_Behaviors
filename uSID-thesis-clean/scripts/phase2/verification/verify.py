"""verification/verify.py — mechanical comparison, verdict, confidence.

Inputs: expected.json + characterized.json (+ install_verification.json).
Output: comparison.json. Nothing else is consulted; the verdict is a pure
function of these artifacts.

Verdicts:
    NOT_SUPPORTED       installation gate failed (behavior never admitted
                        to traffic execution)
    FAILED              installed, but at least one execution check FAILed
    PARTIALLY_VERIFIED  no failures, but >=1 check SKIPped for missing
                        evidence
    VERIFIED            every check decided and passed

Confidence is DERIVED, never assigned: it counts which evidence classes
are actually present in the run directory.
    HIGH    pcaps + injection + routing + interfaces + system all present
    MEDIUM  pcaps + injection + at least one state snapshot
    LOW     anything less
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import FAIL, PASS, SKIP, read_json, utc_now, write_json
from verification.invariants import INVARIANTS

VERDICTS = ("VERIFIED", "FAILED", "PARTIALLY_VERIFIED", "NOT_SUPPORTED")

EVIDENCE_CLASSES = {
    "pcaps": lambda d: any((d / "pcaps").glob("*.pcap"))
    if (d / "pcaps").exists() else False,
    "injection": lambda d: (d / "injection.json").exists(),
    "routing": lambda d: (d / "state" / "routing_post.json").exists()
    or (d / "state" / "routing_pre.json").exists(),
    "interfaces": lambda d: (d / "state" / "interfaces_pre.json").exists()
    and (d / "state" / "interfaces_post.json").exists(),
    "system": lambda d: (d / "state" / "system_pre.json").exists()
    or (d / "state" / "system_post.json").exists(),
    "topology": lambda d: (d / "state" / "topology_pre.json").exists()
    or (d / "state" / "topology_post.json").exists(),
}


def derive_confidence(run_dir: Path) -> tuple[str, list[str]]:
    present = [name for name, probe in EVIDENCE_CLASSES.items()
               if probe(run_dir)]
    core = {"pcaps", "injection", "routing", "interfaces", "system"}
    if core.issubset(present):
        return "HIGH", present
    if {"pcaps", "injection"}.issubset(present) and \
            any(c in present for c in ("routing", "interfaces", "system")):
        return "MEDIUM", present
    return "LOW", present


def verify(run_dir: Path) -> Path:
    run_dir = Path(run_dir)
    expected = read_json(run_dir / "expected.json")
    install = read_json(run_dir / "install_verification.json") \
        if (run_dir / "install_verification.json").exists() else None
    characterized_path = run_dir / "characterized.json"
    characterized = read_json(characterized_path) \
        if characterized_path.exists() else None

    gate_passed = bool(install and install.get("gate_passed"))
    checks, vector_results = [], {}

    if gate_passed and characterized:
        counters = characterized.get("counters", {})
        for vec_name, vec_expected in expected["vectors"].items():
            vec_obs = characterized["vectors"].get(vec_name)
            rows = []
            for check in vec_expected["checks"]:
                name, params = check["invariant"], check["params"]
                if name not in INVARIANTS:
                    rows.append({"invariant": name, "params": params,
                                 "expected": "known invariant",
                                 "observed": "unknown invariant name",
                                 "result": FAIL})
                    continue
                if vec_obs is None:
                    rows.append({"invariant": name, "params": params,
                                 "expected": "vector characterized",
                                 "observed": "vector missing from "
                                             "characterized.json",
                                 "result": FAIL})
                    continue
                result, exp_s, obs_s = INVARIANTS[name](vec_obs, counters,
                                                        params)
                rows.append({"invariant": name, "params": params,
                             "expected": exp_s, "observed": obs_s,
                             "result": result})
            vector_results[vec_name] = rows
            checks += rows

    # ── verdict: a pure function of gate + check results ─────────────────
    if not gate_passed:
        verdict = "NOT_SUPPORTED"
    elif not characterized or not checks:
        verdict = "PARTIALLY_VERIFIED"
    elif any(c["result"] == FAIL for c in checks):
        verdict = "FAILED"
    elif any(c["result"] == SKIP for c in checks):
        verdict = "PARTIALLY_VERIFIED"
    else:
        verdict = "VERIFIED"

    confidence, evidence_present = derive_confidence(run_dir)

    comparison = {
        "meta": {
            "behavior_id": expected["meta"]["behavior_id"],
            "verified_at": utc_now(),
            "installation_method": expected["meta"]["installation_method"],
            "inputs": ["expected.json", "characterized.json",
                       "install_verification.json"],
        },
        "installation": {
            "gate_passed": gate_passed,
            "checks": install["checks"] if install else [],
        },
        "execution": {
            "vectors": vector_results,
            "totals": {
                "checks": len(checks),
                "pass": sum(c["result"] == PASS for c in checks),
                "fail": sum(c["result"] == FAIL for c in checks),
                "skip": sum(c["result"] == SKIP for c in checks),
            },
        },
        "confidence": confidence,
        "evidence_classes_present": evidence_present,
        "verdict": verdict,
    }
    return write_json(run_dir / "comparison.json", comparison)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir", type=Path)
    out = verify(ap.parse_args().run_dir)
    print(f"wrote {out}: verdict "
          f"{read_json(out)['verdict']}")
