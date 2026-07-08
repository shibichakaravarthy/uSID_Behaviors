"""deployment/deploy.py — install the behavior under test on the DUT.

Two installation methods, both first-class experiment variables:

    iproute2  kernel seg6local route installed directly (Run B)
    frr       locator configured via vtysh; whether FRR programs the
              kernel route is precisely what the installation gate then
              measures (Run A — the FRR 10.6.0 End.uN gap probe)

Every command and its output is recorded to deployment.json in the run
directory: deployment actions are themselves evidence.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import node_sh, utc_now, vtysh, write_json


def deploy(experiment: dict, method: str, run_dir: Path) -> dict:
    rig = experiment["rig"]
    prefix, dut = rig["lab_prefix"], rig["dut"]["node"]
    record = {"method": method, "node": dut, "started": utc_now(),
              "commands": []}

    if method == "iproute2":
        for cmd in experiment["deployment"]["iproute2"]:
            rc, out = node_sh(prefix, dut, cmd)
            record["commands"].append({"cmd": cmd, "rc": rc,
                                       "output": out.strip()})
    elif method == "frr":
        cmds = experiment["deployment"]["frr"]
        rc, out = vtysh(prefix, dut, *cmds)
        record["commands"].append({"cmd": " / ".join(cmds), "rc": rc,
                                   "output": out.strip()})
    else:
        raise ValueError(f"unknown installation method {method}")

    record["finished"] = utc_now()
    record["all_rc_zero"] = all(c["rc"] == 0 for c in record["commands"])
    write_json(run_dir / "deployment.json", record)
    return record


def cleanup(experiment: dict, run_dir: Path | None = None) -> list:
    """Remove behavior state so consecutive runs start clean."""
    rig = experiment["rig"]
    prefix, dut = rig["lab_prefix"], rig["dut"]["node"]
    results = []
    for cmd in experiment["deployment"].get("cleanup", []):
        rc, out = node_sh(prefix, dut, cmd)
        results.append({"cmd": cmd, "rc": rc, "output": out.strip()})
    # FRR-side cleanup: remove the locator if Run A left it behind.
    vtysh(prefix, dut, "configure terminal", "segment-routing", "srv6",
          "locators", "no locator MAIN", "exit", "exit", "exit", "exit")
    if run_dir:
        write_json(run_dir / "cleanup.json",
                   {"finished": utc_now(), "commands": results})
    return results
