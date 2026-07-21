"""run_experiment.py — run ONE behavior end to end.

    deploy  ->  traffic (OBSERVE)  ->  characterize  ->  verify  ->  report

Usage:
    python3 -m srv6observe.run_experiment behaviors/uN.yaml
    python3 -m srv6observe.run_experiment --all      # every behaviors/*.yaml

Requires the rig to be running:
    sudo containerlab deploy -t lab.clab.yml

A behavior that does not install is not an error: the run completes with
verdict NOT_INSTALLED and a report (that is a platform finding).
"""

import sys
from datetime import date
from pathlib import Path

from .lab import ROOT

from .lab import load_lab, load_yaml, dexec, RESULTS
from . import deploy as deploy_mod
from . import traffic as traffic_mod
from . import characterize as char_mod
from . import verify as verify_mod
from . import report as report_mod


def _env(lab) -> dict:
    _, kernel = dexec(lab, "dut", ["uname", "-r"])
    _, frr = dexec(lab, "dut", ["sh", "-c",
                                "vtysh -c 'show version' 2>/dev/null | head -1"])
    return {"kernel": kernel.strip() or "unknown",
            "frr": frr.strip() or "n/a",
            "date": date.today().isoformat()}


def _rig_up(lab) -> bool:
    _, status = dexec(lab, "dut", ["true"])
    return "Error" not in status and "No such container" not in status


def run(behavior_path: str) -> str:
    lab = load_lab()
    behavior = load_yaml(behavior_path)
    out_dir = RESULTS / behavior["id"]
    out_dir.mkdir(parents=True, exist_ok=True)

    if not _rig_up(lab):
        raise SystemExit("rig not running — deploy it first:\n"
                         "    sudo containerlab deploy -t lab.clab.yml")
    env = _env(lab)

    # 0. fail fast if the rig cannot produce evidence (send + capture)
    traffic_mod.preflight(lab)

    # 1. deploy + installation check
    deployment = deploy_mod.deploy(lab, behavior)

    try:
        if not deployment["installed"]:
            result = verify_mod.verify(behavior, {}, installed=False)
            report_mod.write(out_dir, lab, behavior, {}, deployment, result, env)
            print(f"{behavior['id']}: NOT_INSTALLED  ({out_dir / 'report.md'})")
            return str(out_dir)

        # 2-4. observe -> characterize -> verify
        meta = traffic_mod.run_traffic(lab, behavior, out_dir)
        characterization = char_mod.characterize(out_dir, meta["probes"])
        result = verify_mod.verify(behavior, characterization, installed=True)

        # 5. report
        report_mod.write(out_dir, lab, behavior, characterization,
                         deployment, result, env)
        print(f"{behavior['id']}: {result['verdict']}  ({out_dir / 'report.md'})")
        return str(out_dir)

    finally:
        # Guarantee cleanup even if traffic or characterization crashes
        deploy_mod.cleanup(lab, behavior)


def run_all() -> None:
    """Run every behaviors/*.yaml in turn (shared summary table)."""
    files = sorted((ROOT / "behaviors").glob("*.yaml"))
    if not files:
        raise SystemExit("no behavior files in behaviors/")
    for f in files:
        run(str(f))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python3 -m srv6observe.run_experiment "
                         "behaviors/<name>.yaml | --all")
    if sys.argv[1] == "--all":
        run_all()
    else:
        run(sys.argv[1])