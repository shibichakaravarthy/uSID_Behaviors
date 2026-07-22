"""run_experiment.py — run a behavior as N deterministic single-probe runs.

    For each run: deploy -> traffic (OBSERVE) -> characterize -> verify
    Aggregate the per-run verdicts and report consistency across runs.

Usage:
    python3 -m srv6observe.run_experiment behaviors/uN.yaml             # 5 runs
    python3 -m srv6observe.run_experiment behaviors/uN.yaml --runs 3
    python3 -m srv6observe.run_experiment --all                         # all behaviors

Requires the rig to be running:
    sudo containerlab deploy -t lab.clab.yml

A behavior that does not install is not an error: the run completes with
verdict NOT_INSTALLED and a report (that is a platform finding).

Deterministic methodology (v2):
- each probe sends count: 1 (single packet), so the capture is clean
  (1 packet in = 1 frame at ingress/egress);
- each behavior is run N times (default 5);
- the reported verdict is the aggregate over those N runs.

Two levels of repeatability are distinguished and must not be conflated:
`packet_consistency` (within one run, across that run's packets) is a
check inside verify.py; `consistency_score` (across runs) is computed
here. A behavior can be internally consistent in every run yet flip its
verdict between runs — that is what the aggregate is for.

Artefact layout per behavior:
    results/<id>/aggregate.json     the across-run verdict (this module)
    results/<id>/run-NN/            per-run pcaps and evidence
    results/<id>/observation.json   the representative run (report.py)
    results/<id>/report.md          the human report (report.py)
    results/summary.{json,md}       one row per behavior (report.py)

The aggregate is written to `aggregate.json`, NOT `observation.json`:
report.py owns the latter, and writing both to one path would leave
whichever ran last on disk.
"""

import json
import sys
from collections import Counter
from datetime import date

from .lab import ROOT, load_lab, load_yaml, dexec, RESULTS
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
    rc, status = dexec(lab, "dut", ["true"])
    return rc == 0 and "No such container" not in status


def _run_single(lab, behavior, out_dir, run_num):
    """One iteration: deploy -> observe -> characterize -> verify.

    Always returns a record. A run that raises during observation is
    recorded as an error rather than aborting the remaining runs: losing
    four good runs because the third hit a capture race would discard
    evidence that is still valid.
    """
    run_dir = out_dir / f"run-{run_num:02d}"
    run_dir.mkdir(parents=True, exist_ok=True)

    record = {"run": run_num, "installed": False, "deployment": None,
              "characterization": None, "verification": None,
              "error": None, "cleanup_problems": []}
    try:
        deployment = deploy_mod.deploy(lab, behavior)
        record["deployment"] = deployment
        if not deployment["installed"]:
            return record

        record["installed"] = True
        meta = traffic_mod.run_traffic(lab, behavior, run_dir)
        characterization = char_mod.characterize(run_dir, meta["probes"])
        verification = verify_mod.verify(behavior, characterization,
                                         installed=True)
        record["characterization"] = characterization
        record["verification"] = verification
        return record
    except Exception as exc:
        record["error"] = f"{type(exc).__name__}: {exc}"
        return record
    finally:
        # Guarantee cleanup even if traffic or characterization crashes.
        try:
            record["cleanup_problems"] = deploy_mod.cleanup(lab, behavior) or []
        except Exception as exc:
            record["cleanup_problems"] = [f"cleanup raised {exc}"]


def _run_verdict(record) -> str:
    if record["error"]:
        return "ERROR"
    if not record["installed"]:
        return "NOT_INSTALLED"
    return record["verification"]["verdict"]


def _aggregate_verdicts(run_results):
    """Aggregate per-run verdicts; return (verdict, consistency, detail).

    Any disagreement between runs yields UNSTABLE. A behavior that is
    VERIFIED in four runs and MISMATCH in the fifth has not been verified:
    reporting the majority verdict would present a non-reproducible result
    as a reproducible one, which is precisely the claim this framework
    exists to avoid. The per-run verdicts are retained so the split is
    auditable.
    """
    verdicts = [_run_verdict(r) for r in run_results]
    counts = Counter(verdicts)
    unique = set(verdicts)

    if len(unique) == 1:
        verdict = verdicts[0]
        return verdict, 1.0, f"consistent {verdict} across all {len(verdicts)} runs"

    majority, majority_n = counts.most_common(1)[0]
    return ("UNSTABLE", majority_n / len(verdicts),
            f"verdict differed across runs: {dict(counts)}; "
            f"most frequent was {majority} ({majority_n}/{len(verdicts)})")


def _representative(run_results):
    """The run whose evidence backs the markdown report.

    Prefer the first run matching the aggregate outcome; the report must
    illustrate the verdict it accompanies, not an unrelated run.
    """
    for r in run_results:
        if r["installed"] and r["verification"]:
            return r
    return run_results[0] if run_results else None


def run(behavior_path: str, runs: int = 5) -> str:
    if runs < 1:
        raise SystemExit("--runs must be at least 1")

    lab = load_lab()
    behavior = load_yaml(behavior_path)
    out_dir = RESULTS / behavior["id"]
    out_dir.mkdir(parents=True, exist_ok=True)

    if not _rig_up(lab):
        raise SystemExit("rig not running — deploy it first:\n"
                         "    sudo containerlab deploy -t lab.clab.yml")

    traffic_mod.preflight(lab)
    env = _env(lab)

    run_results = []
    for run_num in range(1, runs + 1):
        print(f"  Run {run_num}/{runs} of {behavior['id']}...",
              end=" ", flush=True)
        record = _run_single(lab, behavior, out_dir, run_num)
        run_results.append(record)
        print(_run_verdict(record), flush=True)
        if record["error"]:
            print(f"    ! {record['error']}", flush=True)

    aggregate_verdict, consistency, consistency_detail = \
        _aggregate_verdicts(run_results)

    aggregate = {
        "behavior": behavior["id"],
        "name": behavior.get("name", ""),
        "rfc": behavior.get("rfc", ""),
        "runs": runs,
        "consistency_score": consistency,
        "consistency_detail": consistency_detail,
        "aggregate_verdict": aggregate_verdict,
        "installed": all(r["installed"] for r in run_results),
        "individual_verdicts": [_run_verdict(r) for r in run_results],
        "errors": [r["error"] for r in run_results if r["error"]],
        "cleanup_problems": [p for r in run_results
                             for p in r["cleanup_problems"]],
        "env": env,
    }
    # Distinct filename: report.py owns observation.json.
    (out_dir / "aggregate.json").write_text(
        json.dumps(aggregate, indent=2) + "\n")

    rep = _representative(run_results)
    if rep and rep["verification"]:
        report_mod.write(out_dir, lab, behavior, rep["characterization"],
                         rep["deployment"], rep["verification"], env,
                         aggregate=aggregate)
    else:
        # Nothing installed (or every run errored): minimal report.
        result = verify_mod.verify(behavior, {}, installed=False)
        deployment = (rep["deployment"] if rep and rep["deployment"]
                      else {"installed": False,
                            "installed_route": "<no route>",
                            "install_checks": [], "install_output": ""})
        report_mod.write(out_dir, lab, behavior, {}, deployment, result, env,
                         aggregate=aggregate)

    print(f"\n{behavior['id']}: {aggregate_verdict} "
          f"(consistency: {consistency:.1%}, runs: {runs}) "
          f"({out_dir / 'report.md'})")
    if consistency < 1.0:
        print(f"  ! {consistency_detail}")
    return str(out_dir)


def run_all(runs: int = 5) -> None:
    """Run every behaviors/*.yaml N times (shared summary table)."""
    files = sorted((ROOT / "behaviors").glob("*/behavior.yaml"))
    if not files:
        raise SystemExit("no behavior files in behaviors/")
    for f in files:
        run(str(f), runs=runs)


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(
        description="Run SRv6 behavior experiments with repeated "
                    "deterministic runs")
    parser.add_argument("--all", action="store_true", help="run all behaviors")
    parser.add_argument("--runs", type=int, default=5,
                        help="number of repeated runs (default: 5)")
    parser.add_argument("behavior", nargs="?",
                        help="path to a behavior YAML file")
    args = parser.parse_args(argv)

    if args.all:
        run_all(runs=args.runs)
    elif args.behavior:
        run(args.behavior, runs=args.runs)
    else:
        parser.print_help()
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())