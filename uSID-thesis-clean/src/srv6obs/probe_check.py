"""§27's pre-experiment validation: send a few probes and check the chain end to end.

Before a real experiment runs, seven things have to hold. This sends a small
burst of fingerprinted probes through the live laboratory, with the same capture
scope and the same generator the experiment uses, and checks each one against
the artefacts the run itself produced:

1. the fingerprint is present in what was generated;
2. the parser extracts it from the capture;
3. the PacketID is reconstructed correctly (decoded == generated);
4. the capture sees the probes;
5. the payload is unchanged at every observation;
6. the ICMPv6 sequence field agrees with the fingerprint's;
7. no PacketID is duplicated.

It writes into ``results/validation/`` and never into an experiment tree, so a
validation burst can never be mistaken for experimental evidence. It is also
NOT a verdict about SRv6: every check here is about the correlation instrument.
A check that fails says the instrument is not ready, not that a behaviour did or
did not execute.

Usage::

    python -m srv6obs.probe_check --policy P01 --representation classic --count 5

Exits non-zero if any check fails, so it can gate an experiment run.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs import pipeline, probe, run as run_module  # noqa: E402


def _check(name: str, passed: bool, detail: str) -> dict[str, Any]:
    return {"check": name, "passed": bool(passed), "detail": detail}


def evaluate(run_dir: Path) -> dict[str, Any]:
    """Run the seven checks against one completed run directory.

    Reads only what the run wrote. Separated from the sending so it can be
    re-run over an archived burst without touching the laboratory.
    """
    run_dir = Path(run_dir)
    document = yaml.safe_load((run_dir / "run.yaml").read_text()) or {}
    manifests = json.loads(
        (run_dir / "raw" / "traffic" / "traffic_manifest.json").read_text())
    observations = [
        json.loads(line)
        for line in (run_dir / "derived" / "observations.jsonl").read_text().splitlines()
        if line.strip()
    ]
    summary = json.loads((run_dir / "derived" / "correlation_summary.json").read_text())

    generated: list[str] = []
    for manifest in manifests.get("manifests") or []:
        generated.extend(entry["packet_id"] for entry in manifest.get("packets") or [])

    probes = [record for record in observations
              if (record.get("probe") or {}).get("fingerprint_status") == probe.STATUS_PRESENT]
    observed_ids = {record["probe"]["packet_id"] for record in probes}
    damaged = [record for record in observations
               if (record.get("probe") or {}).get("fingerprint_status")
               in (probe.STATUS_TRUNCATED, probe.STATUS_CRC_MISMATCH,
                   probe.STATUS_UNKNOWN_VERSION)]
    altered = [record for record in probes if record["probe"]["payload_intact"] is False]
    mismatched = [record for record in probes
                  if record["probe"]["icmpv6_sequence_matches_fingerprint"] is False]
    unexpected = sorted(observed_ids - set(generated))
    missing = [pid for pid in generated if pid not in observed_ids]

    checks = [
        _check(
            "1. fingerprint present in what was generated",
            bool(generated),
            f"the traffic manifest lists {len(generated)} PacketID(s), each encoded into "
            f"its own probe payload"),
        _check(
            "2. the parser extracts the fingerprint",
            bool(probes) and not damaged,
            f"{len(probes)} observation(s) carry an intact fingerprint; "
            f"{len(damaged)} carry a damaged one"),
        _check(
            "3. PacketID reconstructed correctly",
            bool(observed_ids) and not unexpected,
            "every decoded PacketID appears in the manifest"
            if not unexpected else
            f"{len(unexpected)} decoded PacketID(s) are not in the manifest: {unexpected[:5]}"),
        _check(
            "4. the capture sees the probes",
            not missing,
            f"{len(generated) - len(missing)}/{len(generated)} generated packet(s) were "
            f"observed somewhere" + (f"; not observed: {missing[:5]}" if missing else "")),
        _check(
            "5. payload unchanged along the path",
            not altered,
            f"{len(probes) - len(altered)}/{len(probes)} observation(s) carry the exact "
            f"payload bytes their identity encodes to"),
        _check(
            "6. ICMPv6 sequence agrees with the fingerprint",
            not mismatched,
            f"{len(mismatched)} disagreement(s) between the ICMPv6 sequence field and the "
            f"sequence in the payload"),
        _check(
            "7. no duplicate PacketID",
            summary.get("duplicate_fingerprint_count", 0) == 0,
            f"{summary.get('duplicate_fingerprint_count', 0)} fingerprint(s) were carried by "
            f"more than one ICMPv6 echo key"),
    ]

    points = sorted({(record["observation_point"]["node"],
                      record["observation_point"]["interface"]) for record in probes})
    return {
        "schema": "probe-check-v1",
        "run_id": document.get("run_id"),
        "run_directory": str(run_dir),
        "policy_id": document.get("policy_id"),
        "representation": document.get("representation"),
        "packets_generated": len(generated),
        "packets_observed": len(observed_ids),
        "probe_observations": len(probes),
        "interfaces_with_probe_observations": len(points),
        "nodes_with_probe_observations": len({node for node, _ in points}),
        "observation_points": [f"{node}/{interface}" for node, interface in points],
        "packets_not_observed": missing,
        "checks": checks,
        "checks_passed": sum(1 for check in checks if check["passed"]),
        "checks_total": len(checks),
        "all_passed": all(check["passed"] for check in checks),
        "note": (
            "these checks are about the correlation instrument, never about SRv6 "
            "execution. A failure here means the identity chain is not ready"
        ),
    }


def run_check(policy_id: str, representation: str, count: int,
              repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Send *count* probes through the live lab and evaluate the result.

    The run is written under ``results/validation/`` by temporarily pointing the
    pipeline's run-directory hook there — the same mechanism EXP1's runner uses
    — so a validation burst is stored beside the experiments but never inside
    one, and ``run_experiment.py``'s numbering is untouched.
    """
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    validation_root = Path(repo_root) / "results" / "validation" / f"probe_check_{stamp}"

    original_directory = pipeline.run_directory
    original_number = pipeline.next_run_number

    def check_run_directory(policy: str, run_number: int, root: Path) -> Path:
        return validation_root / f"{policy}-{representation}-run_{run_number:03d}"

    pipeline.run_directory = check_run_directory
    pipeline.next_run_number = lambda policy, root: 1
    try:
        # Only the count is overridden. The payload size, the interval, the
        # endpoints and the capture scope stay exactly as the policy declares
        # them, so the burst exercises the probe format the experiment will send
        # rather than a smaller relative of it.
        summary = run_module.execute_run(
            policy_id, representation, Path(repo_root),
            traffic_overrides={"count": count},
        )
    finally:
        pipeline.run_directory = original_directory
        pipeline.next_run_number = original_number

    result = evaluate(Path(summary["run_directory"]))
    result["run_summary_status"] = summary.get("status")
    report_path = validation_root / "probe_check.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(result, indent=2) + "\n")
    result["report"] = str(report_path)
    return result


def format_result(result: dict[str, Any]) -> str:
    lines = [
        f"probe check — {result['policy_id']} [{result['representation']}]  "
        f"run {result['run_id']}",
        f"  generated {result['packets_generated']}   observed "
        f"{result['packets_observed']}   probe observations {result['probe_observations']} "
        f"across {result['interfaces_with_probe_observations']} interface(s) on "
        f"{result['nodes_with_probe_observations']} node(s)",
        "",
    ]
    for check in result["checks"]:
        lines.append(f"  [{'ok  ' if check['passed'] else 'FAIL'}] {check['check']}")
        lines.append(f"         {check['detail']}")
    lines.append("")
    lines.append(f"  {result['checks_passed']}/{result['checks_total']} check(s) passed")
    if not result["all_passed"]:
        lines.append("  the correlation instrument is NOT ready; do not start the experiment")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--policy", default="P01")
    parser.add_argument("--representation", default="classic")
    parser.add_argument("--count", type=int, default=5,
                        help="how many probes to send (default 5, as §27 asks)")
    parser.add_argument("--evaluate-only", type=Path, default=None, metavar="RUN_DIR",
                        help="re-run the checks over an existing run directory and send "
                             "no traffic")
    args = parser.parse_args()

    if args.evaluate_only is not None:
        result = evaluate(args.evaluate_only)
    else:
        result = run_check(args.policy, args.representation, args.count)
    print(format_result(result))
    print(f"\n  report: {result.get('report', '(not written)')}")
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
