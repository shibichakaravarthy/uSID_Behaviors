"""Experiment 5 — acquisition: N independent repetitions of the Experiment 1 run.

Experiment 5 introduces **no observation methodology of its own**.  Every
repetition is one call to :func:`srv6obs.run.execute_run` — the same function
that acquired the Experiment 1 corpus — with the same policy files, the same
capture scope, the same probe generator, the same fingerprint format, the same
correlator, the same event reconstruction.  What this module adds is:

* an experiment identity of ``E5``, DECLARED before transmission and frozen
  into ``run.yaml``, the traffic manifest and every PacketID
  (:mod:`srv6obs.identity`), so no E5 packet can be confused with an E1 one;
* a run directory tree of its own, so Experiment 1's raw evidence is neither
  moved nor written to (§19);
* an explicit pre-run environment gate (§13) and post-run admission gate (§14),
  both recorded as evidence rather than asserted in prose.

The run directory is redirected by rebinding ``pipeline.run_directory`` and
``pipeline.next_run_number``.  That is the mechanism
:mod:`srv6obs.experiments.exp1.runner` already uses for the same purpose; it
keeps the engine itself untouched, which §21 requires.

    PYTHONPATH=src python -m srv6obs.experiments.exp5.acquire --all
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from srv6obs import identity, pipeline  # noqa: E402

#: The experiment every repetition declares.  Never inferred from a path.
EXPERIMENT = "E5"

#: §6: five independent repetitions per applicable condition.
RUNS_PER_CONDITION = 5

POLICIES = ("P01", "P02", "P03")
REPRESENTATIONS = ("classic", "usid")

E5_ROOT = REPO_ROOT / "results" / "EXP5"
RUNS_ROOT = E5_ROOT / "runs"

#: Which containerlab topology carries each representation.  Two labs are
#: deployed side by side and the classic and NEXT-CSID node configurations live
#: in differently named trees; reading the wrong one would fabricate a
#: representation difference, so the mapping is stated once, here.
LAB_OF = {"classic": "srv6-lab", "usid": "uSID-lab"}

_current_representation = "classic"

_RUN_DIR = re.compile(r"^R(\d+)$")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Run directory redirection
# ---------------------------------------------------------------------------

def e5_run_directory(policy_id: str, run_number: int, repo_root: Path) -> Path:
    return RUNS_ROOT / policy_id / _current_representation / f"R{run_number:02d}"


def e5_next_run_number(policy_id: str, repo_root: Path) -> int:
    """The next unused repetition number *within this condition*.

    Counted per (policy, representation), not per policy: classic and uSID are
    separate conditions and must not share a counter.
    """
    condition_dir = RUNS_ROOT / policy_id / _current_representation
    if not condition_dir.is_dir():
        return 1
    used = [int(m.group(1)) for child in condition_dir.iterdir()
            if child.is_dir() and (m := _RUN_DIR.match(child.name))]
    return max(used) + 1 if used else 1


def install_redirect() -> None:
    pipeline.run_directory = e5_run_directory
    pipeline.next_run_number = e5_next_run_number


# ---------------------------------------------------------------------------
# §13 pre-run validation
# ---------------------------------------------------------------------------

def _docker(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)


def _running_containers() -> set[str]:
    result = _docker("ps", "--format", "{{.Names}}")
    return set(result.stdout.split()) if result.returncode == 0 else set()


def preflight_environment(policy_id: str, representation: str) -> dict[str, Any]:
    """The environment gate that runs BEFORE the laboratory is contacted.

    The engine's own :func:`srv6obs.qualify.run_preflight` checks routing, SIDs
    and capture interfaces once a run has started.  This gate checks the things
    that must hold before a run is even attempted, and that the engine cannot
    check for itself: that the right lab is up, that no capture process from an
    earlier run is still writing, that no experiment state is still installed,
    and that no link is administratively down from a fault experiment.
    """
    checks: list[dict[str, Any]] = []

    def check(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "status": "PASS" if passed else "FAIL",
                       "detail": detail})

    lab = LAB_OF[representation]
    running = _running_containers()
    lab_nodes = sorted(n for n in running if n.startswith(f"clab-{lab}-"))
    check("lab_deployed", len(lab_nodes) > 0,
          f"{len(lab_nodes)} container(s) of {lab} running")

    # The plan names the SR-capable nodes this condition observes; every one of
    # them must be up, and every one of their links must be up.
    plan = pipeline.plan_run(policy_id, representation, REPO_ROOT,
                             experiment=EXPERIMENT)
    topology = plan["topology"]
    required = topology.sr_capable_nodes()
    missing = [n for n in required if f"clab-{lab}-{n}" not in running]
    check("sr_capable_nodes_running", not missing,
          "all present" if not missing else f"absent: {', '.join(missing)}")

    down_links: list[str] = []
    stale_captures: list[str] = []
    for node in required:
        container = f"clab-{lab}-{node}"
        if container not in running:
            continue
        links = _docker("exec", container, "ip", "-br", "link", "show")
        for line in links.stdout.splitlines():
            fields = line.split()
            if len(fields) < 2:
                continue
            name = fields[0].split("@")[0]
            if name in ("lo", "eth0"):
                continue
            if fields[1] not in ("UP", "UNKNOWN"):
                down_links.append(f"{node}:{name}={fields[1]}")
        procs = _docker("exec", container, "sh", "-c", "pgrep -c tcpdump || true")
        count = (procs.stdout or "0").strip() or "0"
        if count not in ("0", ""):
            stale_captures.append(f"{node}:{count}")

    # §13: no Experiment 4 fault may remain active.  A fault is applied by
    # taking a link down, so a link that is not UP is the observable form of a
    # residual fault as well as of any other environment defect.
    check("no_link_down", not down_links,
          "every declared link is UP"
          if not down_links else f"down: {', '.join(down_links)}")
    check("no_stale_capture", not stale_captures,
          "no tcpdump running in any observed node"
          if not stale_captures else f"tcpdump present on {', '.join(stale_captures)}")

    # A behaviour that binds a VRF table needs `net.vrf.strict_mode = 1` in the
    # executing node's network namespace: without it the kernel refuses
    # `seg6local action End.DT6 vrftable <n>` outright. The deployment script sets
    # it, but a sysctl is namespace state and not installed state, and it was
    # found at 0 on one lab's egress PE after a redeploy while the VRF and its
    # guard route were both present. Checking it here turns a run that fails
    # halfway into a precondition that fails before anything is contacted (§13).
    vrf_nodes = sorted({i.node for i in plan["policy"].program().instructions
                        if i.behaviour == "End.DT6"})
    for node in vrf_nodes:
        result = _docker("exec", f"clab-{lab}-{node}", "sysctl", "-n",
                         "net.vrf.strict_mode")
        value = (result.stdout or "").strip()
        check(f"vrf_strict_mode_{node}", value == "1",
              f"{node}: net.vrf.strict_mode={value or 'unreadable'}; "
              "End.DT6 binds VRF table "
              + str(next(i.arguments.get("vrf_table")
                         for i in plan["policy"].program().instructions
                         if i.node == node and i.behaviour == "End.DT6")))

    active = REPO_ROOT / "runtime" / "active_experiment.json"
    state = json.loads(active.read_text()) if active.is_file() else {"status": "NONE"}
    check("no_experiment_state_installed", state.get("status") == "NONE",
          f"runtime/active_experiment.json status={state.get('status')}")

    target = e5_run_directory(policy_id, e5_next_run_number(policy_id, REPO_ROOT),
                              REPO_ROOT)
    check("target_directory_free", not target.exists(),
          f"{target.relative_to(REPO_ROOT)} does not exist")

    passed = all(c["status"] == "PASS" for c in checks)
    return {
        "schema": "e5-preflight-v1",
        "experiment": EXPERIMENT,
        "policy_id": policy_id,
        "representation": representation,
        "lab": lab,
        "checked_at": utc_now(),
        "checks": checks,
        "passed": passed,
        "passed_count": sum(1 for c in checks if c["status"] == "PASS"),
        "total_count": len(checks),
    }


# ---------------------------------------------------------------------------
# §14 post-run validation / admission
# ---------------------------------------------------------------------------

def _json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text()) if path.is_file() else {}


def _yaml(path: Path) -> dict[str, Any]:
    return (yaml.safe_load(path.read_text()) or {}) if path.is_file() else {}


def validate_run(run_dir: Path) -> dict[str, Any]:
    """The admission gate.  A run enters the analysis corpus only if it passes.

    Nothing here repairs anything.  A run that fails is recorded, kept on disk
    and reported (§Rule 9); it is simply not counted as a repetition.
    """
    run_dir = Path(run_dir)
    checks: list[dict[str, Any]] = []

    def check(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "status": "PASS" if passed else "FAIL",
                       "detail": detail})

    document = _yaml(run_dir / "run.yaml")
    summary = _json(run_dir / "run_summary.json")

    check("run_completed", document.get("status") == "complete",
          f"run.yaml status={document.get('status')}")

    chain = identity.chain(run_dir)
    check("identity_chain_consistent", chain["consistent"],
          f"experiment={chain['experiment']}; links={chain['links']}")
    check("experiment_is_e5", identity.equivalent(chain["experiment"], EXPERIMENT),
          f"declared experiment {chain['experiment']!r}")

    # Traffic: the pre-transmission manifest is immutable evidence of what was
    # generated, so probe accounting is read from it and not from a log line.
    manifests = _json(run_dir / "raw" / "traffic" / "traffic_manifest.json").get("manifests", [])
    generated = sum(len(m.get("packets", [])) for m in manifests)
    packet_ids = [p.get("packet_id") for m in manifests for p in m.get("packets", [])]
    check("traffic_manifest_present", bool(manifests),
          f"{len(manifests)} manifest(s), {generated} PacketID(s)")
    check("probe_count_as_declared", generated == 100,
          f"{generated} probe(s) generated; policy declares 100")
    check("packet_ids_unique", len(packet_ids) == len(set(packet_ids)),
          f"{len(set(packet_ids))} distinct of {len(packet_ids)}")

    # Captures: every selected interface must have produced a readable file.
    completeness = _json(run_dir / "derived" / "capture_completeness.json")
    selected = completeness.get("interfaces_selected")
    produced = completeness.get("capture_files_produced")
    readable = completeness.get("capture_files_readable")
    check("captures_produced", bool(selected) and produced == selected,
          f"{produced}/{selected} capture file(s) produced")
    check("captures_readable", bool(selected) and readable == selected,
          f"{readable}/{selected} capture file(s) readable end to end")
    check("no_capture_missing", not completeness.get("captures_missing"),
          f"missing: {completeness.get('captures_missing')}")

    # Correlation: no ambiguity, no duplicate identity, and at least one
    # forward-direction packet actually correlated.
    correlation = _json(run_dir / "derived" / "correlation_summary.json")
    counts = correlation.get("correlation_counts", {})
    forward = (correlation.get("uniquely_correlated_packets_by_direction", {})
               .get("forward", 0))
    check("no_ambiguous_correlation", counts.get("ambiguous", 1) == 0,
          f"ambiguous={counts.get('ambiguous')}")
    check("no_duplicate_packet_identity",
          counts.get("duplicate_id", 1) == 0
          and not correlation.get("duplicate_fingerprints"),
          f"duplicate_id={counts.get('duplicate_id')}, "
          f"duplicate_fingerprints={correlation.get('duplicate_fingerprint_count')}")
    check("forward_packets_correlated", forward > 0,
          f"{forward} forward probe(s) correlated across observation points")

    # Derived evidence the repeatability analysis reads.
    for name in ("execution_events.jsonl", "observations.jsonl", "frames.jsonl",
                 "capture_completeness.json", "correlation_summary.json"):
        path = run_dir / "derived" / name
        check(f"derived_{name}", path.is_file() and path.stat().st_size > 0,
              f"{'present' if path.is_file() else 'absent'}")
    check("expected_trace_present",
          (run_dir / "expected" / "expected_execution.json").is_file(),
          "expected/expected_execution.json")

    # §15: the frozen fingerprint manifest of the raw acquisition.
    check("evidence_manifest_frozen", (run_dir / "manifest.sha256").is_file(),
          "manifest.sha256")

    # Node state, pre and post, is the O_CP / O_DP evidence base.
    pre = run_dir / "raw" / "node_state" / "pre"
    post = run_dir / "raw" / "node_state" / "post"
    check("node_state_collected",
          pre.is_dir() and post.is_dir() and any(pre.iterdir()) and any(post.iterdir()),
          f"pre={len(list(pre.iterdir())) if pre.is_dir() else 0} node(s), "
          f"post={len(list(post.iterdir())) if post.is_dir() else 0} node(s)")

    admitted = all(c["status"] == "PASS" for c in checks)
    return {
        "schema": "e5-run-validation-v1",
        "run_id": document.get("run_id") or summary.get("run_id"),
        "run_directory": str(run_dir.relative_to(REPO_ROOT)),
        "policy_id": document.get("policy_id"),
        "representation": document.get("representation"),
        "validated_at": utc_now(),
        "checks": checks,
        "passed_count": sum(1 for c in checks if c["status"] == "PASS"),
        "total_count": len(checks),
        "admitted": admitted,
    }


# ---------------------------------------------------------------------------
# Acquisition
# ---------------------------------------------------------------------------

def acquire_condition(policy_id: str, representation: str, runs: int,
                      ) -> list[dict[str, Any]]:
    """Carry out *runs* independent repetitions of one condition."""
    global _current_representation
    _current_representation = representation
    from srv6obs.run import execute_run

    validation_dir = E5_ROOT / "validation"
    validation_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []

    for index in range(1, runs + 1):
        number = e5_next_run_number(policy_id, REPO_ROOT)
        label = f"{policy_id} [{representation}] R{number:02d}  ({index}/{runs})"
        print(f"\n{'=' * 68}\n  {label}\n{'=' * 68}", flush=True)

        pre = preflight_environment(policy_id, representation)
        pre_path = validation_dir / f"pre_{policy_id}_{representation}_R{number:02d}.json"
        pre_path.write_text(json.dumps(pre, indent=2) + "\n")
        if not pre["passed"]:
            failed = [c for c in pre["checks"] if c["status"] == "FAIL"]
            print(f"  PRE-RUN GATE FAILED — not running. {failed}", flush=True)
            records.append({
                "policy_id": policy_id, "representation": representation,
                "repetition": number, "status": "not_run",
                "reason": "pre-run environment gate failed",
                "preflight": str(pre_path.relative_to(REPO_ROOT)),
            })
            break

        started = time.time()
        try:
            summary = execute_run(policy_id, representation, REPO_ROOT,
                                  repetition=number, experiment=EXPERIMENT)
            run_dir = Path(summary["run_directory"])
            status = summary.get("status", "unknown")
        except Exception as error:  # noqa: BLE001 — recorded, never hidden
            run_dir = e5_run_directory(policy_id, number, REPO_ROOT)
            status = "failed"
            print(f"  RUN FAILED: {type(error).__name__}: {error}", flush=True)
            records.append({
                "policy_id": policy_id, "representation": representation,
                "repetition": number, "status": "failed",
                "error": f"{type(error).__name__}: {error}",
                "run_directory": str(run_dir.relative_to(REPO_ROOT))
                if run_dir.exists() else None,
                "preflight": str(pre_path.relative_to(REPO_ROOT)),
                "elapsed_seconds": round(time.time() - started, 1),
            })
            continue

        post = validate_run(run_dir)
        post_path = validation_dir / f"post_{policy_id}_{representation}_R{number:02d}.json"
        post_path.write_text(json.dumps(post, indent=2) + "\n")
        print(f"  {'ADMITTED' if post['admitted'] else 'NOT ADMITTED'} — "
              f"{post['passed_count']}/{post['total_count']} post-run check(s) passed "
              f"in {time.time() - started:.0f}s", flush=True)
        if not post["admitted"]:
            for c in post["checks"]:
                if c["status"] == "FAIL":
                    print(f"    FAIL {c['check']}: {c['detail']}", flush=True)

        records.append({
            "policy_id": policy_id, "representation": representation,
            "repetition": number, "status": status,
            "run_id": summary.get("run_id"),
            "run_directory": str(run_dir.relative_to(REPO_ROOT)),
            "admitted": post["admitted"],
            "preflight": str(pre_path.relative_to(REPO_ROOT)),
            "post_validation": str(post_path.relative_to(REPO_ROOT)),
            "elapsed_seconds": round(time.time() - started, 1),
        })
    return records


def declare_campaign(conditions: list[tuple[str, str]], runs: int) -> Path:
    """Declare the E5 design BEFORE acquisition, the way E1's campaign is declared.

    Membership of the E5 corpus is a declared fact, not a count of directories:
    a run belongs iff its own frozen ``run.yaml`` says ``experiment: E5`` and
    it lies under the declared tree.
    """
    E5_ROOT.mkdir(parents=True, exist_ok=True)
    path = E5_ROOT / "campaign.json"
    document = {
        "schema": "campaign-declaration-v1",
        "campaign_id": f"EXP5_REPEATABILITY_{datetime.now(timezone.utc):%Y%m%d}",
        "experiment": EXPERIMENT,
        "declared_at": utc_now(),
        "design": {
            "conditions": [{"policy": p, "representation": r} for p, r in conditions],
            "repetitions_per_condition": runs,
            "declared_slots": len(conditions) * runs,
            "probes_per_run": 100,
        },
        "observation_methodology": {
            "source": "Experiment 1",
            "engine": "srv6obs.run.execute_run",
            "note": "Experiment 5 introduces no observation methodology. Each "
                    "repetition is one invocation of the Experiment 1 acquisition "
                    "engine with an E5 experiment identity declared before "
                    "transmission. Policies, capture scope, probe generator, "
                    "fingerprint format, correlator and event reconstruction are "
                    "unchanged.",
        },
        "membership_rule": "a run directory under results/EXP5/runs belongs to this "
                           "campaign iff its frozen run.yaml declares experiment == 'E5' "
                           "AND status == 'complete' AND it passed the post-run "
                           "admission gate recorded under results/EXP5/validation/",
        "controlled_condition": {
            "P": "policies/P0N.yaml, unchanged from Experiment 1",
            "E": "representation: classic (srv6-lab) | usid (uSID-lab)",
            "T": "topology/SRv6_lab.yml | topology/uSID_lab.yml with the mandatory "
                 "fiber model applied and verified before every observation window",
            "G": "100 ICMPv6 echo probes, 0.1 s interval, 56-byte payload, from client1",
            "O": "capture-scope-v1: every interface of every SR-capable node",
            "A": "srv6obs extract -> correlate -> events -> journey, then the "
                 "Experiment 1 five-level projection",
        },
    }
    path.write_text(json.dumps(document, indent=2) + "\n")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--policy", choices=POLICIES, default=None)
    parser.add_argument("--representation", choices=REPRESENTATIONS, default=None)
    parser.add_argument("--runs", type=int, default=RUNS_PER_CONDITION)
    parser.add_argument("--all", action="store_true",
                        help="acquire every declared condition")
    parser.add_argument("--check-only", action="store_true",
                        help="run the pre-run environment gate and stop")
    arguments = parser.parse_args(argv)

    install_redirect()

    conditions = [(p, r) for p in POLICIES for r in REPRESENTATIONS]
    if not arguments.all:
        if arguments.policy:
            conditions = [c for c in conditions if c[0] == arguments.policy]
        if arguments.representation:
            conditions = [c for c in conditions if c[1] == arguments.representation]

    if arguments.check_only:
        failures = 0
        for policy_id, representation in conditions:
            report = preflight_environment(policy_id, representation)
            print(f"{'PASS' if report['passed'] else 'FAIL'}  {policy_id} "
                  f"[{representation}]  {report['passed_count']}/{report['total_count']}")
            for c in report["checks"]:
                if c["status"] == "FAIL":
                    print(f"      FAIL {c['check']}: {c['detail']}")
            failures += 0 if report["passed"] else 1
        return 1 if failures else 0

    # The campaign declares the full 6-condition design regardless of which
    # subset this invocation acquires, and is written once: re-declaring it on
    # a later invocation would move the declaration after transmission of the
    # runs an earlier invocation already made.
    if not (E5_ROOT / "campaign.json").is_file():
        campaign = declare_campaign([(p, r) for p in POLICIES for r in REPRESENTATIONS],
                                    RUNS_PER_CONDITION)
        print(f"E5 campaign declared: {campaign.relative_to(REPO_ROOT)}")
    else:
        print(f"E5 campaign already declared: results/EXP5/campaign.json")

    log_dir = E5_ROOT / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    all_records: list[dict[str, Any]] = []
    for policy_id, representation in conditions:
        all_records.extend(acquire_condition(policy_id, representation, arguments.runs))
        (log_dir / "acquisition_records.json").write_text(
            json.dumps({"schema": "e5-acquisition-records-v1",
                        "written_at": utc_now(),
                        "records": all_records}, indent=2) + "\n")

    admitted = sum(1 for r in all_records if r.get("admitted"))
    print(f"\nE5 acquisition: {len(all_records)} attempted, {admitted} admitted")
    return 0 if admitted else 1


if __name__ == "__main__":
    raise SystemExit(main())
