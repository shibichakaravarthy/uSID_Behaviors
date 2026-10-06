"""Experiment 2, stage 0 — what Experiment 1 left behind, and what it is.

Experiment 2 reuses Experiment 1's evidence wherever that evidence is
sufficient, and the first thing it has to establish is which of Experiment 1's
files are *raw* — captured or read off a live node — and which are *derived* or
*summarised* from those. A summary workbook is not evidence about a packet, and
a verdict that rests on one is a verdict about an earlier analysis rather than
about the network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

#: What each Experiment 1 artefact is, and what class of evidence it carries.
#: ``class`` is one of RAW, DERIVED, SUMMARY. Only RAW is evidence in its own
#: right; DERIVED is a reconstruction whose inputs are RAW and which Experiment
#: 2 re-reads rather than trusts; SUMMARY is a previous analysis and is never an
#: input to a verdict here.
ARTEFACTS: tuple[dict[str, str], ...] = (
    {"path": "raw/pcaps", "kind": "directory", "class": "RAW",
     "evidence": "packet-level",
     "meaning": "the captured frames, one file per observed interface"},
    {"path": "raw/node_state/pre", "kind": "directory", "class": "RAW",
     "evidence": "node-level, FIB, control-plane, before-state",
     "meaning": "each node's routing tables, local SIDs, addressing, IS-IS "
                "adjacencies and SRv6 locators as archived before the traffic ran"},
    {"path": "raw/node_state/post", "kind": "directory", "class": "RAW",
     "evidence": "node-level, FIB, control-plane, after-state",
     "meaning": "the same node state archived after the traffic ran"},
    {"path": "raw/traffic/traffic.json", "kind": "file", "class": "RAW",
     "evidence": "packet-level",
     "meaning": "what the generator was asked to send and what it reported sending"},
    {"path": "raw/environment.json", "kind": "file", "class": "RAW",
     "evidence": "context",
     "meaning": "the software versions the run executed under"},
    {"path": "inputs/policies", "kind": "directory", "class": "RAW",
     "evidence": "declared program",
     "meaning": "the policy frozen at run time, which is what the run actually declared"},
    {"path": "expected/expected_execution.json", "kind": "file", "class": "DERIVED",
     "evidence": "expected model",
     "meaning": "the expected state sequence derived from the declared program and the catalogue"},
    {"path": "derived/observations.jsonl", "kind": "file", "class": "DERIVED",
     "evidence": "packet-level",
     "meaning": "one record per frame per observation point, extracted from the pcaps"},
    {"path": "derived/execution_events.jsonl", "kind": "file", "class": "DERIVED",
     "evidence": "packet-level, node-level, FIB, forwarding",
     "meaning": "before/after state bracketed at a node, with the local SID the arriving "
                "destination matched — the join Experiment 2 grades"},
    {"path": "derived/execution_event_rows.jsonl", "kind": "file", "class": "DERIVED",
     "evidence": "packet-level",
     "meaning": "the same events flattened to one row of scalar fields"},
    {"path": "derived/capture_completeness.json", "kind": "file", "class": "DERIVED",
     "evidence": "observation coverage",
     "meaning": "which interfaces were observed and by what selection rule"},
    {"path": "reports", "kind": "directory", "class": "SUMMARY",
     "evidence": "none",
     "meaning": "Experiment 1's own workbook and validation report; a previous analysis, "
                "never an input to an Experiment 2 verdict"},
    {"path": "figures", "kind": "directory", "class": "SUMMARY",
     "evidence": "none",
     "meaning": "Experiment 1's own figures; a previous analysis"},
)

#: The artefacts Experiment 2 cannot proceed without, and why.
REQUIRED = {
    "derived/execution_events.jsonl":
        "the per-packet before/after state and the local SID it matched; without it no "
        "execution can be graded or attributed",
    "derived/execution_event_rows.jsonl":
        "the flattened field values the criteria are evaluated over",
    "raw/node_state/pre":
        "the installed local SID state and the node addressing, without which declared, "
        "installed and observed behaviour cannot be told apart",
    "inputs/policies":
        "the program the run declared, which fixes the denominator of 100 x S",
    "expected/expected_execution.json":
        "the declared expected model the headend criteria are compared against",
}


def _exists(run_dir: Path, artefact: dict[str, str]) -> bool:
    target = run_dir / artefact["path"]
    if artefact["kind"] == "directory":
        return target.is_dir() and any(target.iterdir())
    return target.is_file() and target.stat().st_size > 0


def run_label(policy: str, representation: str, run_dir: Path) -> str:
    """The run's DECLARED identity, not its directory basename.

    The corpus is filed policy-centrically, so a directory is called
    ``run_040`` under P01, P02 and P03 alike. Using the basename as a record
    key therefore lets three different runs collide on one label, and a table
    keyed on it silently merges conditions. The composed value is exactly the
    ``run_id`` ``runtime/corpus_frozen.json`` declares for the same directory
    (``P01-classic-run_030`` for ``results/P01/run_030``).
    """
    return f"{policy}-{representation}-{run_dir.name}"


def iter_runs(repo_root: Path):
    """Every ``(policy, representation, run directory)`` of the frozen corpus.

    Membership is DECLARED, not discovered by walking a directory tree.
    ``runtime/corpus_frozen.json`` is the authoritative statement of which runs
    belong to the Experiment 1 campaign, and it is what every other stage reads;
    resolving runs from it here keeps this module on the same corpus as the rest
    of the pipeline instead of on whatever happens to be on disk.

    This function previously walked ``results/EXP1/<policy>/<rep>/<run>``. That
    tree no longer exists -- the corpus is filed policy-centrically as
    ``results/P0N/run_NNN`` -- so the generator silently yielded NOTHING. Nothing
    raised: ``select_runs`` returned an empty list, and the forty Experiment 2
    regression tests that depend on it, INCLUDING every fault-injection negative
    control that proves a wrong installed SID is not reported as a PASS, skipped
    with "no archived Experiment 1 runs are present". A verifier whose negative
    controls do not run is not known to be able to report a discrepancy.

    The legacy layout is still accepted, so an archived tree in the old shape
    continues to work.
    """
    repo_root = Path(repo_root)
    frozen = repo_root / "runtime" / "corpus_frozen.json"
    if frozen.is_file():
        declared = json.loads(frozen.read_text()).get("runs", [])
        for record in sorted(declared, key=lambda r: str(r.get("run_id"))):
            run_dir = repo_root / str(record.get("path", ""))
            if run_dir.is_dir():
                yield str(record.get("policy")), str(record.get("representation")), run_dir
        return

    exp1 = repo_root / "results" / "EXP1"
    if not exp1.is_dir():
        return
    for policy_dir in sorted(exp1.iterdir()):
        if not policy_dir.is_dir() or not policy_dir.name.startswith("P"):
            continue
        for rep_dir in sorted(policy_dir.iterdir()):
            if not rep_dir.is_dir():
                continue
            for run_dir in sorted(rep_dir.iterdir()):
                if not run_dir.is_dir() or not run_dir.name.startswith(f"{policy_dir.name}-"):
                    continue
                yield policy_dir.name, rep_dir.name, run_dir


def build_evidence_inventory(repo_root: Path) -> list[dict[str, Any]]:
    """One row per run per artefact: what it is, and whether it is there."""
    repo_root = Path(repo_root)
    inventory: list[dict[str, Any]] = []
    for policy, representation, run_dir in iter_runs(repo_root):
        for artefact in ARTEFACTS:
            present = _exists(run_dir, artefact)
            inventory.append({
                "Policy": policy,
                "Representation": representation,
                "Run": run_label(policy, representation, run_dir),
                "Artefact": artefact["path"],
                "Class": artefact["class"],
                "Evidence Carried": artefact["evidence"],
                "What It Is": artefact["meaning"],
                "Present": "YES" if present else "NO",
                "Required By Experiment 2": "YES" if artefact["path"] in REQUIRED else "NO",
            })
    return inventory


def identify_missing_evidence(inventory: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The required artefacts that are absent, and what that costs."""
    missing: list[dict[str, Any]] = []
    for item in inventory:
        if item["Required By Experiment 2"] != "YES" or item["Present"] == "YES":
            continue
        missing.append({
            "Policy": item["Policy"],
            "Representation": item["Representation"],
            "Run": item["Run"],
            "Evidence Required": item["Artefact"],
            "Class": item["Class"],
            "Why It Is Required": REQUIRED[item["Artefact"]],
            "Substitute": "none — no other artefact carries this",
            "Consequence": "the affected executions are reported INCONCLUSIVE, never PASS",
            "Collection Method": "re-run Experiment 1 for this condition",
        })
    return missing


def condition_summary(inventory: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per policy/representation: the conditions that actually exist.

    Counted from the directory tree, never asserted, so the number of
    conditions in the report is the number of conditions in the repository.
    """
    conditions: dict[tuple[str, str], dict[str, Any]] = {}
    for item in inventory:
        key = (item["Policy"], item["Representation"])
        entry = conditions.setdefault(key, {
            "Policy": item["Policy"], "Representation": item["Representation"],
            "Runs": set(), "Required Artefacts Present": 0, "Required Artefacts Missing": 0,
        })
        entry["Runs"].add(item["Run"])
        if item["Required By Experiment 2"] == "YES":
            key_name = ("Required Artefacts Present" if item["Present"] == "YES"
                        else "Required Artefacts Missing")
            entry[key_name] += 1
    rows = []
    for entry in conditions.values():
        runs = sorted(entry.pop("Runs"))
        entry["Run Count"] = len(runs)
        entry["Runs"] = ", ".join(runs)
        entry["Evidence Complete"] = "YES" if entry["Required Artefacts Missing"] == 0 else "NO"
        rows.append(entry)
    return sorted(rows, key=lambda r: (r["Policy"], r["Representation"]))


def program_table(repo_root: Path) -> list[dict[str, Any]]:
    """The policy/representation combinations that exist, counted, not asserted.

    One row per condition, carrying the declared endpoints, the ordered
    instruction list, the SID sequence the representation encodes, and the
    number of execution steps the condition therefore has. The SID sequence is
    read from the run's own expected model, so the uncompressed and NEXT-CSID
    encodings of the same logical program are reported as the different
    sequences they are.
    """
    import json

    import yaml

    # A declared program is a property of the CONDITION (policy x
    # representation), not of a run: the ten runs of one condition are ten
    # acquisitions of the same program, and their frozen inputs/policies and
    # expected_execution.json are byte-identical. Emitting one row per RUN
    # repeated each program ten times, so any count taken over this table --
    # declared execution steps, expected execution records -- was inflated by
    # the repetition count. One row per condition is emitted, and the runs it
    # was read from are named so the row stays traceable.
    rows: list[dict[str, Any]] = []
    seen_condition: set[tuple[str, str]] = set()
    runs_of: dict[tuple[str, str], list[str]] = {}
    for policy, representation, run_dir in iter_runs(Path(repo_root)):
        runs_of.setdefault((policy, representation), []).append(
            run_label(policy, representation, run_dir))
    for policy, representation, run_dir in iter_runs(Path(repo_root)):
        if (policy, representation) in seen_condition:
            continue
        frozen = sorted((run_dir / "inputs" / "policies").glob("*.yaml"))
        if not frozen:
            continue
        seen_condition.add((policy, representation))
        document = yaml.safe_load(frozen[0].read_text()) or {}
        behaviours = document.get("behaviours", []) or []
        instructions = [(f"step {i}", b["node"], b["behaviour"])
                         for i, b in enumerate(behaviours, start=1)]
        sids: list[str] = []
        expected_path = run_dir / "expected" / "expected_execution.json"
        if expected_path.is_file():
            states = json.loads(expected_path.read_text()).get("states", [])
            for state in states:
                if state.get("step") == 0:
                    continue
                value = (state.get("ipv6_destination") or {}).get("value")
                if value:
                    sids.append(value)
        traffic = (document.get("traffic") or [{}])[0]
        rows.append({
            "Policy": policy,
            "Representation": representation,
            "Run": run_label(policy, representation, run_dir),
            "Runs In Condition": "; ".join(runs_of[(policy, representation)]),
            "Application": document.get("application"),
            "Source Node": document.get("source_node"),
            "Source Address": document.get("source_address"),
            "Destination Node": document.get("destination_node"),
            "Destination Address": document.get("destination_address"),
            "Headend": document.get("headend"),
            "Behaviours": " -> ".join(f"{node}:{behaviour}"
                                      for _, node, behaviour in instructions),
            "SID Sequence (declared destinations after each step)": " -> ".join(sids),
            "Declared Execution Steps (S)": len(instructions),
            "Probes Declared": traffic.get("count"),
            "Expected Execution Records (100 x S)": 100 * len(instructions),
        })
    return rows
