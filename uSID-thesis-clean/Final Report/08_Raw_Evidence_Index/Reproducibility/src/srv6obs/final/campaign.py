"""Campaign accounting — which runs are the fresh final Experiment 1 corpus.

    PYTHONPATH=src python -m srv6obs.final.campaign            # report
    PYTHONPATH=src python -m srv6obs.final.campaign --declare  # write the declaration

Why this module exists
----------------------

``results/P01|P02|P03`` is a *tree*, not a corpus. It accumulates every run the
laboratory has ever produced: pilot runs from before experiment identity was
declared at all, failed attempts, directories whose ``run.yaml`` was never
written (tombstones), and the runs of the fresh final acquisition. Six
different counts can be taken from that tree and none of them equals another::

    N_filesystem_dirs != N_historical_attempts != N_campaign_attempts
                      != N_completed != N_admitted

A directory count is therefore not an answer to "how big is the experiment".
Counting directories is exactly how a corpus of 127 directories came to be
described as a corpus of 60 runs.

What a campaign is
------------------

A *campaign* is the named, bounded acquisition whose runs constitute one
experiment result. It is written down in ``runtime/campaign.json`` and it names
its own membership rule, so membership is checkable by anyone rather than
implied by whichever runs happened to be present when a build was started.

    campaign_id      EXP1_FINAL_20260829
    membership       experiment == E1  AND  status == complete
                     AND  started >= epoch

Honesty about the declaration
-----------------------------

This project's rule is that experiment identity is DECLARED before
transmission, never inferred afterwards (see :mod:`srv6obs.identity`). The
campaign boundary does not fully meet that standard and is not presented as
though it did: the acquisition pipeline carries no ``campaign_id`` field, and
the requirement for one arrived while the final acquisition was already in
flight. Interrupting a running acquisition to add a field would have destroyed
the corpus it was there to collect.

What the boundary *is* founded on is immutable per-run evidence rather than
mutable bookkeeping. Each run's ``started`` timestamp is frozen in its
``run.yaml``, and is corroborated independently by the ``generation_start`` of
its own pre-transmission ``traffic_manifest.json`` — a manifest written before
any packet was sent and never edited afterwards. The epoch separates two
populations that are also separated by *declared* facts already: every run
before it either declares no experiment at all or declares ``E1`` and failed.
No completed E1 run falls near the boundary. The residual weakness is recorded
as a limitation and :func:`reconcile` re-checks it on every build.

NOTHING HERE MODIFIES SCIENTIFIC EVIDENCE. This module reads run directories
and writes one declaration file under ``runtime/``.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[3]
RESULTS = ROOT / "results"
RUNTIME = ROOT / "runtime"
DECLARATION = RUNTIME / "campaign.json"

POLICIES = ("P01", "P02", "P03")
REPRESENTATIONS = ("classic", "usid")

#: The design the thesis declares: 3 logical programs x 2 representations x 10
#: repetitions. A slot is a cell of that matrix; a run occupies exactly one.
REPETITIONS = 10

#: The fresh final Experiment 1 acquisition.
CAMPAIGN_ID = "EXP1_FINAL_20260829"

#: Runs at or after this instant belong to the campaign; runs before it are
#: historical. See the module docstring for what this boundary rests on.
EPOCH = "2026-08-29T12:00:00Z"

EXPERIMENT = "E1"


#: How far apart the nearest runs on either side of the epoch must be before a
#: wall-clock boundary is treated as separating two already-distinct
#: populations rather than adjudicating an ambiguous case.
MINIMUM_EPOCH_MARGIN_SECONDS = 15 * 60


def _gap_seconds(before: str, after: str) -> float | None:
    """Seconds between two run start times, or ``None`` if unparseable."""
    def parse(value: str) -> datetime | None:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return None
    first, second = parse(before), parse(after)
    return (second - first).total_seconds() if first and second else None


class CampaignError(RuntimeError):
    """The campaign corpus does not reconcile with the declared design."""


# ---------------------------------------------------------------------------
# The declaration
# ---------------------------------------------------------------------------

def default_declaration() -> dict[str, Any]:
    return {
        "schema": "campaign-declaration-v1",
        "campaign_id": CAMPAIGN_ID,
        "experiment": EXPERIMENT,
        "declared_at": datetime.now(timezone.utc).isoformat(),
        "epoch": EPOCH,
        "design": {
            "policies": list(POLICIES),
            "representations": list(REPRESENTATIONS),
            "repetitions": REPETITIONS,
            "declared_slots": len(POLICIES) * len(REPRESENTATIONS) * REPETITIONS,
            "probes_per_run": 100,
        },
        "membership_rule": (
            "a run directory under results/P0N belongs to this campaign iff its "
            "frozen run.yaml declares experiment == 'E1' AND status == 'complete' "
            "AND started >= epoch"
        ),
        "slot_rule": (
            "slots are assigned within a (policy, representation) condition in "
            "ascending order of the run's frozen start time. The run.yaml "
            "'repetition' field is NOT the slot index: it counts repetitions "
            "within one invocation of run_experiment.py and restarts at 1 on the "
            "next invocation, so it repeats across a condition assembled from more "
            "than one invocation"
        ),
        "acquisition_shape": (
            "this campaign was acquired as one run per condition followed by a "
            "nine-repetition top-up per condition (1 + 9 = 10), and the policies "
            "were acquired in sequence P01 -> P02 -> P03"
        ),
        "limitations": [
            "campaign_id was declared after acquisition began, not before "
            "transmission: the pipeline carries no campaign field. Membership "
            "rests on each run's frozen started timestamp, corroborated by the "
            "generation_start of its own immutable pre-transmission traffic "
            "manifest",
            "the run.yaml repetition field is invocation-local and does not "
            "identify a design slot; slot identity is assigned by frozen start "
            "order within the condition",
            "policies were acquired sequentially (P01 -> P02 -> P03), so run order "
            "is confounded with policy",
        ],
    }


def declare(*, force: bool = False) -> dict[str, Any]:
    """Write the campaign declaration, once. Re-declaring needs ``force``."""
    if DECLARATION.is_file() and not force:
        return load()
    document = default_declaration()
    RUNTIME.mkdir(parents=True, exist_ok=True)
    DECLARATION.write_text(json.dumps(document, indent=2) + "\n")
    return document


def load() -> dict[str, Any]:
    if not DECLARATION.is_file():
        raise CampaignError(
            f"no campaign declaration at {DECLARATION.relative_to(ROOT)}; run "
            "`python -m srv6obs.final.campaign --declare`")
    return json.loads(DECLARATION.read_text())


# ---------------------------------------------------------------------------
# Reading the tree
# ---------------------------------------------------------------------------

def _run_yaml(directory: Path) -> dict[str, Any]:
    path = directory / "run.yaml"
    if not path.is_file():
        return {}
    return yaml.safe_load(path.read_text()) or {}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""


def _manifest_generation_start(directory: Path) -> str:
    """The pre-transmission manifest's own start time, for corroboration.

    Read from ``raw/traffic/traffic_manifest.json``, which is written before the
    first packet leaves the generator and is never edited afterwards. It is an
    independent witness to the start time recorded in ``run.yaml``.
    """
    path = directory / "raw" / "traffic" / "traffic_manifest.json"
    if not path.is_file():
        return ""
    try:
        document = json.loads(path.read_text())
    except Exception:
        return ""
    manifests = document.get("manifests") or []
    starts = [m.get("generation_start") for m in manifests if m.get("generation_start")]
    return min(starts) if starts else ""


def survey() -> list[dict[str, Any]]:
    """Every run directory in the corpus tree, with what it declares.

    One row per directory, whatever state it is in. Nothing is filtered here:
    filtering is what :func:`classify` does, and it does it visibly.
    """
    rows: list[dict[str, Any]] = []
    for policy in POLICIES:
        for directory in sorted((RESULTS / policy).glob("run_*")):
            if not directory.is_dir():
                continue
            document = _run_yaml(directory)
            rows.append({
                "run_directory": str(directory.relative_to(ROOT)),
                "policy_dir": policy,
                "run_id": document.get("run_id") or "",
                "policy_id": document.get("policy_id") or "",
                "representation": document.get("representation") or "",
                "experiment": document.get("experiment") or "",
                "status": document.get("status") or "",
                "started": document.get("started") or "",
                "run_number": document.get("run_number"),
                "declared_repetition": document.get("repetition"),
                "campaign_id_in_run_yaml": document.get("campaign_id") or "",
                "has_run_yaml": bool(document),
                "has_events": (directory / "derived"
                               / "execution_event_rows.jsonl").is_file(),
                "run_yaml_sha256": _sha256(directory / "run.yaml"),
                "manifest_generation_start": _manifest_generation_start(directory),
            })
    return rows


def classify(rows: list[dict[str, Any]], declaration: dict[str, Any]
             ) -> list[dict[str, Any]]:
    """Tag every surveyed directory with the population it belongs to.

    Five populations, and a directory is in exactly one:

    ``TOMBSTONE``       a directory with no ``run.yaml``: a run that never got
                        far enough to declare anything. Never a run.
    ``HISTORICAL``      a run that started before the campaign epoch.
    ``CAMPAIGN``        a completed campaign run: an admission candidate.
    ``CAMPAIGN_FAILED`` a campaign-era run that did not complete.
    ``OTHER_EXPERIMENT`` a run that declared some other experiment.
    """
    epoch = declaration["epoch"]
    experiment = declaration["experiment"]
    for row in rows:
        if not row["has_run_yaml"]:
            row["population"] = "TOMBSTONE"
            row["population_reason"] = (
                "no run.yaml: the directory was created but the run never declared "
                "itself; a tombstone is not a run and is never counted as an attempt")
        elif not row["started"]:
            row["population"] = "TOMBSTONE"
            row["population_reason"] = "run.yaml declares no start time"
        elif row["started"] < epoch:
            row["population"] = "HISTORICAL"
            row["population_reason"] = (
                f"started {row['started']}, before the campaign epoch {epoch}")
        elif row["experiment"] != experiment:
            row["population"] = "OTHER_EXPERIMENT"
            row["population_reason"] = (
                f"declares experiment {row['experiment']!r}, not {experiment!r}")
        elif row["status"] != "complete":
            row["population"] = "CAMPAIGN_FAILED"
            row["population_reason"] = (
                f"campaign-era run, status {row['status']!r}, not 'complete'")
        else:
            row["population"] = "CAMPAIGN"
            row["population_reason"] = "completed run of the declared campaign"
    return rows


# ---------------------------------------------------------------------------
# The design matrix
# ---------------------------------------------------------------------------

def design_matrix(rows: list[dict[str, Any]], declaration: dict[str, Any]
                  ) -> list[dict[str, Any]]:
    """The declared slots, each with the run that occupies it or nothing.

    One row per declared slot — 3 x 2 x 10 = 60 of them — whether or not a run
    reached it. An empty slot is reported as empty rather than dropped, because
    the count that matters is against the DESIGN, not against whatever was
    collected.
    """
    design = declaration["design"]
    repetitions = int(design["repetitions"])
    members = [row for row in rows if row["population"] == "CAMPAIGN"]

    by_condition: dict[tuple[str, str], list[dict[str, Any]]] = (
        collections.defaultdict(list))
    for row in members:
        by_condition[(row["policy_id"], row["representation"])].append(row)

    matrix: list[dict[str, Any]] = []
    for policy in design["policies"]:
        for representation in design["representations"]:
            # Frozen start order, with the run number only as a tie-break: two
            # runs of one condition never share a start time in this laboratory,
            # but a deterministic order must not depend on that.
            occupants = sorted(by_condition.get((policy, representation), []),
                               key=lambda row: (row["started"],
                                                row["run_number"] or 0,
                                                row["run_directory"]))
            for index in range(max(repetitions, len(occupants))):
                slot = index + 1
                occupant = occupants[index] if index < len(occupants) else None
                matrix.append({
                    "campaign_id": declaration["campaign_id"],
                    "policy": policy,
                    "representation": representation,
                    "slot": slot,
                    "slot_id": f"{policy}-{representation}-{slot:02d}",
                    "declared_slot": slot <= repetitions,
                    "run_id": occupant["run_id"] if occupant else "",
                    "run_directory": occupant["run_directory"] if occupant else "",
                    "started": occupant["started"] if occupant else "",
                    # Kept beside the slot precisely so the disagreement between
                    # the two is visible rather than quietly resolved.
                    "run_yaml_repetition": (occupant["declared_repetition"]
                                            if occupant else ""),
                    "status": occupant["status"] if occupant else "",
                    "run_yaml_sha256": occupant["run_yaml_sha256"] if occupant else "",
                    "slot_state": ("OCCUPIED" if occupant else "EMPTY"),
                })
    return matrix


# ---------------------------------------------------------------------------
# Accounting
# ---------------------------------------------------------------------------

def accounting(rows: list[dict[str, Any]], matrix: list[dict[str, Any]],
               declaration: dict[str, Any]) -> dict[str, Any]:
    """The counts, each defined so it cannot be mistaken for another."""
    population = collections.Counter(row["population"] for row in rows)
    design = declaration["design"]
    campaign = [row for row in rows if row["population"] == "CAMPAIGN"]
    campaign_era = [row for row in rows
                    if row["population"] in ("CAMPAIGN", "CAMPAIGN_FAILED")]
    admitted = [row for row in campaign if row["has_events"]]
    occupied = [row for row in matrix if row["slot_state"] == "OCCUPIED"]

    return {
        "campaign_id": declaration["campaign_id"],
        "experiment": declaration["experiment"],
        "epoch": declaration["epoch"],
        # Every count the tree can yield, named apart.
        "N_filesystem_dirs": len(rows),
        "N_tombstones": population["TOMBSTONE"],
        "N_historical_attempts": population["HISTORICAL"],
        "N_other_experiment": population["OTHER_EXPERIMENT"],
        "N_planned": design["declared_slots"],
        "N_attempted": len(campaign_era),
        "N_completed": len(campaign),
        "N_admitted": len(admitted),
        "N_excluded": len(campaign_era) - len(admitted),
        "N_slots_declared": sum(1 for row in matrix if row["declared_slot"]),
        "N_slots_occupied": len(occupied),
        "N_slots_empty": sum(1 for row in matrix
                             if row["declared_slot"] and row["slot_state"] == "EMPTY"),
        "N_slots_beyond_design": sum(1 for row in matrix if not row["declared_slot"]),
        "run_ids_admitted": sorted(row["run_id"] for row in admitted),
    }


def run_id_set_sha256(run_ids: list[str]) -> str:
    return hashlib.sha256("\n".join(sorted(run_ids)).encode()).hexdigest()


# ---------------------------------------------------------------------------
# Reconciliation
# ---------------------------------------------------------------------------

def _check(name: str, passed: bool, detail: str, *, blocking: bool = True
           ) -> dict[str, Any]:
    return {"check": name, "result": "PASS" if passed else "FAIL",
            "blocking": blocking, "detail": detail}


def reconcile(rows: list[dict[str, Any]], matrix: list[dict[str, Any]],
              accounts: dict[str, Any]) -> list[dict[str, Any]]:
    """Every way the campaign corpus could fail to be what it claims to be."""
    checks: list[dict[str, Any]] = []
    campaign = [row for row in rows if row["population"] == "CAMPAIGN"]

    # -- slot integrity ---------------------------------------------------
    occupied = [row for row in matrix if row["slot_state"] == "OCCUPIED"]
    slot_counts = collections.Counter(row["slot_id"] for row in occupied)
    duplicated = sorted(slot for slot, n in slot_counts.items() if n > 1)
    checks.append(_check(
        "no design slot is occupied twice", not duplicated,
        f"duplicated slots: {duplicated}" if duplicated
        else f"{len(occupied)} occupied slot(s), each distinct"))

    run_slots = collections.Counter(row["run_id"] for row in occupied)
    twice = sorted(run for run, n in run_slots.items() if n > 1)
    checks.append(_check(
        "no run occupies two slots", not twice,
        f"runs in more than one slot: {twice}" if twice else "each run in one slot"))

    mapped = {row["run_id"] for row in occupied}
    unmapped = sorted({row["run_id"] for row in campaign} - mapped)
    checks.append(_check(
        "every campaign run maps to exactly one slot", not unmapped,
        f"unmapped campaign runs: {unmapped}" if unmapped
        else f"all {len(campaign)} campaign run(s) mapped"))

    beyond = [row["slot_id"] for row in matrix if not row["declared_slot"]]
    checks.append(_check(
        "no run falls outside the declared design", not beyond,
        f"runs beyond the declared {accounts['N_slots_declared']} slots: {beyond}"
        if beyond else "every run is inside the declared design"))

    # -- identity ---------------------------------------------------------
    ids = collections.Counter(row["run_id"] for row in campaign)
    duplicate_ids = sorted(run for run, n in ids.items() if n > 1)
    checks.append(_check(
        "no duplicate run_id in the campaign", not duplicate_ids,
        f"duplicate run_id: {duplicate_ids}" if duplicate_ids
        else f"{len(ids)} distinct run_id(s)"))

    missing_identity = sorted(row["run_directory"] for row in campaign
                              if not row["run_id"])
    checks.append(_check(
        "every campaign run declares an identity", not missing_identity,
        f"runs without run_id: {missing_identity}" if missing_identity
        else "every campaign run declares run_id, policy and representation"))

    numbers = collections.Counter((row["policy_dir"], row["run_number"])
                                  for row in rows if row["has_run_yaml"])
    reused = sorted(f"{policy}/{number}" for (policy, number), n in numbers.items()
                    if n > 1)
    checks.append(_check(
        "no run number is reused within a policy", not reused,
        f"reused run numbers: {reused}" if reused else "run numbers are unique"))

    # -- population separation --------------------------------------------
    historical_in_slot = sorted(
        row["run_id"] for row in occupied
        if row["run_id"] in {r["run_id"] for r in rows
                             if r["population"] == "HISTORICAL"})
    checks.append(_check(
        "no historical run occupies a campaign slot", not historical_in_slot,
        f"historical runs in slots: {historical_in_slot}" if historical_in_slot
        else f"{accounts['N_historical_attempts']} historical run(s) held outside "
             "the campaign"))

    tombstone_ids = {row["run_directory"] for row in rows
                     if row["population"] == "TOMBSTONE"}
    tombstone_in_slot = sorted(row["run_directory"] for row in occupied
                               if row["run_directory"] in tombstone_ids)
    checks.append(_check(
        "no tombstone is treated as a run", not tombstone_in_slot,
        f"tombstones in slots: {tombstone_in_slot}" if tombstone_in_slot
        else f"{accounts['N_tombstones']} tombstone(s) excluded from the corpus"))

    # -- the boundary the campaign rests on -------------------------------
    # A wall-clock boundary is only as good as the gap it sits in. If a run
    # ended minutes before the epoch and another began minutes after it, the
    # boundary would be deciding a genuinely ambiguous case on a timestamp and
    # would need better evidence than one. A wide gap means the boundary is
    # separating two populations that were already distinct.
    epoch = accounts["epoch"]
    nearest_before = max((row["started"] for row in rows
                          if row["has_run_yaml"] and row["started"] < epoch),
                         default="")
    nearest_after = min((row["started"] for row in campaign), default="")
    if not nearest_before or not nearest_after:
        # Nothing on one side: the boundary is not adjudicating anything.
        margin_ok, margin_detail = True, (
            f"no run on {'the historical' if not nearest_before else 'the campaign'} "
            f"side of the epoch {epoch}; the boundary separates nothing ambiguous")
    else:
        gap = _gap_seconds(nearest_before, nearest_after)
        margin_ok = gap is None or gap >= MINIMUM_EPOCH_MARGIN_SECONDS
        margin_detail = (
            f"last run before the epoch {nearest_before}; first campaign run "
            f"{nearest_after}; epoch {epoch}; gap "
            + (f"{gap / 60:.0f} min" if gap is not None else "unmeasurable"))
    checks.append(_check(
        "the campaign epoch separates two clearly distinct populations",
        margin_ok, margin_detail))

    corroborated = [row for row in campaign if row["manifest_generation_start"]]
    disagreeing = [row["run_id"] for row in corroborated
                   if row["manifest_generation_start"] < epoch]
    checks.append(_check(
        "every campaign run's pre-transmission manifest agrees it is post-epoch",
        not disagreeing and len(corroborated) == len(campaign),
        f"{len(corroborated)}/{len(campaign)} run(s) corroborated by their own "
        f"immutable traffic manifest"
        + (f"; disagreeing: {disagreeing}" if disagreeing else "")))

    # -- against the declared design --------------------------------------
    checks.append(_check(
        "the completed campaign fills the declared design",
        accounts["N_completed"] == accounts["N_planned"],
        f"planned {accounts['N_planned']}, completed {accounts['N_completed']}, "
        f"admitted {accounts['N_admitted']}, "
        f"{accounts['N_slots_empty']} slot(s) empty"))

    checks.append(_check(
        "every completed campaign run carries reconstructed execution events",
        accounts["N_admitted"] == accounts["N_completed"],
        f"admitted {accounts['N_admitted']} of {accounts['N_completed']} completed"))

    # -- the known weakness, reported rather than hidden -------------------
    stamped = [row for row in campaign if row["campaign_id_in_run_yaml"]]
    checks.append(_check(
        "campaign_id was declared before transmission", bool(stamped),
        f"{len(stamped)}/{len(campaign)} run(s) carry campaign_id in run.yaml; the "
        "pipeline has no campaign field, so membership rests on the frozen start "
        "time corroborated by the pre-transmission traffic manifest. Recorded as a "
        "limitation",
        blocking=False))

    condition_repetition = collections.Counter(
        (row["policy_id"], row["representation"], row["declared_repetition"])
        for row in campaign)
    repeated = sorted(f"{p}-{r} rep {n}" for (p, r, n), count
                      in condition_repetition.items() if count > 1)
    checks.append(_check(
        "the run.yaml repetition field identifies a slot", not repeated,
        f"{len(repeated)} condition/repetition pair(s) occur more than once "
        f"({repeated[:3]}...): the field is invocation-local and restarts at 1 for "
        "each invocation of run_experiment.py. Slot identity is taken from frozen "
        "start order instead. Recorded as a limitation" if repeated
        else "each condition/repetition pair occurs once",
        blocking=False))

    return checks


# ---------------------------------------------------------------------------
# The whole report
# ---------------------------------------------------------------------------

def report() -> dict[str, Any]:
    declaration = load()
    rows = classify(survey(), declaration)
    matrix = design_matrix(rows, declaration)
    accounts = accounting(rows, matrix, declaration)
    checks = reconcile(rows, matrix, accounts)
    accounts["run_id_set_sha256"] = run_id_set_sha256(accounts["run_ids_admitted"])
    blocking = [check for check in checks
                if check["result"] == "FAIL" and check["blocking"]]
    return {
        "declaration": declaration,
        "runs": rows,
        "design_matrix": matrix,
        "accounting": accounts,
        "checks": checks,
        "blocking_failures": blocking,
        "reconciles": not blocking,
    }


def require_reconciled() -> dict[str, Any]:
    """The report, or a refusal. Used by the gate before it freezes anything."""
    document = report()
    if not document["reconciles"]:
        raise CampaignError(
            "campaign accounting does not reconcile:\n  "
            + "\n  ".join(f"{c['check']}: {c['detail']}"
                          for c in document["blocking_failures"]))
    return document


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--declare", action="store_true",
                        help="write runtime/campaign.json if it does not exist")
    parser.add_argument("--force", action="store_true",
                        help="overwrite an existing declaration (re-declaring a "
                             "campaign changes which runs are the experiment)")
    arguments = parser.parse_args(argv)

    if arguments.declare or arguments.force:
        document = declare(force=arguments.force)
        print(f"campaign {document['campaign_id']} declared in "
              f"{DECLARATION.relative_to(ROOT)}")

    document = report()
    accounts = document["accounting"]
    print(f"\ncampaign          {accounts['campaign_id']}  ({accounts['experiment']})")
    print(f"epoch             {accounts['epoch']}")
    print("\n-- the counts, which are not each other --")
    for key in ("N_filesystem_dirs", "N_tombstones", "N_historical_attempts",
                "N_other_experiment", "N_planned", "N_attempted", "N_completed",
                "N_admitted", "N_excluded"):
        print(f"  {key:<24} {accounts[key]}")
    print(f"\nslots occupied    {accounts['N_slots_occupied']}"
          f"/{accounts['N_slots_declared']}"
          f"  ({accounts['N_slots_empty']} empty)")
    print(f"run_id set sha256 {accounts['run_id_set_sha256']}")

    print("\n-- reconciliation --")
    for check in document["checks"]:
        mark = "PASS" if check["result"] == "PASS" else (
            "FAIL" if check["blocking"] else "NOTE")
        print(f"  {mark}  {check['check']}")
        if mark != "PASS":
            print(f"        {check['detail']}")

    if not document["reconciles"]:
        print("\nCAMPAIGN: DOES NOT RECONCILE — the corpus must not be frozen")
        return 1
    print("\nCAMPAIGN: RECONCILES")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
