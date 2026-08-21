#!/usr/bin/env python3
"""Stage 5 - Repeatability: is one policy's verified execution trace stable?

Stages 1 to 4 answer "did this one run execute the network program that was
declared?". They answer it once, for one run directory. A determinism claim is a
different question - "does the same declared program execute the same way every
time?" - and no single run can answer it, because a single run has nothing to
disagree with.

This tool therefore reads N completed run directories, extracts the part of each
Stage 3 verification report that describes what actually happened, and compares
those extracts run against run. It adds no observation of its own: every value
it prints was produced by Stage 3 from captured packets, and a value Stage 3
never recorded is reported as unobserved rather than assumed equal.

Six properties are compared, plus their combination:

    forwarding path      the observed hop sequence
    behaviour sequence   which behaviour executed at which node, in order
    uSID progression     the observed carrier / segment progression
    DA evolution         the in -> out destination address at each hop
    SRH evolution        Segments Left and the segment list at each hop
    final delivery       the terminal node, its behaviour, the inner destination
    execution trace      a digest over all six

Three rules keep the result honest, and all three exist because the alternative
would let this tool report determinism that was never observed:

  * A missing property is a divergence, not a match. If Stage 3 never recorded
    the SRH evolution for a run, that run is counted as inconsistent and named.
  * A run whose verification did not PASS is counted, not dropped. Silently
    analysing only the runs that passed would turn "8 of 20 runs executed as
    declared" into "100% deterministic".
  * The conditions - mode, topology, policy, segment list, probe count - are
    compared too. Runs produced under different conditions are not repeats of
    each other, and the tool refuses the determinism claim unless they match.

The claim it emits is always bounded by "under the defined experimental
conditions", and those conditions are printed alongside it. This measures
determinism within the tested environment. It cannot, and does not, say that a
policy is universally deterministic.

Usage:

    # analyse runs that already exist
    python3 scripts/metrics/repeatability/determinism.py --policy "Policy 5"

    # produce 20 fresh runs first, then analyse exactly those
    python3 scripts/metrics/repeatability/determinism.py --execute 20 -t topology/uSID.yml
"""

import argparse
import hashlib
import json
import logging
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

_SCRIPTS_ROOT = Path(__file__).resolve().parents[2]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from common.documents import (  # noqa: E402  (path bootstrap must precede this)
    DocumentError,
    read_mapping,
    timestamp,
    write_text,
    write_yaml,
)
from common.markdown import table  # noqa: E402
from common.status import PASS  # noqa: E402

LOGGER = logging.getLogger("repeatability")

_PROJECT_ROOT = _SCRIPTS_ROOT.parent
_DEFAULT_RUNS_DIR = _PROJECT_ROOT / "runs"
_RUN_SCRIPT = _PROJECT_ROOT / "run.sh"

REPORT_FILENAME = "verification_report.yaml"
PLAN_FILENAME = "observation_plan.yaml"
EVIDENCE_FILENAME = "evidence/evidence_package.yaml"

YAML_FILENAME = "determinism_report.yaml"
MARKDOWN_FILENAME = "determinism_report.md"

UNOBSERVED = "UNOBSERVED"


class DeterminismError(RuntimeError):
    """The comparison could not be performed at all."""


# ---------------------------------------------------------------------------
# defensive access
#
# These reports are generated, but they are also read and sometimes edited by
# hand, and a run that failed part way through leaves sections absent rather
# than empty. Every lookup below therefore returns a default instead of raising:
# a property this tool cannot find is reported as unobserved, which is a result,
# where a KeyError halfway through 20 runs is not.
# ---------------------------------------------------------------------------


def _mapping(value):
    if isinstance(value, dict):
        return value
    return {}


def _sequence(value):
    if isinstance(value, (list, tuple)):
        return list(value)
    return []


def _dig(record, *keys):
    """Walk a chain of mapping keys, returning None the moment one is absent."""
    current = record
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return None
        current = current[key]
    return current


def _text(value, default=""):
    if value is None:
        return default
    return str(value)


# ---------------------------------------------------------------------------
# the properties compared across runs
#
# Each extractor returns the observed value, or None when Stage 3 did not record
# it. None is never treated as a match - see the module docstring.
# ---------------------------------------------------------------------------


def _extract_forwarding_path(verification):
    """The observed hop sequence, as Stage 3's path rule recorded it."""
    observed = _dig(verification, "path", "evidence", "observed")
    if observed is None:
        return None
    if isinstance(observed, (list, tuple)):
        return [str(hop) for hop in observed]
    # Stage 3 writes it as "edge1 -> ids1 -> R1"; split so a divergence can be
    # reported as "hop 4 differs" rather than as two long strings.
    return [part.strip() for part in str(observed).split("->") if part.strip()]


def _extract_behaviour_sequence(verification):
    """Which behaviour executed at which node, in the order Stage 3 reports."""
    executions = _dig(verification, "behaviour_execution", "evidence", "executions")
    if executions is None:
        return None
    sequence = []
    for execution in _sequence(executions):
        execution = _mapping(execution)
        sequence.append(_text(execution.get("node"), "?") + ":" + _text(execution.get("behaviour"), "?"))
    return sequence


def _extract_usid_sequence(verification):
    """The observed carrier / segment progression."""
    progression = _dig(verification, "destination_address", "evidence", "observed_progression")
    if progression is None:
        return None
    return [str(address) for address in _sequence(progression)]


def _extract_da_evolution(verification):
    """The destination address entering and leaving each forwarding node."""
    shifts = _dig(verification, "destination_address", "evidence", "carrier_shifts")
    if shifts is None:
        return None
    evolution = []
    for shift in _sequence(shifts):
        shift = _mapping(shift)
        evolution.append({
            "node": _text(shift.get("node"), "?"),
            "behaviour": _text(shift.get("behaviour"), "?"),
            "in": _text(shift.get("observed_in")),
            "out": _text(shift.get("observed_out")),
        })
    return evolution


def _extract_srh_evolution(verification):
    """Segments Left and the segment list at each hop past the headend."""
    hops = _dig(verification, "srh_evolution", "evidence", "hops")
    if hops is None:
        return None
    evolution = []
    for hop in _sequence(hops):
        hop = _mapping(hop)
        evolution.append({
            "node": _text(hop.get("node"), "?"),
            "behaviour": _text(hop.get("behaviour"), "?"),
            "segments_left_in": hop.get("segments_left_in"),
            "segments_left_out": hop.get("segments_left_out"),
            "segment_list_out": [str(segment) for segment in _sequence(hop.get("segment_list_out"))],
        })
    return evolution


def _extract_final_delivery(verification):
    """The terminal node, the behaviour it ran, and where the inner packet went."""
    delivery = _dig(verification, "path", "evidence", "terminal_delivery")
    if delivery is None:
        return None
    delivery = _mapping(delivery)
    return {
        "node": _text(delivery.get("node"), "?"),
        "behaviour": _text(delivery.get("behaviour"), "?"),
        "inner_destination": _text(delivery.get("inner_destination")),
    }


def _extract_rule_verdicts(verification):
    """The verdict Stage 3 gave each of its rules.

    Compared separately from the six trace properties, and deliberately kept out
    of the trace digest: two runs can carry the same observed trace while Stage 3
    accepted one and flagged the other, and collapsing those into one number
    would hide exactly the case worth seeing.
    """
    if not verification:
        return None
    return {str(rule): _text(_mapping(body).get("status"), "UNKNOWN") for rule, body in verification.items()}


@dataclass(frozen=True)
class Property:
    """One comparable property: its key, how it is labelled, how it is read."""

    key: str
    label: str
    extract: object


PROPERTIES = (
    Property("forwarding_path", "Forwarding path", _extract_forwarding_path),
    Property("behaviour_sequence", "Behaviour sequence", _extract_behaviour_sequence),
    Property("usid_sequence", "uSID sequence", _extract_usid_sequence),
    Property("da_evolution", "DA evolution", _extract_da_evolution),
    Property("srh_evolution", "SRH evolution", _extract_srh_evolution),
    Property("final_delivery", "Final delivery", _extract_final_delivery),
)

OVERALL_KEY = "execution_trace"
OVERALL_LABEL = "Overall execution trace"

VERDICT_PROPERTY = Property("rule_verdicts", "Stage 3 rule verdicts", _extract_rule_verdicts)

# In an SRv6 run the progression is a segment list rather than a uSID carrier
# chain. Same field, different name in the thesis's vocabulary.
_SRV6_LABELS = {"usid_sequence": "Segment progression"}


def _digest(value):
    """A short, stable digest of one property value.

    Two runs match when their digests match. json with sorted keys is used
    rather than repr so the digest does not change when a value arrives as a
    tuple in one run and a list in another.
    """
    if value is None:
        return UNOBSERVED
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:12]


# ---------------------------------------------------------------------------
# one run, read
# ---------------------------------------------------------------------------


@dataclass
class Execution:
    """One experiment inside one run directory: its conditions and its trace."""

    run: str
    experiment: str
    policy: str
    status: str
    generated: str
    conditions: dict
    values: dict            # property key -> observed value or None
    digests: dict           # property key -> digest or UNOBSERVED


def _conditions(run_dir, plan, evidence, experiment_id, experiment):
    """What was held fixed for this experiment, as the artefacts recorded it.

    This is the "defined experimental conditions" the final claim is bounded by.
    It is collected per run so that runs which were not actually repeats of each
    other can be detected rather than averaged together.
    """
    environment = _mapping(plan.get("environment"))
    mode = _mapping(environment.get("mode"))
    topology = _mapping(environment.get("topology"))

    planned = {}
    for candidate in _sequence(plan.get("experiments")):
        candidate = _mapping(candidate)
        if _text(candidate.get("id")) == experiment_id:
            planned = _mapping(candidate.get("policy"))
            break

    journey = {}
    for candidate in _sequence(evidence.get("journeys")):
        candidate = _mapping(candidate)
        if _text(candidate.get("id")) == experiment_id:
            journey = candidate
            break
    traffic = _mapping(journey.get("traffic"))

    return {
        "mode": _text(mode.get("name")),
        "encoding": _text(mode.get("encoding")),
        "topology": _text(topology.get("name")),
        "node_count": topology.get("node_count"),
        "link_count": topology.get("link_count"),
        "policy": _text(experiment.get("policy")) or _text(planned.get("name")),
        "headend": _text(experiment.get("headend")) or _text(planned.get("headend")),
        "steers": _text(planned.get("steers")),
        "segment_list": [str(segment) for segment in _sequence(planned.get("segment_list"))],
        "declared_behaviours": [str(name) for name in _sequence(experiment.get("behaviours"))],
        "probes_sent": traffic.get("echo_requests_sent"),
        "probes_received": traffic.get("echo_replies_received"),
    }


def load_run(run_dir):
    """Read every experiment in one run directory.

    Returns:
        A list of Execution records, one per experiment.

    Raises:
        DeterminismError: the run has no verification report, or it is unreadable.
            A run that never reached Stage 3 is not evidence of anything and is
            not quietly skipped.
    """
    run_dir = Path(run_dir)
    report_path = run_dir / REPORT_FILENAME
    try:
        report = read_mapping(report_path, "Verification report", error=DeterminismError, require=("experiments",))
    except DocumentError as error:
        raise DeterminismError(str(error)) from error

    # The plan and the evidence package only supply conditions. A run missing
    # them can still be compared; it is just described less completely.
    plan = {}
    evidence = {}
    for path, target in ((run_dir / PLAN_FILENAME, "plan"), (run_dir / EVIDENCE_FILENAME, "evidence")):
        try:
            document = read_mapping(path, "Document", error=DocumentError)
        except DocumentError as error:
            LOGGER.debug("%s: no %s conditions (%s)", run_dir.name, target, error)
            continue
        if target == "plan":
            plan = document
        else:
            evidence = document

    generated = _text(_dig(report, "verification_report", "generated"))

    executions = []
    for experiment in _sequence(report.get("experiments")):
        experiment = _mapping(experiment)
        experiment_id = _text(experiment.get("experiment"), "?")
        verification = _mapping(experiment.get("verification"))

        values = {}
        digests = {}
        for prop in list(PROPERTIES) + [VERDICT_PROPERTY]:
            value = prop.extract(verification)
            values[prop.key] = value
            digests[prop.key] = _digest(value)

        # The overall trace is a digest of the six trace digests, so a run
        # missing one property can never share an overall trace with a run that
        # has it. The rule verdicts are not folded in - see VERDICT_PROPERTY.
        digests[OVERALL_KEY] = _digest([digests[prop.key] for prop in PROPERTIES])

        executions.append(Execution(
            run=run_dir.name,
            experiment=experiment_id,
            policy=_text(experiment.get("policy"), "(unnamed)"),
            status=_text(experiment.get("status"), "UNKNOWN"),
            generated=generated,
            conditions=_conditions(run_dir, plan, evidence, experiment_id, experiment),
            values=values,
            digests=digests,
        ))
    return executions


# ---------------------------------------------------------------------------
# the comparison
# ---------------------------------------------------------------------------


def _first_difference(reference, other):
    """Where two property values first diverge, in words.

    A determinism result that says only "19 of 20" is not usable evidence; the
    reader has to be able to go to the run and look. This names the element.
    """
    if other is None:
        return "not recorded by Stage 3 for this run"
    if reference is None:
        return "recorded for this run but not for the reference run"
    if isinstance(reference, list) and isinstance(other, list):
        if len(reference) != len(other):
            return "length " + str(len(other)) + " against reference length " + str(len(reference))
        for index, (expected, found) in enumerate(zip(reference, other)):
            if expected != found:
                return "element " + str(index + 1) + ": " + json.dumps(found, default=str) + \
                       " against reference " + json.dumps(expected, default=str)
        return "differs in ordering or type only"
    return json.dumps(other, default=str) + " against reference " + json.dumps(reference, default=str)


# The conditions that define *what was executed*. If any of these differs, the
# runs are not repeats of one another and comparing their traces answers no
# question at all - so a difference here blocks the determinism claim.
MATERIAL_CONDITIONS = (
    "mode", "encoding", "topology", "node_count", "link_count",
    "policy", "headend", "steers", "segment_list", "declared_behaviours",
)


def _compare_conditions(executions):
    """Which condition fields are not identical across the runs being compared.

    Split into material and sampling. How many probes a run sent changes how
    much evidence there is, not which program was executed, so it is reported
    but does not by itself invalidate the comparison.
    """
    material = {}
    sampling = {}
    reference = executions[0].conditions
    for field in reference:
        observed = []
        for execution in executions:
            value = execution.conditions.get(field)
            if value not in observed:
                observed.append(value)
        if len(observed) > 1:
            if field in MATERIAL_CONDITIONS:
                material[field] = observed
            else:
                sampling[field] = observed
    return material, sampling


def analyse(executions, min_runs, allow_varying_conditions):
    """Compare one group of executions - same experiment, same policy.

    The first run in the group is the reference. It is not "the correct trace";
    it is only the run the others are compared against, and when the group is
    not unanimous the report names every distinct trace rather than treating the
    majority as truth.
    """
    total = len(executions)
    reference = executions[0]

    properties = []
    for prop in list(PROPERTIES) + [Property(OVERALL_KEY, OVERALL_LABEL, None), VERDICT_PROPERTY]:
        expected = reference.digests.get(prop.key, UNOBSERVED)
        consistent = []
        divergent = []
        unobserved = []
        for execution in executions:
            digest = execution.digests.get(prop.key, UNOBSERVED)
            if digest == UNOBSERVED:
                unobserved.append(execution.run)
                if expected != UNOBSERVED:
                    divergent.append({
                        "run": execution.run,
                        "difference": "not recorded by Stage 3 for this run",
                        "unobserved": True,
                    })
                continue
            if digest == expected:
                consistent.append(execution.run)
                continue
            difference = "digest " + digest
            if prop.extract is not None:
                difference = _first_difference(reference.values.get(prop.key), execution.values.get(prop.key))
            # A run that observed something the reference run did not is a gap in
            # the reference, not a contradiction between two observed traces. The
            # overall trace inherits this: it can only differ because one of the
            # properties it folds in was never recorded.
            gap = expected == UNOBSERVED
            if prop.key == OVERALL_KEY:
                gap = gap or any(
                    execution.digests.get(other.key) == UNOBSERVED or
                    reference.digests.get(other.key) == UNOBSERVED
                    for other in PROPERTIES
                )
            divergent.append({"run": execution.run, "difference": difference, "unobserved": gap})

        # An unobserved reference makes every run unobserved-or-different; count
        # only runs that actually carry an observed, matching value.
        if expected == UNOBSERVED:
            consistent = []

        properties.append({
            "property": prop.key,
            "label": prop.label,
            "consistent_runs": len(consistent),
            "total_runs": total,
            "result_percent": round(100.0 * len(consistent) / total, 1) if total else 0.0,
            "reference_digest": expected,
            "divergent": divergent,
            "unobserved_runs": unobserved,
        })

    verified = [execution.run for execution in executions if execution.status == PASS]
    not_verified = [
        {"run": execution.run, "status": execution.status}
        for execution in executions if execution.status != PASS
    ]
    material_conditions, sampling_conditions = _compare_conditions(executions)

    # The claim is only made when every one of these holds. Each blocker is
    # reported, because "not deterministic" and "not enough evidence to say"
    # are different findings and the reader has to be able to tell them apart.
    blockers = []
    if total < min_runs:
        blockers.append(str(total) + " run(s) compared; at least " + str(min_runs) + " required")
    if not_verified:
        blockers.append(str(len(not_verified)) + " run(s) did not pass Stage 3 verification")
    if material_conditions and not allow_varying_conditions:
        blockers.append("the runs were not executions of the same declared program: " +
                        ", ".join(sorted(material_conditions)) + " differed between them")

    # Two runs whose traces differ, and a run whose trace was never recorded,
    # produce the same "N of M" arithmetic but are not the same finding. Only the
    # first is evidence against determinism; the second is missing evidence, and
    # is reported as such rather than as a contradiction.
    contradicted = []
    incomparable = []
    for item in properties:
        for entry in item["divergent"]:
            if entry.get("unobserved"):
                incomparable.append(item["label"] + " @ " + entry["run"])
            else:
                contradicted.append(item["label"] + " @ " + entry["run"])
    if incomparable and not contradicted:
        blockers.append("Stage 3 did not record every compared property in every run (" +
                        ", ".join(sorted(set(incomparable))) + ")")

    unanimous = all(item["consistent_runs"] == total for item in properties)

    if blockers:
        verdict = "INCONCLUSIVE"
    elif unanimous:
        verdict = "DETERMINISTIC"
    else:
        verdict = "NOT DETERMINISTIC"

    return {
        "experiment": reference.experiment,
        "policy": reference.policy,
        "runs_compared": total,
        "reference_run": reference.run,
        "runs": [execution.run for execution in executions],
        "verdict": verdict,
        "blockers": blockers,
        "verified_runs": len(verified),
        "runs_not_verified": not_verified,
        "conditions": reference.conditions,
        "varying_conditions": material_conditions,
        "varying_sampling": sampling_conditions,
        "properties": properties,
    }


# ---------------------------------------------------------------------------
# what the analysis is allowed to say
# ---------------------------------------------------------------------------


def statement(group):
    """The finding, in the wording the thesis can use.

    Deliberately bounded: this compares repeated executions of one policy in one
    lab under one set of conditions, so the strongest available claim is that
    the policy executed deterministically under those conditions. Nothing here
    ever says a policy is deterministic in general.
    """
    policy = group["policy"]
    total = group["runs_compared"]
    runs = "all " + str(total) + " repeated executions"

    if group["verdict"] == "DETERMINISTIC":
        sentence = (
            policy + " produced an identical verified execution trace across " + runs + ". "
            "The forwarding path, SRv6 behaviour sequence, uSID progression, Destination Address "
            "evolution, SRH evolution and final delivery remained unchanged across the runs. "
            "Therefore, under the defined experimental conditions, " + policy +
            " demonstrated deterministic execution."
        )
        if group["varying_sampling"]:
            # Said plainly rather than left to a table: the runs were repeats of
            # the same program, but they were not sampled identically, and a
            # reader is entitled to know that before quoting the number.
            sentence += (
                " The runs differed in how much traffic was observed (" +
                ", ".join(sorted(group["varying_sampling"])) +
                "); this changes the volume of evidence behind each run, not the program executed."
            )
        return sentence

    if group["verdict"] == "NOT DETERMINISTIC":
        differing = []
        for item in group["properties"]:
            if item["property"] == OVERALL_KEY:
                continue
            if item["consistent_runs"] != total:
                differing.append(item["label"].lower() + " (" + str(item["consistent_runs"]) +
                                 " of " + str(total) + " runs consistent)")
        return (
            policy + " did not produce an identical verified execution trace across " + runs + ". "
            "The following properties varied between runs: " + "; ".join(differing) + ". "
            "Under the defined experimental conditions, execution of " + policy +
            " was therefore not deterministic; the diverging runs are named below."
        )

    return (
        "No determinism finding is claimed for " + policy + ". " +
        "The comparison was inconclusive because " + "; ".join(group["blockers"]) + ". " +
        "The per-run results below are reported as collected."
    )


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------


def _label(group, item):
    if group["conditions"].get("mode") == "usid":
        return item["label"]
    return _SRV6_LABELS.get(item["property"], item["label"])


def _percent(value):
    if float(value).is_integer():
        return str(int(value)) + "%"
    return str(value) + "%"


def render_report(document):
    """The Markdown report: one section per policy, each with the summary table."""
    summary = document["determinism_report"]
    lines = [
        "# Determinism of Verified SRv6 Execution",
        "",
        "Stage 5 - Repeatability. Produced by `scripts/metrics/repeatability/determinism.py` from the Stage 3",
        "verification reports of the run directories listed in each section. No packet was",
        "observed by this stage; every value below was recorded by Stage 3.",
        "",
        "- Generated: " + summary["generated"],
        "- Run directories compared: " + str(summary["runs_read"]),
        "- Policies analysed: " + str(len(document["groups"])),
        "",
    ]

    for group in document["groups"]:
        lines.append("## " + group["policy"] + " (" + group["experiment"] + ")")
        lines.append("")
        lines.append("**Verdict: " + group["verdict"] + "** over " + str(group["runs_compared"]) +
                     " repeated execution(s), reference run `" + group["reference_run"] + "`.")
        lines.append("")

        rows = []
        for item in group["properties"]:
            rows.append([
                _label(group, item),
                item["consistent_runs"],
                item["total_runs"],
                _percent(item["result_percent"]),
            ])
        lines.extend(table(["Determinism property", "Consistent runs", "Total runs", "Result"], rows))

        lines.append(statement(group))
        lines.append("")

        lines.append("### Defined experimental conditions")
        lines.append("")
        condition_rows = []
        varied = dict(group["varying_conditions"])
        varied.update(group["varying_sampling"])
        for field, value in group["conditions"].items():
            # A field that varied must not be printed as though it was held
            # fixed; the reference run's value would read as the condition.
            if field in varied:
                cell = "varies: " + ", ".join(json.dumps(entry, default=str) for entry in varied[field])
            elif isinstance(value, list):
                cell = ", ".join(str(entry) for entry in value) or "-"
            else:
                cell = value if value not in (None, "") else "-"
            condition_rows.append([field.replace("_", " "), cell])
        lines.extend(table(["Condition", "Held at"], condition_rows))

        if group["varying_conditions"]:
            lines.append("**The compared runs did not execute the same declared program. "
                         "These conditions differed between them:**")
            lines.append("")
            for field, observed in sorted(group["varying_conditions"].items()):
                lines.append("- " + field + ": " + ", ".join(json.dumps(value, default=str) for value in observed))
            lines.append("")

        if group["varying_sampling"]:
            lines.append("**Sampling differed between the runs. This changes how much evidence each run "
                         "carries, not which program it executed:**")
            lines.append("")
            for field, observed in sorted(group["varying_sampling"].items()):
                lines.append("- " + field + ": " + ", ".join(json.dumps(value, default=str) for value in observed))
            lines.append("")

        if group["runs_not_verified"]:
            lines.append("### Runs that did not pass Stage 3 verification")
            lines.append("")
            lines.extend(table(
                ["Run", "Stage 3 status"],
                [[entry["run"], entry["status"]] for entry in group["runs_not_verified"]],
            ))

        divergences = [item for item in group["properties"] if item["divergent"]]
        if divergences:
            lines.append("### Divergences")
            lines.append("")
            for item in divergences:
                lines.append("**" + _label(group, item) + "**")
                lines.append("")
                lines.extend(table(
                    ["Run", "How it differs from the reference run"],
                    [[entry["run"], entry["difference"]] for entry in item["divergent"]],
                ))

        lines.append("### Runs compared")
        lines.append("")
        lines.extend(table(
            ["Run", "Stage 3 status", "Execution trace"],
            [[run, _run_status(group, run), _run_digest(document, group, run)] for run in group["runs"]],
        ))

    lines.append("---")
    lines.append("")
    lines.append("This result holds for the conditions stated above. It measures determinism within the")
    lines.append("tested environment and does not establish determinism in general.")
    lines.append("")
    return "\n".join(lines)


def _run_status(group, run):
    for entry in group["runs_not_verified"]:
        if entry["run"] == run:
            return entry["status"]
    return PASS


def _run_digest(document, group, run):
    for record in document["per_run"]:
        if record["run"] == run and record["experiment"] == group["experiment"]:
            return record["digests"][OVERALL_KEY]
    return UNOBSERVED


def build_document(groups, executions, runs_read, sources):
    """The machine-readable artefact, in the shape the other stages use."""
    per_run = []
    for execution in executions:
        per_run.append({
            "run": execution.run,
            "experiment": execution.experiment,
            "policy": execution.policy,
            "status": execution.status,
            "generated": execution.generated,
            "digests": dict(execution.digests),
        })

    return {
        "determinism_report": {
            "stage": "Stage 5 - Repeatability",
            "produced_by": "scripts/metrics/repeatability/determinism.py",
            "inputs": sources,
            "generated": timestamp(),
            "question": "Does one declared policy execute identically across repeated runs?",
            "method": (
                "Six properties of the Stage 3 verified execution trace are compared across run "
                "directories. A property Stage 3 did not record counts as a divergence. Runs that "
                "did not pass verification are counted, not excluded."
            ),
            "scope": (
                "Determinism is reported only for the experimental conditions listed with each "
                "policy. No claim is made outside them."
            ),
            "runs_read": runs_read,
            "policies_analysed": len(groups),
        },
        "groups": groups,
        "per_run": per_run,
    }


# ---------------------------------------------------------------------------
# collecting the runs
# ---------------------------------------------------------------------------


def discover_runs(runs_dir, mode=None, last=None):
    """Run directories that reached Stage 3, oldest first.

    The directory name carries the date and the sequence number, so sorting by
    name is chronological - see run.sh.
    """
    runs_dir = Path(runs_dir)
    if not runs_dir.is_dir():
        raise DeterminismError("runs directory not found: " + str(runs_dir))

    candidates = []
    for entry in sorted(runs_dir.iterdir()):
        if not entry.is_dir() or not (entry / REPORT_FILENAME).is_file():
            continue
        if mode and not entry.name.endswith("-" + mode):
            continue
        candidates.append(entry)

    if last is not None:
        candidates = candidates[-last:]
    return candidates


def execute_runs(count, topology, probes, interval, extra_args):
    """Produce `count` fresh run directories by invoking run.sh, one at a time.

    Sequential on purpose: two observation runs sharing one lab would capture
    each other's traffic, and the resulting "divergence" would be an artefact of
    the measurement rather than of the network program.

    Returns:
        (new run directories in the order they were produced, failed attempts)
    """
    if not _RUN_SCRIPT.is_file():
        raise DeterminismError("run.sh not found: " + str(_RUN_SCRIPT))

    before = set()
    if _DEFAULT_RUNS_DIR.is_dir():
        before = {entry.name for entry in _DEFAULT_RUNS_DIR.iterdir() if entry.is_dir()}

    produced = []
    failures = []
    for attempt in range(1, count + 1):
        command = [str(_RUN_SCRIPT), "-n", str(probes), "-i", str(interval)]
        if topology:
            command.extend(["-t", str(topology)])
        command.extend(extra_args)

        LOGGER.info("run %d of %d: %s", attempt, count, " ".join(command))
        completed = subprocess.run(command, cwd=str(_PROJECT_ROOT), check=False)

        after = {entry.name for entry in _DEFAULT_RUNS_DIR.iterdir() if entry.is_dir()}
        fresh = sorted(after - before - set(produced))
        before = after

        if completed.returncode != 0:
            # Record it and carry on: an attempt that failed is part of the
            # repeatability result, and hiding it would flatter the outcome.
            failures.append({"attempt": attempt, "exit_code": completed.returncode,
                             "run": fresh[-1] if fresh else None})
            LOGGER.warning("run %d exited %d", attempt, completed.returncode)
        produced.extend(fresh)

    return [_DEFAULT_RUNS_DIR / name for name in produced], failures


def group_executions(executions, policy=None, experiment=None):
    """Group by (experiment, policy): those are the repeats of one another."""
    groups = {}
    for execution in executions:
        if policy and execution.policy != policy:
            continue
        if experiment and execution.experiment != experiment:
            continue
        groups.setdefault((execution.experiment, execution.policy), []).append(execution)
    return groups


# ---------------------------------------------------------------------------
# command line
# ---------------------------------------------------------------------------


def parse_arguments(argv=None):
    parser = argparse.ArgumentParser(
        description="Stage 5 - compare the verified execution trace of one policy across repeated runs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  determinism.py --policy \"Policy 5\"\n"
            "  determinism.py --runs-dir runs --mode usid --last 20\n"
            "  determinism.py --run runs/2026-08-08_006-usid --run runs/2026-08-08_007-usid\n"
            "  determinism.py --execute 20 -t topology/uSID.yml -n 20\n"
        ),
    )
    parser.add_argument("--runs-dir", type=Path, default=_DEFAULT_RUNS_DIR, help="directory holding the run directories")
    parser.add_argument("--run", type=Path, action="append", default=[], help="an explicit run directory; repeatable")
    parser.add_argument("--mode", choices=("usid", "srv6", "ipv6"), help="only runs of this mode")
    parser.add_argument("--policy", help="only this policy, as named in the verification report")
    parser.add_argument("--experiment", help="only this experiment id, e.g. OBS-001")
    parser.add_argument("--last", type=int, help="only the N most recent matching runs")
    parser.add_argument("--min-runs", type=int, default=2,
                        help="fewest runs a determinism claim may rest on (default: 2)")
    parser.add_argument("--allow-varying-conditions", action="store_true",
                        help="compare runs whose conditions differ; the claim is then only about what was held fixed")
    parser.add_argument("-o", "--output-dir", type=Path, help="write determinism_report.yaml and .md here")
    parser.add_argument("--execute", type=int, metavar="N", help="produce N fresh runs with run.sh, then analyse those")
    parser.add_argument("-t", "--topology", type=Path, help="topology for --execute")
    parser.add_argument("-n", "--probes", type=int, default=20, help="probes per journey for --execute (default: 20)")
    parser.add_argument("-i", "--interval", type=float, default=0.2, help="probe interval for --execute (default: 0.2)")
    parser.add_argument("--skip-preflight", action="store_true", help="pass --skip-preflight to run.sh")
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args(argv)


def _print_summary(document):
    """The same tables the Markdown carries, for the terminal."""
    for group in document["groups"]:
        print()
        print(group["policy"] + " (" + group["experiment"] + ") - " + group["verdict"])
        print("-" * 72)
        print("{:<28}{:>16}{:>12}{:>12}".format("Determinism property", "Consistent runs", "Total runs", "Result"))
        for item in group["properties"]:
            print("{:<28}{:>16}{:>12}{:>12}".format(
                _label(group, item), item["consistent_runs"], item["total_runs"], _percent(item["result_percent"])))
        print()
        print(statement(group))
        for item in group["properties"]:
            for entry in item["divergent"]:
                print("  divergence  " + _label(group, item) + " @ " + entry["run"] + ": " + entry["difference"])
    print()


def run(arguments):
    """Collect the runs, compare them, write both artefacts.

    Returns:
        (document, exit code). Exit 1 means a divergence or an inconclusive
        comparison, which is a result and not an error.
    """
    execution_failures = []
    if arguments.execute:
        extra = ["--skip-preflight"] if arguments.skip_preflight else []
        run_dirs, execution_failures = execute_runs(
            arguments.execute, arguments.topology, arguments.probes, arguments.interval, extra)
        if not run_dirs:
            raise DeterminismError("run.sh produced no run directories")
    elif arguments.run:
        run_dirs = [Path(entry) for entry in arguments.run]
    else:
        run_dirs = discover_runs(arguments.runs_dir, arguments.mode, arguments.last)

    if not run_dirs:
        raise DeterminismError("no run directory with a " + REPORT_FILENAME + " matched")

    executions = []
    for run_dir in run_dirs:
        executions.extend(load_run(run_dir))

    groups = group_executions(executions, arguments.policy, arguments.experiment)
    if not groups:
        raise DeterminismError("no experiment matched the given --policy / --experiment filters")

    analysed = []
    for key in sorted(groups):
        analysed.append(analyse(groups[key], arguments.min_runs, arguments.allow_varying_conditions))

    sources = [str(path) for path in run_dirs]
    document = build_document(analysed, executions, len(run_dirs), sources)
    if execution_failures:
        document["determinism_report"]["run_script_failures"] = execution_failures

    if arguments.output_dir:
        arguments.output_dir.mkdir(parents=True, exist_ok=True)
        write_yaml(arguments.output_dir / YAML_FILENAME, document)
        write_text(arguments.output_dir / MARKDOWN_FILENAME, render_report(document))
        LOGGER.info("wrote %s and %s", arguments.output_dir / YAML_FILENAME,
                    arguments.output_dir / MARKDOWN_FILENAME)

    _print_summary(document)

    if any(group["verdict"] != "DETERMINISTIC" for group in analysed):
        return document, 1
    return document, 0


def main(argv=None):
    arguments = parse_arguments(argv)
    logging.basicConfig(
        level=logging.DEBUG if arguments.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        _, code = run(arguments)
    except (DeterminismError, DocumentError) as error:
        LOGGER.error("%s", error)
        return 2
    return code


if __name__ == "__main__":
    sys.exit(main())
