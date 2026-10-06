"""How much of the executed program can an external observer reconstruct?

This is EXP3's fourth dimension, and the one most easily faked. The rule it is
written to is that every ``V = 1`` must name the evidence that established it,
and that evidence must be a FIELD VALUE ON THE WIRE — never the policy file,
never the deployment script, never the fact that we happen to know what the
program was.

The measurement
---------------
For each logical instruction ``i``, representation ``r`` and evidence scope
``s``,

    V(i, r, s) = 1  if the state or instruction is externally establishable
                 0  otherwise
    C(r, s)    = ( Σ V(i, r, s) / N ) x 100 %

``N`` counts only the (instruction, question) pairs the question APPLIES to. A
question that cannot apply — "what was the previously executed instruction?" at
the first instruction — is recorded as not applicable and leaves the
denominator, rather than being scored 0 (which would understate coverage) or 1
(which would invent evidence).

Two scopes, both real
---------------------
``packet_local``
    ONE frame, observed at one point: the frame that entered the node executing
    the instruction. This is what a single tap, a single mirrored port or a
    single sampled packet gives an operator.

``distributed``
    Every correlated observation of that same probe across the whole capture
    scope — both ends of every wire of every SR-capable node. This is what the
    laboratory's full instrumentation gives.

The difference ``ΔC = C_distributed − C_packet_local`` is what the extra
instrumentation bought. It is reported as that, and not as a defect of either
representation.

What the observer is assumed to know
------------------------------------
**A1.** The observer holds the SID allocation — the locator blocks, node
identifiers and function values in ``catalogue/sid_allocation.yaml`` — and can
therefore read a SID or a micro-SID as a (node, behaviour) pair. Without A1
neither representation is interpretable at all and the comparison is vacuous.
A1 is applied identically to both arms, so it cannot favour either.

**A2.** The observer does NOT hold the policy. Which instructions the program
contains, and how far through it the packet is, are exactly what is being
measured; assuming them would answer the question by assumption.

Under A1 and A2 every predicate below is decided by searching the observed
fields for a value, or by comparing an observed field to a computed one. Three
of the nine questions are settled structurally rather than by search — a single
frame is a state and not a transition, so it cannot show a transformation or a
forwarding decision — and those rows are labelled ``STRUCTURAL`` and are
identical for both representations, so they shift no comparison.
"""

from __future__ import annotations

import collections
from typing import Any, Callable

from srv6obs.core import direction as _direction
from srv6obs.experiments.exp3.dataset import POLICIES, REPRESENTATIONS
from srv6obs.final.corpus import Run

#: The nine program-state questions of §12, in the order every output uses.
#: ``applies`` says when the question is meaningful for instruction ``i`` of a
#: program of ``n`` instructions; ``basis`` says how the answer is established.
QUESTIONS: tuple[dict[str, Any], ...] = (
    {"key": "current_instruction",
     "label": "Current instruction",
     "question": "Which instruction is executing here?",
     "basis": "MEASURED_VALUE_MATCH"},
    {"key": "active_segment",
     "label": "Active segment / micro-SID",
     "question": "What is the value of the segment now active?",
     "basis": "MEASURED_FIELD_PRESENT"},
    {"key": "previous_instruction",
     "label": "Previously executed instruction",
     "question": "Which instruction ran immediately before this one?",
     "basis": "MEASURED_VALUE_SEARCH"},
    {"key": "next_instruction",
     "label": "Next instruction",
     "question": "Which instruction will run next?",
     "basis": "MEASURED_VALUE_SEARCH"},
    {"key": "remaining_program",
     "label": "Remaining program",
     "question": "Which instructions have not yet run, in order?",
     "basis": "MEASURED_VALUE_SEARCH"},
    {"key": "execution_position",
     "label": "Position in the program",
     "question": "How many instructions have already executed?",
     "basis": "MEASURED_ESTIMATOR_SEARCH"},
    {"key": "behaviour_transition",
     "label": "Behaviour transition",
     "question": "What did this instruction do to the packet?",
     "basis": "STRUCTURAL_THEN_MEASURED"},
    {"key": "execution_node",
     "label": "Execution node",
     "question": "Which node executed this instruction?",
     "basis": "MEASURED_VALUE_MATCH"},
    {"key": "forwarding_transition",
     "label": "Forwarding transition",
     "question": "Which link did the packet arrive on, and which did it leave on?",
     "basis": "STRUCTURAL_THEN_MEASURED"},
)

SCOPES = ("packet_local", "distributed")

SCOPE_LABEL = {
    "packet_local": "Packet-local (one frame, one observation point)",
    "distributed": "Distributed (every correlated observation of the probe)",
}


# ---------------------------------------------------------------------------
# The candidate estimators for "how far through the program is this packet?"
# ---------------------------------------------------------------------------
#
# Question 6 cannot be answered by looking for a value, because the answer is a
# COUNT that no field is required to carry. It is answered by search instead:
# every field of the frame that could plausibly encode progress is turned into a
# candidate estimator of the number of executed instructions, and an estimator
# counts only if it reproduces the true count at EVERY exercised instruction of
# EVERY policy under that representation. One that works for one program and
# fails for another is not an estimator; it is a coincidence.

def _estimators() -> dict[str, Callable[[dict[str, Any]], Any]]:
    return {
        "last_entry - segments_left": lambda r: (
            r["last_entry_before"] - r["sl_before"]
            if r["last_entry_before"] is not None and r["sl_before"] is not None
            else None),
        "segments_left": lambda r: r["sl_before"],
        "last_entry": lambda r: r["last_entry_before"],
        "microsid_position": lambda r: r["microsid_position_before"],
        "microsid_position - 1": lambda r: (
            r["microsid_position_before"] - 1
            if r["microsid_position_before"] is not None else None),
        "6 - remaining_microsids": lambda r: (
            6 - r["remaining_microsids_before"]
            if r["remaining_microsids_before"] is not None else None),
        "remaining_microsids": lambda r: r["remaining_microsids_before"],
        "segment_list_entries - segments_left": lambda r: (
            r["segment_count_before"] - r["sl_before"]
            if r["segment_count_before"] is not None and r["sl_before"] is not None
            else None),
    }


def position_estimator_search(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Which observable field, if any, gives the number of executed instructions?

    Evaluated over every exercised, non-headend instruction execution of a
    representation, across all three policies. The headend is excluded because
    H.Encaps runs before the program starts; its "executed count" is not defined.
    """
    out = []
    for representation in REPRESENTATIONS:
        sample = [row for row in rows
                  if row["representation"] == representation and row["logical_step"] > 0]
        for name, estimator in _estimators().items():
            defined = matched = 0
            failures: collections.Counter = collections.Counter()
            for row in sample:
                # instruction i (logical_step) is the i-th; i-1 have executed
                truth = row["logical_step"] - 1
                value = estimator(row)
                if value is None:
                    continue
                defined += 1
                if value == truth:
                    matched += 1
                else:
                    failures[(row["policy_id"], row["logical_step"], value, truth)] += 1
            out.append({
                "representation": representation,
                "candidate_estimator": name,
                "executions_evaluated_N": len(sample),
                "executions_where_defined_N": defined,
                "executions_reproducing_the_count_N": matched,
                "reproduces_every_execution": bool(sample) and defined == len(sample)
                                              and matched == len(sample),
                "first_failure": (f"{k[0]} step {k[1]}: estimator gave {k[2]}, "
                                  f"{k[3]} instructions had executed"
                                  if (k := next(iter(sorted(failures)), None)) else None),
            })
    return out


# ---------------------------------------------------------------------------
# The V matrix
# ---------------------------------------------------------------------------

def _element_strings(elements: list[dict[str, Any]], index: int) -> list[str]:
    """The wire values that would reveal instruction ``index`` (1-based)."""
    for element in elements:
        if element["instruction_index"] == index:
            if element["element_kind"] == "128-bit SID":
                return [element["element"]]
            return list(element["slots"])
    return []


def _classic_visible(row: dict[str, Any], side: str) -> set[str]:
    """Every 128-bit SID the frame carries: the DA plus the whole segment list."""
    visible = set()
    da = row[f"da_{side}"]
    if da:
        visible.add(_canon(da))
    for sid in _entries(row.get(f"segment_list_{side}")):
        visible.add(_canon(sid))
    return visible


def _usid_visible(row: dict[str, Any], side: str) -> set[str]:
    """Every 16-bit slot value the frame carries: the carrier plus the SRH.

    An all-zero slot is padding, not a micro-SID, and is not counted as visible
    evidence of anything.
    """
    visible = set()
    carrier = row[f"carrier_{side}"]
    if carrier:
        visible.update(slot for slot in str(carrier).split(":") if slot != "0000")
    for sid in _entries(row.get(f"segment_list_{side}")):
        visible.update(_slots_of(sid))
    return visible


def _entries(text: Any) -> list[str]:
    """Split a segment-list cell back into its entries. See dataset._list_text."""
    if not text:
        return []
    if isinstance(text, (list, tuple)):
        return [str(value) for value in text]
    return [part.strip() for part in str(text).split("|") if part.strip()]


def _slots_of(address: str) -> list[str]:
    import ipaddress  # noqa: PLC0415
    value = int(ipaddress.IPv6Address(address))
    out = []
    for k in range(6):                       # LBL=32, LNFL=16 -> six slots
        shift = 128 - 32 - 16 * (k + 1)
        slot = (value >> shift) & 0xFFFF
        if slot:
            out.append(f"{slot:04x}")
    return out


def _leading_slots(row: dict[str, Any], side: str, count: int) -> list[str]:
    """The first ``count`` micro-SID slots of the carrier, padding excluded."""
    carrier = row[f"carrier_{side}"]
    if not carrier:
        return []
    slots = [slot for slot in str(carrier).split(":")]
    return slots[:count]


def _canon(address: str) -> str:
    import ipaddress  # noqa: PLC0415
    try:
        return str(ipaddress.IPv6Address(address))
    except ValueError:
        return address


def _visible(row: dict[str, Any], side: str) -> set[str]:
    return (_classic_visible(row, side) if row["representation"] == "classic"
            else _usid_visible(row, side))


def evaluate(rows: list[dict[str, Any]],
             elements: dict[tuple[str, str], list[dict[str, Any]]],
             journeys: dict[tuple[str, str], set[str]],
             chains: dict[tuple[str, str], set[int]],
             estimator_search: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per (policy, representation, instruction, question, scope).

    ``journeys`` maps (run_id, packet_id) to every wire value seen anywhere in
    that probe's correlated journey — the distributed evidence. It is built once
    by :func:`journey_evidence` so the per-question loop stays a lookup.
    """
    works = {row["representation"]: row["candidate_estimator"]
             for row in estimator_search if row["reproduces_every_execution"]}

    grouped: dict[tuple, list[dict[str, Any]]] = collections.defaultdict(list)
    for row in rows:
        grouped[(row["policy_id"], row["representation"], row["logical_step"])].append(row)

    out = []
    for policy in POLICIES:
        for representation in REPRESENTATIONS:
            program = elements[(policy, representation)]
            n = len(program)
            for step in sorted({key[2] for key in grouped
                                if key[0] == policy and key[1] == representation}):
                if step == 0:
                    continue                 # H.Encaps precedes instruction 1
                group = grouped[(policy, representation, step)]
                for question in QUESTIONS:
                    for scope in SCOPES:
                        out.append(_row(policy, representation, step, n, group,
                                        program, question, scope, journeys,
                                        chains, works.get(representation)))
    return out


def _row(policy: str, representation: str, step: int, n: int,
         group: list[dict[str, Any]], program: list[dict[str, Any]],
         question: dict[str, Any], scope: str,
         journeys: dict[tuple[str, str], set[str]],
         chains: dict[tuple[str, str], set[int]],
         working_estimator: str | None) -> dict[str, Any]:
    key = question["key"]
    exemplar = group[0]
    applicable = True
    established = 0
    evaluated = 0
    evidence = None
    note = None

    if key in ("previous_instruction",) and step == 1:
        applicable = False
        note = "the first instruction of the program has no predecessor"
    elif key in ("next_instruction", "remaining_program") and step == n:
        applicable = False
        note = "the last instruction of the program has no successor"

    if applicable:
        for row in group:
            evaluated += 1
            ok, why = _decide(key, scope, row, step, n, program, journeys,
                              chains, working_estimator)
            established += 1 if ok else 0
            if evidence is None:
                evidence = why
        v = 1 if established == evaluated and evaluated else 0
        # A predicate that holds for some executions and not others is not a 1
        # and not a 0; it is a partial result, and the share says so.
        partial = 0 < established < evaluated
    else:
        v, partial = None, False

    return {
        "policy_id": policy,
        "representation": representation,
        "logical_step": step,
        "node": exemplar["node"],
        "behaviour": exemplar["behaviour"],
        "state_question": question["label"],
        "question_key": key,
        "question": question["question"],
        "evidence_scope": scope,
        "evidence_scope_label": SCOPE_LABEL[scope],
        "applicable": applicable,
        "V": v,
        "executions_evaluated_N": evaluated,
        "executions_established_N": established,
        "established_share": (established / evaluated) if evaluated else None,
        "partial": partial,
        "decision_basis": question["basis"],
        "evidence_source": evidence,
        "note": note,
    }


def _decide(key: str, scope: str, row: dict[str, Any], step: int, n: int,
            program: list[dict[str, Any]],
            journeys: dict[tuple[str, str], set[str]],
            chains: dict[tuple[str, str], set[int]],
            working_estimator: str | None) -> tuple[bool, str]:
    """Decide one V, and say what decided it."""
    local_side = ("after" if row["observed_transformation"] == "ENCAPSULATION"
                  else "before")
    local = _visible(row, local_side)
    seen = (local if scope == "packet_local"
            else journeys.get((row["run_id"], row["packet_id"]), local) | local)
    where = ("the frame entering %s (%s#frame=%s)"
             % (row["node"], row["capture_file_before"], row["frame_number_before"]))
    everywhere = ("the %d correlated observations of packet %s across the capture "
                  "scope" % (len(seen), row["packet_id"]))
    scope_text = where if scope == "packet_local" else everywhere

    if key == "current_instruction":
        # Positional, not membership: the instruction is identified only if the
        # ACTIVE segment is the one this instruction encodes. A value that
        # merely appears somewhere in the frame is not evidence of which
        # instruction is running.
        want = _element_strings(program, step)
        if row["representation"] == "classic":
            ok = bool(want) and _canon(row["active_sid"] or "") == want[0]
            return ok, (f"the outer Destination Address in {where} IS the SID of "
                        f"this instruction ({want[0]})" if ok else
                        f"the Destination Address in {where} is "
                        f"{row['active_sid']}, not {want[0] if want else '?'}")
        leading = _leading_slots(row, local_side, len(want))
        ok = bool(want) and leading == want
        return ok, (f"the leading {len(want)} micro-SID slot(s) of the carrier in "
                    f"{where} are {leading}, which is this instruction" if ok else
                    f"the carrier in {where} leads with {leading}, not {want}")

    if key == "active_segment":
        ok = row["active_sid"] is not None
        return ok, (f"outer IPv6 Destination Address = {row['active_sid']} in {where}"
                    if ok else f"no Destination Address recorded in {where}")

    if key == "previous_instruction":
        want = set(_element_strings(program, step - 1))
        ok = bool(want) and want <= seen
        return ok, (f"{sorted(want)} is present in {scope_text}" if ok else
                    f"{sorted(want)} is absent from {scope_text}: the executed "
                    f"micro-SIDs are shifted out of the carrier and no field "
                    f"retains them")

    if key == "next_instruction":
        want = set(_element_strings(program, step + 1))
        ok = bool(want) and want <= seen
        return ok, (f"{sorted(want)} is present in {scope_text}" if ok else
                    f"{sorted(want)} is absent from {scope_text}")

    if key == "remaining_program":
        want: set[str] = set()
        for index in range(step + 1, n + 1):
            want.update(_element_strings(program, index))
        ok = bool(want) and want <= seen
        missing = sorted(want - seen)
        return ok, (f"all {n - step} not-yet-executed instruction(s) are present "
                    f"in {scope_text}" if ok else
                    f"{missing} absent from {scope_text}")

    if key == "execution_position":
        if scope == "packet_local":
            ok = working_estimator is not None
            return ok, (f"'{working_estimator}' is read from {where} and reproduces "
                        f"the number of executed instructions at every execution of "
                        f"every policy under this representation" if ok else
                        "no field of the frame reproduces the number of executed "
                        "instructions across all three programs; the search over "
                        "every candidate estimator is in 05_Observability")
        # Measured, not assumed: the distributed evidence gives the position
        # only if the journey actually contains an observation of every earlier
        # step, headend encapsulation included. A gap in the capture scope would
        # leave the count unestablished, and this checks for one.
        observed = chains.get((row["run_id"], row["packet_id"]), set())
        need = set(range(0, step))
        ok = need <= observed
        missing = sorted(need - observed)
        return ok, (f"every earlier step {sorted(need)} was observed in this "
                    f"probe's journey, so the executed prefix is counted from "
                    f"the observations themselves" if ok else
                    f"step(s) {missing} of this probe's journey were not "
                    f"observed, so the executed count cannot be established")

    if key == "behaviour_transition":
        if scope == "packet_local":
            return False, ("one frame is a state, not a transition: a "
                           "transformation needs the packet before AND after the "
                           "node, which one observation point cannot give "
                           "(identical for both representations)")
        ok = (row["capture_file_before"] is not None
              and row["capture_file_after"] is not None)
        return ok, (f"the node is bracketed between two of its own observations: "
                    f"{row['capture_file_before']}#frame={row['frame_number_before']} "
                    f"-> {row['capture_file_after']}#frame={row['frame_number_after']}"
                    if ok else "the node was not bracketed by two observations")

    if key == "execution_node":
        want = _element_strings(program, step)
        if row["representation"] == "classic":
            ok = bool(want) and _canon(row["active_sid"] or "") == want[0]
            return ok, (f"the active segment in {where} is {want[0]}, whose "
                        f"locator identifies {row['node']} (A1)" if ok else
                        f"the active segment in {where} does not identify a node")
        leading = _leading_slots(row, local_side, 1)
        ok = bool(want) and leading == want[:1]
        return ok, (f"the leading micro-SID of the carrier in {where} is "
                    f"{leading[0] if leading else None}, which is {row['node']} (A1)"
                    if ok else f"the carrier in {where} does not lead with this "
                               f"node's identifier")

    if key == "forwarding_transition":
        if scope == "packet_local":
            return False, ("one frame is seen on one interface: which link the "
                           "packet ARRIVED on and which it LEFT on cannot both be "
                           "established from a single observation (identical for "
                           "both representations)")
        ok = row["ingress_interface"] is not None and row["egress_interface"] is not None
        return ok, (f"arrived on {row['node']} {row['ingress_interface']}, departed "
                    f"on {row['node']} {row['egress_interface']}" if ok else
                    "one of the two interfaces was not observed")

    raise KeyError(key)


def observed_step_chains(rows: list[dict[str, Any]]) -> dict[tuple[str, str], set[int]]:
    """``(run_id, packet_id) -> the logical steps actually observed executing``.

    The distributed scope can only count a packet's progress through steps it
    saw. This makes that a measurement rather than an assumption.
    """
    chains: dict[tuple[str, str], set[int]] = collections.defaultdict(set)
    for row in rows:
        chains[(row["run_id"], row["packet_id"])].add(row["logical_step"])
    return chains


def journey_evidence(runs: list[Run],
                     rows: list[dict[str, Any]]) -> dict[tuple[str, str], set[str]]:
    """Every wire value seen anywhere in each probe's correlated journey.

    Built from the execution events themselves — the same records the master
    dataset is built from — so the distributed scope is exactly "everything the
    capture scope saw of this packet", with no second read of the captures.
    """
    journeys: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    by_run: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for row in rows:
        by_run[row["run_id"]].append(row)

    from srv6obs.experiments.exp3.dataset import with_extra_state  # noqa: PLC0415
    for run in runs:
        probes = {}
        from srv6obs.final import corpus  # noqa: PLC0415
        index = corpus.probe_index(run)
        for key, value in index.items():
            probes[key] = value.get("probe_packet_id")
        for event in with_extra_state([run]):
            if event["traffic_direction"] != _direction.FORWARD:
                continue
            packet = probes.get(event["packet_correlation_id"])
            if packet is None:
                continue
            surrogate = {
                "representation": event["representation"],
                "da_before": event["before_transport_da"],
                "da_after": event["after_transport_da"],
                "carrier_before": _text(event["before_usid_carrier"]),
                "carrier_after": _text(event["after_usid_carrier"]),
                "segment_list_before": event.get("before_segment_list"),
                "segment_list_after": event.get("after_segment_list"),
                # journey_evidence passes the raw lists; _entries accepts both
            }
            for side in ("before", "after"):
                journeys[(event["run_id"], packet)] |= _visible(surrogate, side)
    return journeys


def _text(carrier: Any) -> str | None:
    if carrier is None:
        return None
    if isinstance(carrier, (list, tuple)):
        return ":".join(str(slot) for slot in carrier)
    return str(carrier)


# ---------------------------------------------------------------------------
# Coverage
# ---------------------------------------------------------------------------

def coverage(matrix: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """C(r, s) per policy and overall, with the denominator on every row."""
    out = []
    keys = [(policy, representation)
            for policy in POLICIES for representation in REPRESENTATIONS]
    keys.append(("all", "classic"))
    keys.append(("all", "usid"))

    for policy, representation in keys:
        selected = [row for row in matrix
                    if row["representation"] == representation
                    and (policy == "all" or row["policy_id"] == policy)]
        per_scope = {}
        for scope in SCOPES:
            scoped = [row for row in selected if row["evidence_scope"] == scope]
            applicable = [row for row in scoped if row["applicable"]]
            established = sum(1 for row in applicable if row["V"] == 1)
            per_scope[scope] = {
                "applicable": len(applicable),
                "not_applicable": len(scoped) - len(applicable),
                "established": established,
                "coverage": (established / len(applicable) * 100.0
                             if applicable else None),
            }
        local, dist = per_scope["packet_local"], per_scope["distributed"]
        instructions = len({row["logical_step"] for row in selected})
        out.append({
            "policy_id": policy,
            "representation": representation,
            "logical_instructions_N": instructions,
            "state_questions_N": len(QUESTIONS),
            "instruction_question_pairs_N": local["applicable"] + local["not_applicable"],
            "not_applicable_pairs_N": local["not_applicable"],
            "applicable_pairs_N": local["applicable"],
            "packet_local_established_N": local["established"],
            "packet_local_coverage_percent": local["coverage"],
            "distributed_established_N": dist["established"],
            "distributed_coverage_percent": dist["coverage"],
            "delta_instrumentation_percent":
                (dist["coverage"] - local["coverage"])
                if (dist["coverage"] is not None and local["coverage"] is not None)
                else None,
            "additional_states_from_distributed_evidence_N":
                dist["established"] - local["established"],
        })
    return out


def by_question(matrix: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per question and representation: where the two arms actually differ."""
    out = []
    for question in QUESTIONS:
        for representation in REPRESENTATIONS:
            row: dict[str, Any] = {
                "state_question": question["label"],
                "question": question["question"],
                "representation": representation,
                "decision_basis": question["basis"],
            }
            for scope in SCOPES:
                selected = [r for r in matrix
                            if r["question_key"] == question["key"]
                            and r["representation"] == representation
                            and r["evidence_scope"] == scope]
                applicable = [r for r in selected if r["applicable"]]
                established = [r for r in applicable if r["V"] == 1]
                row[f"{scope}_applicable_N"] = len(applicable)
                row[f"{scope}_established_N"] = len(established)
                row[f"{scope}_coverage_percent"] = (
                    len(established) / len(applicable) * 100.0 if applicable else None)
                if scope == "packet_local":
                    row["packet_local_evidence"] = _first_reason(applicable, bool(established))
                else:
                    row["distributed_evidence"] = _first_reason(applicable, bool(established))
            out.append(row)
    return out


def _first_reason(rows: list[dict[str, Any]], established: bool) -> str | None:
    for row in rows:
        if (row["V"] == 1) == established:
            return row["evidence_source"]
    return rows[0]["evidence_source"] if rows else None
