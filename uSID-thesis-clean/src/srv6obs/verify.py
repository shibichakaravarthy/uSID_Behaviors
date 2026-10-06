"""Stage 14: expected-vs-observed execution verification.

This module answers one question, and only that question:

    Does the execution observed from packet-capture evidence correspond to the
    execution expected from the configured SRv6/uSID program?

It consumes two traces that were produced INDEPENDENTLY of one another and it
produces neither:

``T_exp`` — ``<run>/expected/expected_execution.json``
    written by :mod:`srv6obs.expect` from the declared program, the behaviour
    catalogue's transition rules T_b and the representation geometry. That
    module never opens ``raw/`` or ``derived/``.

``T_obs`` — ``<run>/derived/execution_events.jsonl``
    written by :mod:`srv6obs.events` from correlated packet captures. That
    module reads the declared program only to attach a ``declared_behaviour``
    *label*; no predicted value is ever copied into an observed field.

Nothing here writes back into either. No expected value is derived from a
capture, and no observed value is derived from the configuration. The only
transformations applied to either side are:

* **address canonicalisation** — ``fcbb:2000:0004:0005:0:0:0:0`` and
  ``fcbb:2000:4:5::`` are the same 128-bit value written two ways, and
  comparing their text would report a difference that does not exist;
* **carrier decomposition** — the expected uSID carrier is read out of the
  expected destination address with exactly the formula
  :mod:`srv6obs.core.packet_state` applies to the observed one, so the two
  sides are commensurable. The input is still the expected address.

Both are representation-preserving rewrites of a value that was already there.

Four outcomes, and the distinction between the last three is the point of the
module:

``MATCH``             the expected and observed values agree.
``MISMATCH``          both values exist and they disagree. A real contradiction.
``NOT_ESTABLISHED``   evidence exists at this step but cannot decide this field.
                      Behaviour attribution is the standing example: a packet
                      capture shows a destination rewrite and a Segments Left
                      decrement, which is what End and End.X BOTH produce, so
                      the capture cannot establish which mechanism ran.
``MISSING_EVIDENCE``  no observation was correlated to this step at all.
``NOT_APPLICABLE``    the expected model makes no prediction here (the field is
                      ``unconstrained`` or ``not_applicable``), or the field
                      does not exist in this representation.

A missing observation is NEVER reported as a mismatch, and a field the expected
model declines to predict is never reported as agreement.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
from typing import Any, Iterable, Sequence

import yaml

from srv6obs.core import direction as _direction
# BEHAVIOUR_EXPECTS is the one table saying what each behaviour must present
# as to a capture either side of the node. It is defined in core.evidence and
# imported, never restated here: a second copy is a second interpretation.
from srv6obs.core.evidence import (BEHAVIOUR_EXPECTS, CARRIER_ADVANCE,
                                   DECAPSULATION, ENCAPSULATION,
                                   SEGMENT_ADVANCE)

SCHEMA = "verification-record-v1"

# --- comparison outcomes ---------------------------------------------------
MATCH = "MATCH"
MISMATCH = "MISMATCH"
NOT_ESTABLISHED = "NOT_ESTABLISHED"
MISSING_EVIDENCE = "MISSING_EVIDENCE"
NOT_APPLICABLE = "NOT_APPLICABLE"

OUTCOMES = (MATCH, MISMATCH, NOT_ESTABLISHED, MISSING_EVIDENCE, NOT_APPLICABLE)

#: Transitions that show an SRv6 instruction was externally visible at a node.
#: Read from ``observed_transition``, which :mod:`srv6obs.core.evidence`
#: assigns from the before/after packet state alone and never from the program.
#: A ``PLAIN_FORWARD`` or ``NO_OBSERVED_CHANGE`` at a node is a forwarding
#: observation, not an execution step, and is excluded from the observed
#: execution trace for that reason — see the P02/P03 hairpins, where a node is
#: crossed once in transit and once with its own SID active.
EXECUTION_TRANSITIONS = frozenset(
    {ENCAPSULATION, DECAPSULATION, SEGMENT_ADVANCE, CARRIER_ADVANCE})

#: The expected-model statuses that carry no prediction.
NO_PREDICTION_STATUSES = frozenset({"unconstrained", "not_applicable"})


# ---------------------------------------------------------------------------
# Value normalisation — formatting only
# ---------------------------------------------------------------------------

def canonical_address(value: Any) -> Any:
    """The canonical text of an IPv6 address, or *value* unchanged.

    ``fcbb:2000:0004:0005:0:0:0:0`` (how the SID allocation writes it) and
    ``fcbb:2000:4:5::`` (how a capture prints it) are one address. Comparing
    the strings would manufacture a mismatch out of a formatting convention.
    """
    if not isinstance(value, str):
        return value
    try:
        return str(ipaddress.IPv6Address(value))
    except ValueError:
        return value


def canonical_addresses(values: Any) -> Any:
    if isinstance(values, (list, tuple)):
        return [canonical_address(v) for v in values]
    return values


def carrier_groups(address: Any, lblen: int) -> list[str] | None:
    """The uSID carrier a destination address carries, as 16-bit groups.

    ``lblen`` is the locator-block length the expected model declares (32 in
    this laboratory). The groups after it are the carrier. This is the same
    decomposition :mod:`srv6obs.core.packet_state` performs on an observed
    address; applying it to the expected address is what makes the two
    comparable, and the input remains the expected value.
    """
    if not isinstance(address, str) or not isinstance(lblen, int) or lblen % 16:
        return None
    try:
        packed = ipaddress.IPv6Address(address).packed
    except ValueError:
        return None
    start = lblen // 16
    return [f"{packed[i * 2] << 8 | packed[i * 2 + 1]:04x}" for i in range(start, 8)]


def active_groups(groups: Sequence[str] | None) -> list[str] | None:
    """The carrier's still-pending micro-SIDs: the groups before the zero pad."""
    if groups is None:
        return None
    pending = list(groups)
    while pending and pending[-1] == "0000":
        pending.pop()
    return pending


def microsid_position(groups: Sequence[str] | None) -> int | None:
    """How far into its carrier the packet has advanced.

    ``len(carrier) - len(pending)``, the definition
    :mod:`srv6obs.core.packet_state` uses for the observed side.
    """
    pending = active_groups(groups)
    if groups is None or pending is None:
        return None
    return len(groups) - len(pending)


# ---------------------------------------------------------------------------
# Reading the two independent traces
# ---------------------------------------------------------------------------

def load_expected_trace(run_dir: Path) -> dict[str, Any]:
    """T_exp, as :mod:`srv6obs.expect` wrote it before any packet was captured."""
    path = Path(run_dir) / "expected" / "expected_execution.json"
    if not path.is_file():
        raise FileNotFoundError(f"no expected trace at {path}")
    return json.loads(path.read_text())


def load_observed_events(run_dir: Path) -> list[dict[str, Any]]:
    """T_obs, as :mod:`srv6obs.events` reconstructed it from the captures."""
    path = Path(run_dir) / "derived" / "execution_events.jsonl"
    if not path.is_file():
        raise FileNotFoundError(f"no observed execution events at {path}")
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def load_frame_timestamps(run_dir: Path) -> dict[tuple[str, int], str]:
    """``(capture file, frame number) -> capture timestamp``, for provenance.

    The execution event carries the capture file, frame number and frame hash
    of both its endpoints but not their timestamps; the observation records do.
    Joining them keeps every reported observed value traceable to a timestamped
    frame in a named pcap.
    """
    path = Path(run_dir) / "derived" / "observations.jsonl"
    if not path.is_file():
        return {}
    index: dict[tuple[str, int], str] = {}
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        ref = record.get("evidence_ref") or {}
        capture, frame = ref.get("capture_file"), ref.get("frame_number")
        if capture is not None and frame is not None:
            index[(capture, frame)] = record.get("capture_timestamp")
    return index


def load_installed(run_dir: Path) -> dict[str, dict[str, Any]]:
    """The behaviour actually applied to each node, keyed by node.

    Declared, installed and observed are three separate things and this is the
    middle one: what the deployment put into the kernel, with the route it
    read back. It is used as a LABEL beside the declared behaviour, never as
    evidence that the instruction executed.
    """
    path = Path(run_dir) / "deployment_manifest.json"
    if not path.is_file():
        return {}
    manifest = json.loads(path.read_text())
    installed: dict[str, dict[str, Any]] = {}
    for entry in manifest.get("entries", []):
        installed[entry["node"]] = {
            "installed_behaviour": entry.get("kernel_action"),
            "installed_catalogue_entry": entry.get("catalogue_entry"),
            "installed_flavour": entry.get("flavour"),
            "installation_status": entry.get("installation_status"),
            "verification_status": entry.get("verification_status"),
            "installed_sid": canonical_address(entry.get("sid")),
            "actual_routes": entry.get("actual_routes"),
        }
    return installed


def load_run_document(run_dir: Path) -> dict[str, Any]:
    path = Path(run_dir) / "run.yaml"
    return yaml.safe_load(path.read_text()) if path.is_file() else {}


# ---------------------------------------------------------------------------
# Alignment — which observed step, if any, corresponds to which expected step
# ---------------------------------------------------------------------------

def align_by_node(expected_nodes: Sequence[str],
                  observed_nodes: Sequence[str]) -> list[tuple[int | None, int | None]]:
    """Order-preserving alignment of two node sequences.

    A longest-common-subsequence alignment on node identity alone. It never
    consults a field value, so the observed step paired with an expected step
    is not chosen for how well its values fit — only for where it sits in the
    journey. Choosing on fit would let a mismatch hide by picking a different
    partner.

    Returns ``(expected_index, observed_index)`` pairs. ``None`` on either side
    is a gap: an expected step with no observed counterpart (missing evidence),
    or an observed execution step the program did not predict.
    """
    n, m = len(expected_nodes), len(observed_nodes)
    table = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        for j in range(m - 1, -1, -1):
            if expected_nodes[i] == observed_nodes[j]:
                table[i][j] = table[i + 1][j + 1] + 1
            else:
                table[i][j] = max(table[i + 1][j], table[i][j + 1])

    pairs: list[tuple[int | None, int | None]] = []
    i = j = 0
    while i < n and j < m:
        if expected_nodes[i] == observed_nodes[j]:
            pairs.append((i, j))
            i, j = i + 1, j + 1
        elif table[i + 1][j] >= table[i][j + 1]:
            pairs.append((i, None))
            i += 1
        else:
            pairs.append((None, j))
            j += 1
    pairs.extend((k, None) for k in range(i, n))
    pairs.extend((None, k) for k in range(j, m))
    return pairs


def observed_execution_trace(events: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """The forward-direction events that show an SRv6 instruction executing.

    Filtered on ``observed_transition``, which is assigned from packet state
    alone. A node the packet merely transited contributes a real forwarding
    observation but not an execution step, and pairing one against an expected
    instruction would assert an execution the evidence does not show.
    """
    return [e for e in events
            if e.get("traffic_direction") == _direction.FORWARD
            and e.get("observed_transition") in EXECUTION_TRANSITIONS]


def group_by_packet(events: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """One observed journey per correlated packet, in observation order."""
    journeys: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        journeys.setdefault(event.get("packet_correlation_id"), []).append(event)
    return journeys


# ---------------------------------------------------------------------------
# Field-level comparison
# ---------------------------------------------------------------------------

def _result(field: str, expected: Any, observed: Any, outcome: str,
            note: str | None = None, layer: str | None = None) -> dict[str, Any]:
    return {"field": field, "expected_value": expected, "observed_value": observed,
            "outcome": outcome, "note": note, "layer": layer}


def _compare_value(field: str, expected_component: dict[str, Any] | None,
                   observed: Any, *, expected_key: str = "value",
                   normalise=lambda v: v, layer: str | None = None,
                   no_prediction_note: str | None = None) -> dict[str, Any]:
    """One expected component against one observed value.

    ``expected_component`` is an Eq. 4.7 component as :mod:`srv6obs.expect`
    publishes it: a dict carrying ``status`` and, where the model commits to a
    value, that value. A component whose status is ``unconstrained`` or
    ``not_applicable`` is a refusal to predict, and is reported as such rather
    than compared against whatever happened to be observed.
    """
    component = expected_component or {}
    status = component.get("status")
    if status in NO_PREDICTION_STATUSES:
        return _result(field, None, normalise(observed), NOT_APPLICABLE,
                       no_prediction_note or component.get("reason")
                       or f"the expected model makes no prediction for {field}", layer)
    expected = normalise(component.get(expected_key))
    observed = normalise(observed)
    if observed is None:
        return _result(field, expected, None, MISSING_EVIDENCE,
                       "no observed value for this field at this step", layer)
    if expected is None:
        return _result(field, None, observed, NOT_APPLICABLE,
                       f"the expected model carries no {expected_key} for {field}", layer)
    return _result(field, expected, observed,
                   MATCH if expected == observed else MISMATCH, None, layer)


def _rule_outcome(rule: str | None, before: Any, after: Any,
                  field: str, layer: str, comparable: bool,
                  note: str | None = None) -> dict[str, Any]:
    """A directional transition rule (T_b) against an observed before/after pair.

    ``GROWS``/``SHRINKS``/``UNCHANGED``/``DECREMENT`` are claims about the
    DIRECTION of a change, so they are checked against the direction the two
    observed values show — not against a recomputed value.
    """
    expected = f"{rule}" if rule else None
    observed = f"{before} -> {after}"
    if rule is None or rule == "UNCONSTRAINED":
        return _result(field, None, observed, NOT_APPLICABLE,
                       note or "T_b leaves this field unconstrained for this behaviour", layer)
    if before is None or after is None:
        return _result(field, expected, observed, MISSING_EVIDENCE,
                       "one side of the transition carries no observed value", layer)
    if rule == "DECREMENT":
        if not comparable:
            return _result(
                field, expected, observed, NOT_APPLICABLE,
                "the two observations are of different IPv6 headers (a packet-layer "
                "transition), so their difference is not a decrement", layer)
        ok = after == before - 1
    elif rule == "UNCHANGED":
        ok = after == before
    elif rule == "GROWS":
        ok = after > before
    elif rule == "SHRINKS":
        ok = after < before
    else:
        return _result(field, expected, observed, NOT_ESTABLISHED,
                       f"no comparison is defined for transition rule {rule!r}", layer)
    return _result(field, expected, observed, MATCH if ok else MISMATCH, note, layer)


def _state_value(state: dict[str, Any], *path: str) -> Any:
    node: Any = state or {}
    for part in path:
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node


def expected_rule(expected_state: dict[str, Any], field: str) -> str | None:
    """The directional rule T_exp published for one field of one state.

    :mod:`srv6obs.expect` records the applicable T_b rule on the state itself
    (``{"status": "predicted", "rule": "DECREMENT"}``). Reading it back from
    there — rather than looking the behaviour up in the catalogue a second
    time — keeps one interpretation of T_b in the pipeline. A second lookup
    could silently diverge from the trace that was actually written.
    """
    component = expected_state.get(field) or {}
    if component.get("status") != "predicted":
        return None
    return component.get("rule")


def compare_step(expected_state: dict[str, Any], event: dict[str, Any] | None,
                 representation: str, *,
                 installed: dict[str, Any] | None = None,
                 order_agrees: bool = True,
                 missing_reason: str | None = None,
                 encapsulation_assumptions: dict[str, Any] | None = None,
                 ) -> list[dict[str, Any]]:
    """Field-level comparison of one expected execution step against one
    observed execution event.

    ``expected_state`` is X_i, the state the model says the packet is in AFTER
    instruction i executes. The observed counterpart is therefore the event's
    ``state_after``. Where the model predicts a DIRECTION rather than a value
    (Hop Limit, packet length), the event's before/after pair is used.

    Returns one row per field. Every row keeps its own outcome; nothing is
    collapsed into a single verdict.
    """
    usid = representation == "usid"
    behaviour = (expected_state.get("instruction") or {}).get("behaviour")

    if event is None:
        reason = missing_reason or "no observed execution event was correlated to this step"
        # A field that does not exist in this representation is still NOT
        # APPLICABLE when the step was not observed. Reporting the uSID carrier
        # as "missing evidence" in a Classic run would count an absence of
        # evidence for something there was never anything to observe, and would
        # inflate the missing-evidence total by three fields at every
        # unobserved step.
        return [_result(name, None, None,
                        NOT_APPLICABLE if name in _inapplicable_fields(representation)
                        else MISSING_EVIDENCE,
                        _INAPPLICABLE_REASON.get(name) if name in
                        _inapplicable_fields(representation) else reason)
                for name in _field_names(representation)]

    after = event.get("state_after") or {}
    before = event.get("state_before") or {}
    comparable = (before.get("encapsulation_depth") == after.get("encapsulation_depth"))
    results: list[dict[str, Any]] = []

    # 1 — node. The alignment established it; this row records that it did.
    results.append(_result("node", expected_state.get("node"), event.get("node"),
                           MATCH if expected_state.get("node") == event.get("node")
                           else MISMATCH))

    # 2 — execution order.
    #
    # What is under test is whether the program's instructions executed in the
    # ORDER the program declares — not whether their absolute indices coincide.
    # When an earlier step leaves no evidence (P02's R1, P03's R7) every later
    # observation shifts down by one. Reporting that shift as an order
    # contradiction would turn one missing observation into five mismatches and
    # bury the real finding. The rank among the steps that WERE correlated is
    # what carries the claim; the absolute positions are kept in the note.
    results.append(_result(
        "execution_order",
        {"expected_step": expected_state.get("step"),
         "rank_among_correlated": order_agrees and expected_state.get("_rank")},
        {"observed_step": event.get("_observed_step"),
         "rank_among_correlated": event.get("_rank")},
        MATCH if order_agrees else MISMATCH,
        (f"expected instruction {expected_state.get('step')} of the program was observed "
         f"as execution step {event.get('_observed_step')} of the journey; relative order "
         "among the correlated steps agrees") if order_agrees else
        "the node executed at a different point in the observed journey than the "
        "program places it; the relative order of the correlated steps disagrees"))

    # 3 — behaviour. Declared, installed and observed stay three separate labels.
    results.append(_compare_behaviour(behaviour, event, installed or {}))

    # 4 — destination address.
    results.append(_compare_value(
        "ipv6_destination", expected_state.get("ipv6_destination"),
        _state_value(after, "transport", "destination_address"),
        normalise=canonical_address, layer="transport"))

    # 5 — Segments Left.
    results.append(_compare_value(
        "segments_left", expected_state.get("segments_left"),
        _state_value(after, "srh", "segments_left"), layer="srh"))

    # 6 — active SID / active micro-SID, read from an independent field.
    results.append(_compare_active_instruction(expected_state, after, representation))

    # 7-9 — uSID carrier state and progression.
    results.extend(_compare_carrier(expected_state, before, after, representation))

    # 10 — SRH presence.
    expected_srh = expected_state.get("srh") or {}
    results.append(_compare_value(
        "srh_present", expected_srh, _state_value(after, "srh", "present"),
        expected_key="present", layer="srh"))

    # 11 — the SRH's own segment list. Classic and uSID keep different things
    # in it, so the expected side is read from the field the representation
    # actually populates.
    results.append(_compare_segment_list(expected_srh, after, usid,
                                         encapsulation_assumptions or {}))

    # 12 — packet structure: does the packet grow, shrink or stay?
    results.append(_rule_outcome(
        expected_rule(expected_state, "packet_length"),
        _state_value(before, "transport", "packet_length"),
        _state_value(after, "transport", "packet_length"),
        "packet_length_transition", "transport", comparable,
        None if comparable else
        "the transformation crosses an encapsulation boundary; the direction of the "
        "change is the claim under test, not a numeric delta between two headers"))

    # 13 — outer Hop Limit, with the layer boundary made explicit.
    results.append(_rule_outcome(
        expected_rule(expected_state, "hop_limit"),
        _state_value(before, "transport", "hop_limit"),
        _state_value(after, "transport", "hop_limit"),
        "hop_limit_transition_outer", "transport", comparable))

    # 14 — inner Hop Limit, recorded as an observation, not as a test.
    #
    # T_b constrains the header the SR domain forwards on. It says nothing
    # about the encapsulated packet's own Hop Limit, so there is no expected
    # value here and asserting one would be inventing a prediction the model
    # never made. The row exists because the outer/inner distinction has to be
    # visible: at a decapsulating node the outer reading and the inner reading
    # are DIFFERENT headers, and it is that boundary — not a rise in any one
    # header — that a naive outer-only series misreports.
    inner_before = _state_value(before, "payload", "hop_limit")
    inner_after = _state_value(after, "payload", "hop_limit")
    results.append(_result(
        "hop_limit_inner", None, f"{inner_before} -> {inner_after}",
        MISSING_EVIDENCE if inner_before is None or inner_after is None
        else NOT_APPLICABLE,
        "the expected model constrains the transport header only; the innermost "
        "IPv6 header is recorded here as an observation so the outer/inner "
        "boundary is explicit, and it is never merged into the outer series",
        "payload"))

    # 15 — packet transformation class.
    results.append(_compare_transformation(behaviour, event, representation))

    return results


def _field_names(representation: str) -> list[str]:
    """Every field this module compares, in report order."""
    return ["node", "execution_order", "behaviour", "ipv6_destination",
            "segments_left", "active_instruction", "usid_carrier_state",
            "usid_active_microsid", "usid_microsid_position", "srh_present",
            "srh_segment_list", "packet_length_transition",
            "hop_limit_transition_outer", "hop_limit_inner",
            "packet_transformation"]


#: Fields that belong to one representation and not the other. The reasons are
#: the same ones the per-field comparators give when a step IS observed, so an
#: observed and an unobserved step describe an inapplicable field identically.
_USID_ONLY = ("usid_carrier_state", "usid_active_microsid", "usid_microsid_position")
_CLASSIC_ONLY = ("active_instruction",)
_INAPPLICABLE_REASON = {
    "usid_carrier_state": ("Classic SRv6 carries one SID per 128-bit segment; there is "
                           "no carrier to compare"),
    "usid_active_microsid": ("Classic SRv6 carries one SID per 128-bit segment; there is "
                             "no carrier to compare"),
    "usid_microsid_position": ("Classic SRv6 carries one SID per 128-bit segment; there "
                               "is no carrier to compare"),
    "active_instruction": ("under NEXT-CSID the SRH carries queued carriers, not the "
                           "active instruction; the active instruction is compared as "
                           "usid_active_microsid"),
    "hop_limit_inner": ("the expected model constrains the transport header only; the "
                        "inner header is recorded as an observation, not tested"),
}


def _inapplicable_fields(representation: str) -> tuple[str, ...]:
    if representation == "usid":
        return _CLASSIC_ONLY + ("hop_limit_inner",)
    return _USID_ONLY + ("hop_limit_inner",)


def _compare_behaviour(declared: str | None, event: dict[str, Any],
                       installed: dict[str, Any]) -> dict[str, Any]:
    """Declared behaviour against what the capture can establish about it.

    A passive capture either side of a node shows a destination rewrite and a
    Segments Left decrement. End and End.X both produce exactly that; so does
    End.T. The capture therefore cannot establish WHICH mechanism ran, and this
    row says ``NOT_ESTABLISHED`` rather than claiming agreement it has not
    earned. It becomes a ``MISMATCH`` only where the evidence positively
    contradicts the declaration — the packet matched a local SID installed as a
    different behaviour, or the observed transformation class is one the
    declared behaviour cannot produce.

    The installed behaviour is carried alongside as a third, separate label. It
    is what the deployment put in the kernel, which is not what executed.
    """
    observed_transition = event.get("observed_transition")
    grade = event.get("evidence_status")
    installed_behaviour = installed.get("installed_behaviour")
    installed_entry = installed.get("installed_catalogue_entry")
    observed = {
        "observed_transition": observed_transition,
        "evidence_status": grade,
        "installed_behaviour": installed_behaviour,
        "installed_catalogue_entry": installed_entry,
    }
    if declared is None:
        return _result("behaviour", None, observed, NOT_APPLICABLE,
                       "the program addresses no instruction to this step")
    if grade == "CONTRADICTED":
        return _result("behaviour", declared, observed, MISMATCH,
                       event.get("evidence_reason"))
    note = ("packet evidence establishes the observed transformation class, not the "
            "mechanism that produced it; several behaviours present identically to a "
            "passive capture")
    if installed_behaviour and installed_behaviour != declared:
        note += (f". Declared {declared!r}, installed {installed_behaviour!r} "
                 f"(catalogue entry {installed_entry!r}) — the difference is preserved")
    return _result("behaviour", declared, observed, NOT_ESTABLISHED, note)


def _compare_active_instruction(expected_state: dict[str, Any],
                                after: dict[str, Any],
                                representation: str) -> dict[str, Any]:
    """The active instruction, read from a source independent of the destination.

    *Classic* — RFC 8754 puts the active segment in the destination address AND
    at ``segment_list[Segments Left]`` in the SRH. Reading the second and
    comparing it with the expected destination is a genuinely separate check.

    *uSID* — the SRH carries the carriers still queued, not the active
    instruction, so ``segment_list[SL]`` is meaningless here and is not read.
    Under NEXT-CSID the active instruction is the leading micro-SID of the
    destination's carrier, which ``usid_active_microsid`` compares.
    """
    if representation != "classic":
        return _result(
            "active_instruction", None, None, NOT_APPLICABLE,
            "under NEXT-CSID the SRH carries queued carriers, not the active "
            "instruction; segment_list[SL] is not the active SID and is not read. "
            "The active instruction is compared as usid_active_microsid", "srh")
    component = expected_state.get("ipv6_destination") or {}
    if component.get("status") in NO_PREDICTION_STATUSES:
        return _result("active_instruction", None, None, NOT_APPLICABLE,
                       component.get("reason") or "no active segment is predicted here", "srh")
    expected = canonical_address(component.get("value"))
    segments = _state_value(after, "srh", "segment_list")
    segments_left = _state_value(after, "srh", "segments_left")
    if segments is None or segments_left is None:
        return _result("active_instruction", expected, None, MISSING_EVIDENCE,
                       "the observation carries no SRH segment list or Segments Left", "srh")
    if not 0 <= segments_left < len(segments):
        return _result(
            "active_instruction", expected, {"segment_list": canonical_addresses(segments),
                                             "segments_left": segments_left},
            NOT_ESTABLISHED,
            f"Segments Left {segments_left} does not index the observed "
            f"{len(segments)}-entry segment list, so no active segment can be read "
            "from the SRH", "srh")
    observed = canonical_address(segments[segments_left])
    return _result("active_instruction", expected, observed,
                   MATCH if expected == observed else MISMATCH,
                   "read from SRH segment_list[Segments Left], independently of the "
                   "destination address", "srh")


def _compare_carrier(expected_state: dict[str, Any], before: dict[str, Any],
                     after: dict[str, Any], representation: str) -> list[dict[str, Any]]:
    """uSID carrier state, active micro-SID and progression.

    Under NEXT-CSID one 128-bit destination carries several instructions, so
    logical execution progression and Segments Left progression are NOT
    one-to-one: several micro-instructions execute while Segments Left never
    moves. These three rows are what makes that visible, and they exist only
    for the compressed representation.
    """
    if representation != "usid":
        note = ("Classic SRv6 carries one SID per 128-bit segment; there is no "
                "carrier to compare")
        return [_result(name, None, None, NOT_APPLICABLE, note, "usid")
                for name in ("usid_carrier_state", "usid_active_microsid",
                             "usid_microsid_position")]

    component = expected_state.get("carrier_state") or {}
    destination = expected_state.get("ipv6_destination") or {}
    if (component.get("status") in NO_PREDICTION_STATUSES
            or destination.get("status") in NO_PREDICTION_STATUSES):
        note = (component.get("reason") or destination.get("reason")
                or "the expected model predicts no carrier state at this step")
        return [_result(name, None, _observed_carrier(after, name), NOT_APPLICABLE, note, "usid")
                for name in ("usid_carrier_state", "usid_active_microsid",
                             "usid_microsid_position")]

    lblen = (component.get("value") or {}).get("lblen", 32)
    expected_groups = carrier_groups(destination.get("value"), lblen)
    expected_pending = active_groups(expected_groups)
    results = [
        _compare_raw("usid_carrier_state", expected_groups,
                     _state_value(after, "usid", "carrier")),
        _compare_raw("usid_active_microsid",
                     expected_pending[0] if expected_pending else None,
                     _state_value(after, "usid", "active_microsid")),
        _compare_raw("usid_microsid_position", microsid_position(expected_groups),
                     _state_value(after, "usid", "microsid_position")),
    ]
    return results


def _observed_carrier(after: dict[str, Any], name: str) -> Any:
    return {"usid_carrier_state": _state_value(after, "usid", "carrier"),
            "usid_active_microsid": _state_value(after, "usid", "active_microsid"),
            "usid_microsid_position": _state_value(after, "usid", "microsid_position"),
            }.get(name)


def _compare_raw(field: str, expected: Any, observed: Any,
                 layer: str = "usid") -> dict[str, Any]:
    if expected is None:
        return _result(field, None, observed, NOT_APPLICABLE,
                       f"the expected model carries no {field}", layer)
    if observed is None:
        return _result(field, expected, None, MISSING_EVIDENCE,
                       "no observed value for this field at this step", layer)
    return _result(field, expected, observed,
                   MATCH if expected == observed else MISMATCH, None, layer)


def _ordered_subsequence(needle: Sequence[Any], haystack: Sequence[Any]) -> bool:
    iterator = iter(haystack)
    return all(item in iterator for item in needle)


def _compare_segment_list(expected_srh: dict[str, Any], after: dict[str, Any],
                          usid: bool,
                          encapsulation_assumptions: dict[str, Any]) -> dict[str, Any]:
    """The SRH's segment list, against whichever expected field describes it.

    Classic keeps the whole program in the SRH, in RFC 8754 reverse order, so
    ``segment_list_packet_order`` and the captured list are the same quantity
    and compare directly.

    NEXT-CSID does not. The expected model publishes ``carriers_beyond_active``
    — the carriers still QUEUED — which equals the captured segment list only
    under a reduced SRH. The run's own expected trace records whether the
    headend was configured to produce one (``encapsulation_assumptions``), and
    where it says ``reduced_srh: False`` the captured list also retains the
    carrier the packet is currently working through. The two are then not the
    same measurement, and the trace's own note says such residual entries are
    to be "analysed as substrate evidence rather than used to alter the model".
    So the outcome there is NOT_ESTABLISHED, carrying the reason — not MATCH,
    which would claim agreement between two different quantities, and not
    MISMATCH, which would report a substrate encoding choice as a contradiction
    of the program.

    A queued carrier the expected model predicts and the capture does not carry
    at all is a real contradiction and is still reported as MISMATCH.
    """
    observed = canonical_addresses(_state_value(after, "srh", "segment_list"))
    if not expected_srh.get("present"):
        if observed is None:
            return _result("srh_segment_list", None, None, NOT_APPLICABLE,
                           "the expected model predicts no SRH at this step, and none "
                           "was observed", "srh")
        return _result("srh_segment_list", None, observed, MISMATCH,
                       "the expected model predicts no SRH at this step, yet a segment "
                       "list was observed", "srh")
    key = "carriers_beyond_active" if usid else "segment_list_packet_order"
    expected = canonical_addresses(expected_srh.get(key))
    if expected is None:
        return _result("srh_segment_list", None, observed, NOT_APPLICABLE,
                       f"the expected model carries no {key}", "srh")
    if observed is None:
        return _result("srh_segment_list", expected, None, MISSING_EVIDENCE,
                       "no SRH segment list was observed at this step", "srh")
    if expected == observed:
        return _result("srh_segment_list", expected, observed, MATCH,
                       f"expected side read from {key}", "srh")
    reduced = encapsulation_assumptions.get("reduced_srh")
    if usid and reduced is False and _ordered_subsequence(expected, observed):
        return _result(
            "srh_segment_list", expected, observed, NOT_ESTABLISHED,
            (f"every carrier the model queues ({key}) is present in the captured list "
             f"and in order, but the run declares "
             f"headend_encapsulation="
             f"{encapsulation_assumptions.get('headend_encapsulation')!r} with "
             "reduced_srh=False, so the captured SRH also retains the carrier now "
             "active. The captured list and carriers_beyond_active are therefore not "
             "the same quantity and the comparison cannot decide; the residual entry "
             "is substrate evidence, and the expected model is left unchanged"), "srh")
    return _result("srh_segment_list", expected, observed, MISMATCH,
                   f"expected side read from {key}", "srh")


def _compare_transformation(behaviour: str | None, event: dict[str, Any],
                            representation: str) -> dict[str, Any]:
    """The observed transformation class against the class the behaviour must
    produce to be externally visible at all."""
    observed = event.get("observed_transition")
    if behaviour is None:
        return _result("packet_transformation", None, observed, NOT_APPLICABLE,
                       "the program addresses no instruction to this step")
    expected = BEHAVIOUR_EXPECTS.get(behaviour)
    if expected is None:
        return _result("packet_transformation", None, observed, NOT_ESTABLISHED,
                       f"no externally observable signature is defined for {behaviour!r}")
    note = None
    if representation == "usid" and CARRIER_ADVANCE in expected:
        note = ("under NEXT-CSID a micro-instruction advances the carrier inside the "
                "destination address; Segments Left need not move, so CARRIER_ADVANCE "
                "and SEGMENT_ADVANCE are both admissible presentations")
    return _result("packet_transformation", " or ".join(expected), observed,
                   MATCH if observed in expected else MISMATCH, note)


# ---------------------------------------------------------------------------
# Provenance
# ---------------------------------------------------------------------------

def evidence_provenance(event: dict[str, Any],
                        timestamps: dict[tuple[str, int], str]) -> dict[str, Any]:
    """Where the observed side of one comparison came from.

    Both endpoints of the bracket, each as pcap file, frame number, frame hash
    and capture timestamp. Every observed value in the verification output can
    be followed back to these frames.
    """
    refs = event.get("evidence") or []
    endpoints = []
    for ref, point in zip(refs, (event.get("observed_at_before"),
                                 event.get("observed_at_after"))):
        capture, frame = ref.get("capture_file"), ref.get("frame_number")
        endpoints.append({
            "capture_file": capture,
            "frame_number": frame,
            "frame_sha256": ref.get("frame_sha256"),
            "capture_timestamp": timestamps.get((capture, frame)),
            "capture_node": (point or {}).get("node"),
            "capture_interface": (point or {}).get("interface"),
            "observation_direction": (point or {}).get("direction"),
        })
    return {
        "packet_correlation_id": event.get("packet_correlation_id"),
        "event_id": event.get("event_id"),
        "bracket_basis": event.get("bracket_basis"),
        "endpoints": endpoints,
    }


# ---------------------------------------------------------------------------
# The stage
# ---------------------------------------------------------------------------

def verify_run(run_dir: Path) -> dict[str, Any]:
    """Verify one run: T_exp against T_obs, field by field, packet by packet.

    Every correlated packet's observed journey is aligned against the expected
    trace and compared independently, so a step where repetitions disagreed
    shows as disagreement rather than being averaged into a single answer.
    """
    run_dir = Path(run_dir).resolve()
    expected_trace = load_expected_trace(run_dir)
    events = load_observed_events(run_dir)
    timestamps = load_frame_timestamps(run_dir)
    installed = load_installed(run_dir)
    run_document = load_run_document(run_dir)

    representation = expected_trace.get("representation") or run_document.get("representation")
    policy_id = expected_trace.get("program") or run_document.get("policy_id")
    run_id = run_document.get("run_id") or run_dir.name

    # X_0 is the packet before it enters the SR domain: it is not the result of
    # an instruction, so it is not an execution step and is not verified as one.
    expected_steps = [s for s in expected_trace.get("states", []) if s.get("node")]
    expected_nodes = [s["node"] for s in expected_steps]

    encapsulation_assumptions = expected_trace.get("encapsulation_assumptions") or {}
    bracketed = set(run_document.get("bracketed_nodes") or [])
    observation_nodes = set(run_document.get("observation_nodes") or [])

    forward = [e for e in events if e.get("traffic_direction") == _direction.FORWARD]
    journeys = group_by_packet(observed_execution_trace(forward))
    all_forward_by_packet = group_by_packet(forward)

    comparisons: list[dict[str, Any]] = []
    step_records: list[dict[str, Any]] = []
    unexpected: list[dict[str, Any]] = []

    for packet, journey in sorted(journeys.items(), key=lambda kv: str(kv[0])):
        observed_nodes = [e.get("node") for e in journey]
        for index, event in enumerate(journey, start=1):
            event["_observed_step"] = index
        pairs = align_by_node(expected_nodes, observed_nodes)

        # Rank each aligned step among the steps that were correlated at all.
        # This is what the execution_order comparison is asked about: whether
        # the instructions that left evidence did so in the program's order.
        correlated = [(e, o) for e, o in pairs if e is not None and o is not None]
        expected_rank = {e: rank for rank, (e, _) in enumerate(correlated, start=1)}
        observed_rank = {o: rank for rank, (_, o) in enumerate(correlated, start=1)}

        for expected_index, observed_index in pairs:
            if expected_index is None:
                event = journey[observed_index]
                unexpected.append({
                    "policy_id": policy_id, "representation": representation,
                    "run_id": run_id, "packet_correlation_id": packet,
                    "observed_step": observed_index + 1,
                    "node": event.get("node"),
                    "observed_transition": event.get("observed_transition"),
                    "declared_behaviour": event.get("declared_behaviour"),
                    "evidence_status": event.get("evidence_status"),
                    "note": ("an execution-class transition was observed at a node the "
                             "expected trace does not place here; recorded, not discarded"),
                    "provenance": evidence_provenance(event, timestamps),
                })
                continue

            state = expected_steps[expected_index]
            event = journey[observed_index] if observed_index is not None else None
            node = state.get("node")
            if event is None:
                if node not in bracketed:
                    reason = (f"{node} is not a bracketed capture point in this run's "
                              "observation plan, so no transition across it could be "
                              "reconstructed")
                elif node not in observation_nodes:
                    reason = (f"{node} is bracketed only by captures on adjacent links; "
                              "no transition across it was reconstructed for this packet")
                else:
                    reason = (f"{node} carries a capture point, but no execution-class "
                              "transition across it was reconstructed for this packet")
            else:
                reason = None

            order_agrees = event is not None and (
                expected_rank.get(expected_index) == observed_rank.get(observed_index))
            if event is not None:
                event["_rank"] = observed_rank.get(observed_index)
            state = dict(state, _rank=expected_rank.get(expected_index))
            fields = compare_step(
                state, event, representation,
                installed=installed.get(node), order_agrees=order_agrees,
                missing_reason=reason,
                encapsulation_assumptions=encapsulation_assumptions)

            provenance = evidence_provenance(event, timestamps) if event else {
                "packet_correlation_id": packet, "event_id": None,
                "bracket_basis": None, "endpoints": []}

            outcomes = [f["outcome"] for f in fields]
            step_records.append({
                "policy_id": policy_id, "representation": representation,
                "run_id": run_id, "packet_correlation_id": packet,
                "expected_step": state.get("step"),
                "observed_step": event["_observed_step"] if event else None,
                "node": node,
                "declared_behaviour": (state.get("instruction") or {}).get("behaviour"),
                "installed_behaviour": (installed.get(node) or {}).get("installed_behaviour"),
                "installed_catalogue_entry":
                    (installed.get(node) or {}).get("installed_catalogue_entry"),
                "observed_transition": event.get("observed_transition") if event else None,
                "evidence_status": event.get("evidence_status") if event else None,
                "step_correlated": event is not None,
                "missing_reason": reason,
                "field_outcomes": {o: outcomes.count(o) for o in OUTCOMES},
                "provenance": provenance,
            })
            for field in fields:
                comparisons.append({
                    "policy_id": policy_id, "representation": representation,
                    "run_id": run_id, "packet_correlation_id": packet,
                    "expected_step": state.get("step"),
                    "observed_step": event["_observed_step"] if event else None,
                    "node": node,
                    "declared_behaviour": (state.get("instruction") or {}).get("behaviour"),
                    "installed_behaviour":
                        (installed.get(node) or {}).get("installed_behaviour"),
                    **field,
                    "evidence_source": _evidence_source(provenance),
                    "expected_source": ("expected/expected_execution.json "
                                        "(srv6obs.expect, from the declared program)"),
                })

    packets_without_execution = sorted(set(all_forward_by_packet) - set(journeys))
    summary = summarise(step_records, comparisons, expected_steps, journeys)
    summary.update({
        "policy_id": policy_id, "representation": representation, "run_id": run_id,
        "packets_with_forward_observations": len(all_forward_by_packet),
        "packets_with_execution_trace": len(journeys),
        "packets_without_execution_trace": len(packets_without_execution),
        "unexpected_observed_steps": len(unexpected),
    })

    return {
        "schema": SCHEMA,
        "run_dir": str(run_dir),
        "policy_id": policy_id,
        "representation": representation,
        "run_id": run_id,
        "expected_trace_source": str(
            (run_dir / "expected" / "expected_execution.json").relative_to(run_dir)),
        "observed_trace_source": str(
            (run_dir / "derived" / "execution_events.jsonl").relative_to(run_dir)),
        "installed_source": str(
            (run_dir / "deployment_manifest.json").relative_to(run_dir)),
        "independence": (
            "the expected trace is generated by srv6obs.expect from the declared "
            "program, the behaviour catalogue and the representation geometry, and "
            "reads no capture; the observed trace is reconstructed by srv6obs.events "
            "from correlated packet captures, and no predicted value is copied into "
            "an observed field. This module compares them and writes back to neither."),
        "expected_steps": [
            {"step": s.get("step"), "node": s.get("node"),
             "declared_behaviour": (s.get("instruction") or {}).get("behaviour"),
             "installed_behaviour":
                 (installed.get(s.get("node")) or {}).get("installed_behaviour"),
             "installed_catalogue_entry":
                 (installed.get(s.get("node")) or {}).get("installed_catalogue_entry")}
            for s in expected_steps],
        "summary": summary,
        "step_records": step_records,
        "field_comparisons": comparisons,
        "unexpected_observed_steps": unexpected,
    }


def _evidence_source(provenance: dict[str, Any]) -> str:
    endpoints = provenance.get("endpoints") or []
    if not endpoints:
        return "no correlated observation"
    return "; ".join(
        f"{e.get('capture_file')}#frame{e.get('frame_number')}"
        f"@{e.get('capture_timestamp')}" for e in endpoints)


def summarise(step_records: Sequence[dict[str, Any]],
              comparisons: Sequence[dict[str, Any]],
              expected_steps: Sequence[dict[str, Any]],
              journeys: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Run-level verification counts, plus C_trace as the methodology defines it.

    ``C_trace = N_observed / N_expected`` — Eq. 4.12, the proportion of expected
    transitions supported by evidence. The existing definition is used
    unchanged; ``C_trace < 1`` is a statement about the evidence, not about the
    network (§4.8). N_expected here counts expected transitions across all
    correlated packets, so a step observed for some packets and not others is
    reported as the partial coverage it is.
    """
    n_expected = len(step_records)
    n_observed = sum(1 for r in step_records if r["step_correlated"])
    field_totals = {o: 0 for o in OUTCOMES}
    for row in comparisons:
        field_totals[row["outcome"]] += 1

    per_field: dict[str, dict[str, int]] = {}
    for row in comparisons:
        bucket = per_field.setdefault(row["field"], {o: 0 for o in OUTCOMES})
        bucket[row["outcome"]] += 1

    return {
        "expected_steps_per_packet": len(expected_steps),
        "packets_verified": len(journeys),
        "trace_coverage": {
            "equation": "4.12",
            "N_observed": n_observed,
            "N_expected": n_expected,
            "C_trace": (n_observed / n_expected) if n_expected else None,
            "meaning": ("the proportion of expected transitions supported by evidence. "
                        "C_trace < 1 is a statement about the evidence, not about the "
                        "network (§4.8)."),
        },
        "steps_correlated": n_observed,
        "steps_missing_evidence": n_expected - n_observed,
        "field_comparison_totals": field_totals,
        "field_comparison_by_field": per_field,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path,
                        help="a run directory with expected/ and derived/ populated")
    parser.add_argument("--out", type=Path, default=None,
                        help="write the verification record here instead of stdout")
    arguments = parser.parse_args()
    record = verify_run(arguments.run_dir)
    text = json.dumps(record, indent=2)
    if arguments.out:
        arguments.out.write_text(text + "\n")
        print(json.dumps(record["summary"], indent=2))
    else:
        print(text)


if __name__ == "__main__":
    main()
