"""Evidence grading for execution events.

Two separate questions, which the previous ``_verify_event`` collapsed into one
and answered PASS to whenever any field had changed:

**What was observed?** ``classify_transition`` reads the before/after packet
state and names the transformation it shows — encapsulation, decapsulation,
segment advance, carrier advance, plain forwarding. It never consults the
declared program. This is the dependent variable of Experiment 1.

**Does that support the declared instruction?** ``grade`` compares the observed
transition against what the declared behaviour would have to produce to be
externally visible, and returns one of six graded statuses. It is only asked at
all when the packet is travelling in the direction the program governs; a
policy programs one direction, and a transition seen in the other is a real
observation but is not evidence about that program.

There is no PASS and no FAIL here. An observation that cannot decide is
recorded as unable to decide.
"""

from __future__ import annotations

from typing import Any

from srv6obs.core import direction as _direction
from srv6obs.core.packet_state import layer_comparable

# --- observed transition types (evidence only, no reference to the program) ---
ENCAPSULATION = "ENCAPSULATION"
DECAPSULATION = "DECAPSULATION"
SEGMENT_ADVANCE = "SEGMENT_ADVANCE"
CARRIER_ADVANCE = "CARRIER_ADVANCE"
PLAIN_FORWARD = "PLAIN_FORWARD"
NO_OBSERVED_CHANGE = "NO_OBSERVED_CHANGE"
UNCLASSIFIED = "UNCLASSIFIED"

# --- evidence statuses ---
CONFIRMED = "CONFIRMED"
SUPPORTED = "SUPPORTED"
PARTIAL = "PARTIAL"
AMBIGUOUS = "AMBIGUOUS"
INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
CONTRADICTED = "CONTRADICTED"
NOT_APPLICABLE = "NOT_APPLICABLE"

#: The observed transition each declared behaviour must produce to be visible
#: from outside. Derived from RFC 8986 and the NEXT-CSID compression draft,
#: restricted to what a passive capture either side of the node can establish.
BEHAVIOUR_EXPECTS: dict[str, tuple[str, ...]] = {
    "End": (SEGMENT_ADVANCE, CARRIER_ADVANCE),
    "End.X": (SEGMENT_ADVANCE, CARRIER_ADVANCE),
    "End.DX6": (DECAPSULATION,),
    "End.DT6": (DECAPSULATION,),
    "H.Encaps": (ENCAPSULATION,),
}


def classify_transition(before: dict[str, Any], after: dict[str, Any]) -> str:
    """Name the transformation the two observations show. Evidence only."""
    depth_before = before.get("encapsulation_depth")
    depth_after = after.get("encapsulation_depth")
    if depth_before is None or depth_after is None:
        return UNCLASSIFIED
    if depth_after > depth_before:
        return ENCAPSULATION
    if depth_after < depth_before:
        return DECAPSULATION

    srh_before, srh_after = before.get("srh") or {}, after.get("srh") or {}
    segments_before = srh_before.get("segments_left")
    segments_after = srh_after.get("segments_left")
    if (segments_before is not None and segments_after is not None
            and segments_after == segments_before - 1):
        return SEGMENT_ADVANCE

    usid_before, usid_after = before.get("usid") or {}, after.get("usid") or {}
    position_before = usid_before.get("microsid_position")
    position_after = usid_after.get("microsid_position")
    destination_rewritten = (
        (before.get("transport") or {}).get("destination_address")
        != (after.get("transport") or {}).get("destination_address")
    )
    if (position_before is not None and position_after is not None
            and position_after > position_before and destination_rewritten):
        return CARRIER_ADVANCE

    hop_before = (before.get("transport") or {}).get("hop_limit")
    hop_after = (after.get("transport") or {}).get("hop_limit")
    if hop_before is not None and hop_after is not None and hop_after == hop_before - 1:
        return PLAIN_FORWARD if not destination_rewritten else UNCLASSIFIED
    if hop_before == hop_after and not destination_rewritten:
        return NO_OBSERVED_CHANGE
    return UNCLASSIFIED


def grade(*, declared_behaviour: str | None, traffic_direction: str,
          observed_transition: str, before: dict[str, Any], after: dict[str, Any],
          bracket_basis: str, correlation: str,
          forwarding_entry: dict[str, Any] | None) -> dict[str, Any]:
    """Grade one execution event. Returns ``{status, reason}``."""
    if correlation == "ambiguous":
        return {"status": AMBIGUOUS,
                "reason": "the packet could not be uniquely correlated at every point"}
    if bracket_basis not in ("bracketed", "same_node"):
        return {"status": INSUFFICIENT_EVIDENCE,
                "reason": f"the executing node is not established (bracket basis {bracket_basis!r})"}
    if not before or not after:
        return {"status": INSUFFICIENT_EVIDENCE,
                "reason": "one side of the transition has no observed state"}

    if traffic_direction != _direction.FORWARD:
        return {"status": NOT_APPLICABLE,
                "reason": (f"the packet is travelling in the {traffic_direction} direction, which "
                           "this policy does not program; the transition is recorded as observed "
                           "but is not evidence about the declared program")}
    if declared_behaviour is None:
        return {"status": NOT_APPLICABLE,
                "reason": ("the declared program addresses no instruction to this node; the packet "
                           "transited it and the transition is recorded as observed only")}

    expected = BEHAVIOUR_EXPECTS.get(declared_behaviour)
    if expected is None:
        return {"status": PARTIAL,
                "reason": f"no externally observable signature is defined for {declared_behaviour!r}"}

    # A node can be crossed more than once by one program: on the way to some
    # other segment, and again when its own segment becomes active. Only the
    # second traversal exercises the instruction. The two are told apart by the
    # address the packet was carrying when it ARRIVED — if it matched a plain
    # route in the node's archived table rather than a local SID with an
    # `action`, the node forwarded it as ordinary IPv6 and this traversal is not
    # evidence about the instruction either way.
    #
    # The headend is the exception: it acts on the ingress classification of a
    # native packet, not on a local SID, so no local-SID match is expected.
    association = (forwarding_entry or {}).get("behaviour_association")
    if declared_behaviour != "H.Encaps" and association is None:
        return {"status": NOT_APPLICABLE,
                "reason": ("the packet was not addressed to a local SID of this node at this "
                           "observation — it matched a plain forwarding entry — so the node "
                           "transited it and the declared instruction was not exercised here")}
    if (declared_behaviour != "H.Encaps" and association is not None
            and association != declared_behaviour):
        return {"status": CONTRADICTED,
                "reason": (f"the local SID the packet matched at this node is installed as "
                           f"{association}, not the declared {declared_behaviour}")}

    if observed_transition == UNCLASSIFIED:
        return {"status": PARTIAL,
                "reason": ("the observed transition could not be classified from the fields "
                           "available at these two points")}
    if observed_transition not in expected:
        return {"status": CONTRADICTED,
                "reason": (f"{declared_behaviour} must present as {' or '.join(expected)}; "
                           f"the observations show {observed_transition}")}

    if association is not None:
        return {"status": CONFIRMED,
                "reason": (f"observed {observed_transition}, and the packet matched this node's "
                           f"local SID installed as {association}")}
    return {"status": SUPPORTED,
            "reason": (f"observed {observed_transition}, consistent with {declared_behaviour}; "
                       "no corroborating local-SID entry was found in the archived node state")}
