"""Experiment 2, stage A — the normative model and the catalogue audit.

Two jobs, deliberately kept apart:

**The normative model.** ``RFC_BEHAVIOURS`` states, for each behaviour the
exercised policies declare, what the specification requires: the input the
behaviour is defined over, the processing it performs, the output it produces,
the forwarding consequence, and — the part Experiment 2 actually grades — the
*mandatory observable criteria*, each one named, each one carrying its own
specification reference and its own evaluator.

The criteria are behaviour-specific by construction. ``End`` and ``End.X``
share a state transition and differ only in their forwarding basis, so the one
criterion that separates them (``forwarding_by_bound_adjacency`` against
``forwarding_by_fib``) is mandatory for both. ``End.DX6`` and ``End.DT6`` share
a decapsulation and differ only in what resolves the next hop, so
``forwarding_by_configured_nexthop`` and ``forwarding_by_bound_table`` separate
them. A verifier that graded only "did Segments Left decrement" could not tell
any of these four apart, which is the failure this module exists to prevent.

**The catalogue audit.** ``validate_catalogue`` compares the field-level rules
in ``catalogue/behaviours.yaml`` against the field-level rules restated here
from the specification, and separately records which mandatory criteria the
catalogue's ``transition.rules`` map is not able to express at all. It reports
what it finds. It never edits the catalogue.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

# ---------------------------------------------------------------------------
# Mandatory observable criteria
# ---------------------------------------------------------------------------
# Each criterion is (id, kind, evaluator, reference, description).
#
#   kind "transformation" — a property of the packet either side of the node.
#                           Answers "did the packet change the way the
#                           specification says it must".
#   kind "attribution"    — a property of the node and its installed state.
#                           Answers "was it THIS behaviour at THIS node that
#                           changed it".
#
# A verdict of PASS requires every criterion of both kinds. Transformation
# criteria alone establish only that the packet changed as the specification
# describes, which some other mechanism could also have done.


def _c(cid: str, kind: str, evaluator: str, reference: str, description: str) -> dict[str, str]:
    return {"id": cid, "kind": kind, "evaluator": evaluator,
            "reference": reference, "description": description}


# Criteria shared by every behaviour bound to a local SID.
_LOCAL_SID_CRITERIA = (
    _c("node_attribution_unique", "attribution", "node_attribution_unique",
       "Thesis §4.4 (bracketing)",
       "the transition is bracketed at exactly one node and the packet correlated uniquely"),
    _c("local_sid_match", "attribution", "local_sid_match",
       "RFC 8986 §4.1 (\"S is a local SID\")",
       "the destination the packet carried on arrival matched a local SID installed at this "
       "node with an SRv6 endpoint action"),
    _c("installed_matches_expected", "attribution", "installed_matches_expected",
       "RFC 8986 §4 / RFC 9800 §4.1",
       "the endpoint behaviour installed against that local SID is the behaviour the program "
       "declares for this node under this representation"),
)

_UNCOMPRESSED_ADVANCE = (
    _c("srh_present_on_arrival", "transformation", "srh_present_on_arrival",
       "RFC 8986 §4.1 S02",
       "the packet arrives carrying an SRH with Segments Left greater than zero"),
    _c("segments_left_decrement", "transformation", "segments_left_decrement",
       "RFC 8986 §4.1 S04 (\"decrement SL\")",
       "Segments Left is decremented by exactly one"),
    _c("destination_is_indexed_segment", "transformation", "destination_is_indexed_segment",
       "RFC 8986 §4.1 S05 (\"update IPv6 DA with Segment List[SL]\")",
       "the outgoing Destination Address equals Segment List[Segments Left] of the outgoing SRH"),
    _c("segment_list_preserved", "transformation", "segment_list_preserved",
       "RFC 8986 §4.1 (the segment list and Last Entry are not rewritten)",
       "the segment list and Last Entry are carried through unchanged"),
    _c("srh_retained", "transformation", "srh_retained",
       "RFC 8986 §4.16.1 (PSP applies only at the penultimate segment, and is not configured)",
       "the SRH is still present on the outgoing packet"),
    _c("payload_preserved", "transformation", "payload_preserved",
       "RFC 8986 §4.1 (the behaviour does not touch the payload)",
       "the encapsulated payload length is unchanged"),
    _c("hop_limit_decrement", "transformation", "hop_limit_decrement",
       "RFC 8986 §4.1 S03 / RFC 8200 §3",
       "the outer Hop Limit is decremented by exactly one"),
    _c("encapsulation_depth_unchanged", "transformation", "encapsulation_depth_unchanged",
       "RFC 8986 §4.1 (a transit endpoint neither encapsulates nor decapsulates)",
       "the encapsulation depth is unchanged across the node"),
)

_CSID_ADVANCE = (
    _c("carrier_present_on_arrival", "transformation", "carrier_present_on_arrival",
       "RFC 9800 §4.1 (the micro-SID carrier travels in the Destination Address)",
       "the packet arrives inside an SRv6 encapsulation whose Destination Address holds a "
       "micro-SID carrier. A program that fits in one carrier pushes no SRH at all, so SRH "
       "presence is not the criterion here"),
    _c("csid_next_sid_derivation", "transformation", "csid_next_sid_derivation",
       "RFC 9800 §4.1.1 (NEXT-CSID next-SID rule)",
       "the next SID is derived exactly as NEXT-CSID defines: if the Argument is non-zero the "
       "carrier is shifted left by one CSID and zero-filled; otherwise Segments Left is "
       "decremented and Segment List[Segments Left] is copied into the Destination Address"),
    _c("locator_block_preserved", "transformation", "locator_block_preserved",
       "RFC 9800 §4.1.1 (only the bits after the Locator-Block are rewritten)",
       "the Locator-Block of the Destination Address is unchanged"),
    _c("segment_list_preserved", "transformation", "segment_list_preserved",
       "RFC 9800 §4.1.1 (the SRH segment list, where one is carried, is not rewritten)",
       "any segment list and Last Entry are carried through unchanged"),
    _c("encapsulation_retained", "transformation", "encapsulation_retained",
       "RFC 9800 §4.1.1 (a non-terminating CSID behaviour forwards the encapsulation on)",
       "the SRv6 encapsulation is still present on the outgoing packet at the same depth"),
    _c("payload_preserved", "transformation", "payload_preserved",
       "RFC 9800 §4.1.1 (the behaviour does not touch the payload)",
       "the encapsulated payload length is unchanged"),
    _c("hop_limit_decrement", "transformation", "hop_limit_decrement",
       "RFC 9800 §4.1.1 (\"decrement Hop Limit\") / RFC 8200 §3",
       "the outer Hop Limit is decremented by exactly one"),
)

_DECAPSULATION = (
    _c("outer_encapsulation_removed", "transformation", "outer_encapsulation_removed",
       "RFC 8986 §4.4 S03 / §4.6 S03 (\"pop the (outer) IPv6 header and its extension headers\")",
       "the packet arrives inside an SRv6 encapsulation and departs one level shallower, with "
       "no SRH remaining. A single-carrier NEXT-CSID program carries no SRH to begin with, so "
       "the encapsulation depth and not SRH presence is what the criterion reads"),
    _c("packet_length_shrinks_by_outer_header", "transformation",
       "packet_length_shrinks_by_outer_header",
       "RFC 8986 §4.4 S03 / §4.6 S03",
       "the packet is shorter on departure by exactly the size of the removed outer "
       "encapsulation, neither more nor less"),
    _c("inner_packet_exposed", "transformation", "inner_packet_exposed",
       "RFC 8986 §4.4 S04 / §4.6 S04 (the exposed inner packet is what is forwarded)",
       "the departing Destination Address is the destination of the packet that was "
       "encapsulated, carried through unchanged"),
)

_END_DX6 = _LOCAL_SID_CRITERIA + _DECAPSULATION + (
    _c("forwarding_by_configured_nexthop", "attribution", "forwarding_by_configured_nexthop",
       "RFC 8986 §4.4 S04 (\"forward to the L3 adjacency J\")",
       "the local SID carries the configured IPv6 next hop the program declares, and the "
       "packet departed on the interface bound to it — a cross-connect, not a table lookup"),
)

_END_DT6 = _LOCAL_SID_CRITERIA + _DECAPSULATION + (
    _c("forwarding_by_bound_table", "attribution", "forwarding_by_bound_table",
       "RFC 8986 §4.6 S04 (\"lookup the exposed IPv6 DA in IPv6 table T\")",
       "the local SID is bound to the IPv6 routing table the program declares, and the "
       "forwarding decision was a lookup in that table — not a configured cross-connect"),
)

_H_ENCAPS = (
    _c("node_attribution_unique", "attribution", "node_attribution_unique",
       "Thesis §4.4 (bracketing)",
       "the transition is bracketed at exactly one node and the packet correlated uniquely"),
    _c("headend_policy_installed", "attribution", "headend_policy_installed",
       "RFC 8986 §5.1 (the headend acts on an ingress classification, not on a local SID)",
       "an SRv6 encapsulation policy is installed at this node for the packet's destination"),
    _c("encapsulation_added", "transformation", "encapsulation_added",
       "RFC 8986 §5.1 S01 (\"push an IPv6 header with its own SRH\")",
       "the encapsulation depth is one higher on departure than on arrival"),
    _c("srh_matches_declared_encoding", "transformation", "srh_matches_declared_encoding",
       "RFC 8986 §5.1 S01 / RFC 9800 §4.1",
       "the packet arrives with no SRv6 encapsulation, and departs carrying an SRH exactly "
       "when the representation the program declares needs one — a program that fits in a "
       "single micro-SID carrier needs none"),
    _c("packet_length_grows_by_outer_header", "transformation",
       "packet_length_grows_by_outer_header",
       "RFC 8986 §5.1 S01",
       "the packet is longer on departure by exactly the size of the pushed outer "
       "encapsulation, neither more nor less"),
    _c("inner_packet_preserved", "transformation", "inner_packet_preserved",
       "RFC 8986 §5.1 S03 (\"the received packet becomes the payload\")",
       "the original source and destination are carried through unchanged as the inner packet"),
    _c("outer_destination_is_first_segment", "transformation", "outer_destination_is_first_segment",
       "RFC 8986 §5.1 S02 / RFC 8754 §4.1 (\"set the DA to the first segment\")",
       "the outer Destination Address is the first segment of the program the policy declares"),
    _c("segment_list_is_declared_program", "transformation", "segment_list_is_declared_program",
       "RFC 8754 §4.1 (the segment list is carried in reverse order of traversal)",
       "the pushed segment list is the segment list the declared program encodes"),
)


# ---------------------------------------------------------------------------
# The normative model
# ---------------------------------------------------------------------------

RFC_BEHAVIOURS: dict[str, dict[str, Any]] = {
    "End": {
        "rfc": "RFC 8986", "section": "4.1", "title": "Endpoint",
        "expected_input": "an IPv6 packet whose Destination Address is a local End SID, "
                          "carrying an SRH with Segments Left > 0",
        "processing": [
            "S01. If Segments Left is zero, send an ICMP Parameter Problem and discard",
            "S02. Decrement Hop Limit",
            "S03. Decrement Segments Left",
            "S04. Update the IPv6 Destination Address with Segment List[Segments Left]",
            "S05. Submit the packet to the egress IPv6 FIB lookup",
        ],
        "expected_output": "the same packet, same payload, same SRH and segment list, with "
                           "Segments Left one lower and the Destination Address set to the "
                           "newly active segment",
        "forwarding_consequence": "the packet is forwarded by an ordinary IPv6 FIB lookup on the "
                                  "rewritten Destination Address; the SID binds no adjacency",
        "forwarding_basis": "fib_lookup",
        "observable_transitions": ("SEGMENT_ADVANCE",),
        "field_rules": {
            "ipv6_destination": "INDEXED", "segments_left": "DECREMENT",
            "segment_list": "UNCHANGED", "last_entry": "UNCHANGED",
            "srh_present": "UNCHANGED", "ipv6_source": "UNCHANGED",
            "payload_length": "UNCHANGED", "hop_limit": "DECREMENT",
        },
        "mandatory_criteria": _LOCAL_SID_CRITERIA + _UNCOMPRESSED_ADVANCE + (
            _c("forwarding_by_fib", "attribution", "forwarding_by_fib",
               "RFC 8986 §4.1 S05 (\"submit to the egress IPv6 FIB lookup\")",
               "the local SID binds no Layer-3 adjacency, so the forwarding decision was a FIB "
               "lookup on the rewritten destination — this is what separates End from End.X"),
        ),
    },
    "End.X": {
        "rfc": "RFC 8986", "section": "4.2", "title": "Endpoint with L3 cross-connect",
        "expected_input": "an IPv6 packet whose Destination Address is a local End.X SID, "
                          "carrying an SRH with Segments Left > 0",
        "processing": [
            "S01. If Segments Left is zero, send an ICMP Parameter Problem and discard",
            "S02. Decrement Hop Limit",
            "S03. Decrement Segments Left",
            "S04. Update the IPv6 Destination Address with Segment List[Segments Left]",
            "S05. Forward to the Layer-3 adjacency bound to the SID (member of set J)",
        ],
        "expected_output": "identical in the packet to End; the difference is entirely in how "
                           "the next hop was chosen",
        "forwarding_consequence": "the packet leaves on the adjacency the SID was instantiated "
                                  "with, whether or not the FIB would have chosen it",
        "forwarding_basis": "bound_adjacency",
        "observable_transitions": ("SEGMENT_ADVANCE",),
        "field_rules": {
            "ipv6_destination": "INDEXED", "segments_left": "DECREMENT",
            "segment_list": "UNCHANGED", "last_entry": "UNCHANGED",
            "srh_present": "UNCHANGED", "ipv6_source": "UNCHANGED",
            "payload_length": "UNCHANGED", "hop_limit": "DECREMENT",
        },
        "mandatory_criteria": _LOCAL_SID_CRITERIA + _UNCOMPRESSED_ADVANCE + (
            _c("forwarding_by_bound_adjacency", "attribution", "forwarding_by_bound_adjacency",
               "RFC 8986 §4.2 S05 (\"forward to layer-3 adjacency J\")",
               "the local SID carries a bound Layer-3 adjacency and the packet departed on the "
               "interface that adjacency names — this is the whole difference between End.X and "
               "End, and an End installed where End.X was declared fails here"),
        ),
    },
    "End.DX6": {
        "rfc": "RFC 8986", "section": "4.4",
        "title": "Endpoint with decapsulation and IPv6 cross-connect",
        "expected_input": "an IPv6 packet whose Destination Address is a local End.DX6 SID, "
                          "with Segments Left zero and an inner IPv6 packet encapsulated",
        "processing": [
            "S01. If Segments Left is non-zero, send an ICMP Parameter Problem and discard",
            "S02. If the Upper-Layer header is not IPv6, discard",
            "S03. Pop the outer IPv6 header and all its extension headers",
            "S04. Forward the exposed IPv6 packet to the configured next hop J",
        ],
        "expected_output": "the encapsulated packet, exactly as it was encapsulated, with the "
                           "outer header and SRH gone",
        "forwarding_consequence": "the exposed packet goes to a next hop configured with the "
                                  "SID; its own destination is not looked up",
        "forwarding_basis": "configured_nexthop",
        "observable_transitions": ("DECAPSULATION",),
        "field_rules": {
            "srh_present": "REMOVED", "segments_left": "REMOVED", "segment_list": "REMOVED",
            "packet_length": "SHRINKS", "ipv6_destination": "UNCONSTRAINED",
            "hop_limit": "UNCONSTRAINED",
        },
        "mandatory_criteria": _END_DX6,
    },
    "End.DT6": {
        "rfc": "RFC 8986", "section": "4.6",
        "title": "Endpoint with decapsulation and specific IPv6 table lookup",
        "expected_input": "an IPv6 packet whose Destination Address is a local End.DT6 SID, "
                          "with Segments Left zero and an inner IPv6 packet encapsulated",
        "processing": [
            "S01. If Segments Left is non-zero, send an ICMP Parameter Problem and discard",
            "S02. If the Upper-Layer header is not IPv6, discard",
            "S03. Pop the outer IPv6 header and all its extension headers",
            "S04. Look the exposed IPv6 Destination Address up in IPv6 table T and forward",
        ],
        "expected_output": "the encapsulated packet, exactly as it was encapsulated, with the "
                           "outer header and SRH gone",
        "forwarding_consequence": "the exposed packet's own destination decides the next hop, "
                                  "but resolved in the table the SID is bound to, not the main "
                                  "table — which is what makes the behaviour VRF-aware",
        "forwarding_basis": "bound_table",
        "observable_transitions": ("DECAPSULATION",),
        "field_rules": {
            "srh_present": "REMOVED", "segments_left": "REMOVED", "segment_list": "REMOVED",
            "packet_length": "SHRINKS", "ipv6_destination": "UNCONSTRAINED",
            "hop_limit": "UNCONSTRAINED",
        },
        "mandatory_criteria": _END_DT6,
    },
    "uN": {
        "rfc": "RFC 9800", "section": "4.1.1", "title": "End with the NEXT-CSID flavor",
        "expected_input": "an IPv6 packet whose Destination Address matches a local micro-SID "
                          "with the NEXT-CSID flavor",
        "processing": [
            "S01. Decrement Hop Limit",
            "S02. If DA.Argument is non-zero, copy the Argument into the bits after the "
                 "Locator-Block and zero-fill the low LNFL bits (the carrier shifts)",
            "S03. Otherwise decrement Segments Left and copy Segment List[Segments Left] "
                 "into the Destination Address",
            "S04. Submit the packet to the egress IPv6 FIB lookup",
        ],
        "expected_output": "the same packet with the next micro-SID made active in the "
                           "Destination Address; Segments Left moves only when the carrier is "
                           "exhausted",
        "forwarding_consequence": "an ordinary IPv6 FIB lookup on the shifted destination",
        "forwarding_basis": "fib_lookup",
        "observable_transitions": ("CARRIER_ADVANCE", "SEGMENT_ADVANCE"),
        "field_rules": {
            "ipv6_destination": "CSID_DESTINATION", "segments_left": "CSID_SEGMENTS_LEFT",
            "segment_list": "UNCHANGED", "last_entry": "UNCHANGED",
            "srh_present": "UNCHANGED", "ipv6_source": "UNCHANGED",
            "payload_length": "UNCHANGED", "hop_limit": "DECREMENT",
        },
        "mandatory_criteria": _LOCAL_SID_CRITERIA + _CSID_ADVANCE + (
            _c("forwarding_by_fib", "attribution", "forwarding_by_fib",
               "RFC 9800 §4.1.1 (the uN behaviour ends in a FIB lookup)",
               "the local SID binds no Layer-3 adjacency — this is what separates uN from uA"),
        ),
    },
    "uA": {
        "rfc": "RFC 9800", "section": "4.1.2", "title": "End.X with the NEXT-CSID flavor",
        "expected_input": "an IPv6 packet whose Destination Address matches a local micro-SID "
                          "with the NEXT-CSID flavor bound to an adjacency",
        "processing": [
            "S01. Decrement Hop Limit",
            "S02. Derive the next SID exactly as uN does",
            "S03. Forward to the Layer-3 adjacency bound to the SID (member of set J)",
        ],
        "expected_output": "identical in the packet to uN; the difference is entirely in how "
                           "the next hop was chosen",
        "forwarding_consequence": "the packet leaves on the adjacency the micro-SID was "
                                  "instantiated with",
        "forwarding_basis": "bound_adjacency",
        "observable_transitions": ("CARRIER_ADVANCE", "SEGMENT_ADVANCE"),
        "field_rules": {
            "ipv6_destination": "CSID_DESTINATION", "segments_left": "CSID_SEGMENTS_LEFT",
            "segment_list": "UNCHANGED", "last_entry": "UNCHANGED",
            "srh_present": "UNCHANGED", "ipv6_source": "UNCHANGED",
            "payload_length": "UNCHANGED", "hop_limit": "DECREMENT",
        },
        "mandatory_criteria": _LOCAL_SID_CRITERIA + _CSID_ADVANCE + (
            _c("forwarding_by_bound_adjacency", "attribution", "forwarding_by_bound_adjacency",
               "RFC 9800 §4.1.2 (\"forward to layer-3 adjacency J\")",
               "the local SID carries a bound Layer-3 adjacency and the packet departed on the "
               "interface that adjacency names — this is what separates uA from uN"),
        ),
    },
    # Implementation alias only. The governing specification is RFC 8986 §4.4,
    # NOT RFC 9800 §4.1: RFC 9800 §4.1 defines the NEXT-CSID flavor for End,
    # End.X, End.T, End.B6.Encaps(.Red) and End.BM only, and the decapsulation
    # behaviours appear in RFC 9800 solely under REPLACE-CSID (§4.2.7). What
    # §4.1 paragraph 2 does say is that the last CSID of a NEXT-CSID sequence
    # "is not required to have the NEXT-CSID flavor ... It can be bound to any
    # SRv6 endpoint behavior, including [RFC8986] behaviors". Citing RFC 9800
    # here as the behaviour's own specification asserted a flavor that does not
    # exist.
    "uDX6": {
        "rfc": "RFC 8986", "section": "4.4",
        "implementation_alias_of": "End.DX6",
        "compressed_sequence_position": "last CSID of a NEXT-CSID sequence (RFC 9800 §4.1)",
        "title": "End.DX6 as the last SID of a NEXT-CSID carrier",
        "expected_input": "as End.DX6. A terminating behaviour has no next SID, so the "
                          "NEXT-CSID flavor is not defined for it (RFC 9800 §4.1); the SID "
                          "is the unflavoured RFC 8986 behaviour that §4.1 paragraph 2 "
                          "permits to end a compressed sequence",
        "processing": [
            "as End.DX6 — the flavor governs how the next SID is derived, and there is none",
        ],
        "expected_output": "as End.DX6",
        "forwarding_consequence": "as End.DX6",
        "forwarding_basis": "configured_nexthop",
        "observable_transitions": ("DECAPSULATION",),
        "field_rules": {
            "srh_present": "REMOVED", "segments_left": "REMOVED", "segment_list": "REMOVED",
            "packet_length": "SHRINKS", "ipv6_destination": "UNCONSTRAINED",
            "hop_limit": "UNCONSTRAINED",
        },
        "mandatory_criteria": _END_DX6,
    },
    # Implementation alias only; see the note on uDX6.
    "uDT6": {
        "rfc": "RFC 8986", "section": "4.6",
        "implementation_alias_of": "End.DT6",
        "compressed_sequence_position": "last CSID of a NEXT-CSID sequence (RFC 9800 §4.1)",
        "title": "End.DT6 as the last SID of a NEXT-CSID carrier",
        "expected_input": "as End.DT6, for the same reason as uDX6",
        "processing": [
            "as End.DT6 — the flavor governs how the next SID is derived, and there is none",
        ],
        "expected_output": "as End.DT6",
        "forwarding_consequence": "as End.DT6",
        "forwarding_basis": "bound_table",
        "observable_transitions": ("DECAPSULATION",),
        "field_rules": {
            "srh_present": "REMOVED", "segments_left": "REMOVED", "segment_list": "REMOVED",
            "packet_length": "SHRINKS", "ipv6_destination": "UNCONSTRAINED",
            "hop_limit": "UNCONSTRAINED",
        },
        "mandatory_criteria": _END_DT6,
    },
    "H.Encaps": {
        "rfc": "RFC 8986", "section": "5.1", "title": "SR Headend with encapsulation in an SR policy",
        "expected_input": "a packet arriving at the headend and classified into an SR policy",
        "processing": [
            "S01. Push an outer IPv6 header with an SRH carrying the policy's segment list",
            "S02. Set the outer Destination Address to the first segment of the policy",
            "S03. Set the outer Source Address to the headend's source address",
            "S04. The received packet becomes the payload; forward the encapsulated packet",
        ],
        "expected_output": "the original packet, unaltered, inside a new IPv6 header whose SRH "
                           "carries the declared segment list",
        "forwarding_consequence": "the encapsulated packet is forwarded towards the first "
                                  "segment, which is what makes the programmed path differ from "
                                  "the routed one",
        "forwarding_basis": "encapsulation_policy",
        "observable_transitions": ("ENCAPSULATION",),
        "field_rules": {
            "srh_present": "APPEARS", "packet_length": "GROWS",
            "ipv6_destination": "UNCONSTRAINED", "segments_left": "UNCONSTRAINED",
            "segment_list": "UNCONSTRAINED", "hop_limit": "UNCONSTRAINED",
        },
        "mandatory_criteria": _H_ENCAPS,
    },
}

#: Backwards-compatible view: the field-level rules alone, which is all the
#: previous implementation had. Kept so anything importing the old name keeps
#: working, and so the audit can show exactly how much of a behaviour these
#: rules do and do not capture.
RFC_NORMATIVE_RULES: dict[str, dict[str, str]] = {
    name: dict(spec["field_rules"]) for name, spec in RFC_BEHAVIOURS.items()
}

#: Which field-level rules a criterion is the observable expression of. Used to
#: report which mandatory criteria the catalogue's field map cannot express.
_CRITERION_FIELD_COVER = {
    "segments_left_decrement": "segments_left",
    "destination_is_indexed_segment": "ipv6_destination",
    "segment_list_preserved": "segment_list",
    "srh_retained": "srh_present",
    "encapsulation_retained": "srh_present",
    "outer_encapsulation_removed": "srh_present",
    "payload_preserved": "payload_length",
    "hop_limit_decrement": "hop_limit",
    "csid_next_sid_derivation": "ipv6_destination",
    "packet_length_shrinks_by_outer_header": "packet_length",
    "packet_length_grows_by_outer_header": "packet_length",
    "srh_matches_declared_encoding": "srh_present",
}


class RFCValidator:
    """The normative model, plus the audit of the catalogue against it."""

    def __init__(self, repo_root: Path):
        self.repo_root = Path(repo_root)
        self.catalogue_path = self.repo_root / "catalogue" / "behaviours.yaml"
        self.allocation_path = self.repo_root / "catalogue" / "sid_allocation.yaml"
        self.catalogue = self._load_catalogue()
        self.allocation = self._load_allocation()
        self.validation_results: list[dict[str, Any]] = []

    # -- inputs ------------------------------------------------------------
    def _load_catalogue(self) -> dict[str, Any]:
        with open(self.catalogue_path, "r") as handle:
            return (yaml.safe_load(handle) or {}).get("catalogue", {})

    def _load_allocation(self) -> dict[str, Any]:
        if not self.allocation_path.is_file():
            return {}
        with open(self.allocation_path, "r") as handle:
            return yaml.safe_load(handle) or {}

    # -- representation resolution ----------------------------------------
    def resolve_catalogue_behaviour(self, declared: str, representation: str) -> str | None:
        """The catalogue entry a declared instruction names under *representation*.

        Read from ``catalogue/sid_allocation.yaml``'s ``catalogue_entry`` map,
        which is the repository's own statement that ``End`` under the uSID
        representation is the catalogue's ``uN`` entry and not its ``End``
        entry. Grading a uSID run against the uncompressed rules — which is
        what happens if this mapping is skipped — asks a NEXT-CSID carrier
        advance to decrement Segments Left, which RFC 9800 §4.1.1 says it does
        not do.
        """
        if declared is None:
            return None
        table = (self.allocation.get("catalogue_entry") or {}).get(representation) or {}
        if declared in table:
            return table[declared]
        # H.Encaps is representation-independent: the headend pushes whichever
        # encoding the representation produced, but the behaviour is the same
        # catalogue entry either way.
        if declared in RFC_BEHAVIOURS:
            return declared
        return None

    def kernel_local_sid(self, behaviour: str) -> dict[str, str]:
        """How *behaviour* appears in this laboratory's data plane.

        ``catalogue/sid_allocation.yaml``'s ``kernel_local_sid`` map: the
        Linux ``seg6local`` action string, and the flavor substring that must
        also be on the route for the compressed forms.
        """
        return dict((self.allocation.get("kernel_local_sid") or {}).get(behaviour) or {})

    # -- the model ---------------------------------------------------------
    def get_expected_model(self, behaviour: str) -> dict[str, str]:
        """The field-level rules for *behaviour*. Preserved interface."""
        spec = RFC_BEHAVIOURS.get(behaviour)
        return dict(spec["field_rules"]) if spec else {}

    def get_behaviour(self, behaviour: str) -> dict[str, Any] | None:
        return RFC_BEHAVIOURS.get(behaviour)

    def get_criteria(self, behaviour: str) -> tuple[dict[str, str], ...]:
        spec = RFC_BEHAVIOURS.get(behaviour)
        return tuple(spec["mandatory_criteria"]) if spec else ()

    # -- the audit ---------------------------------------------------------
    def validate_catalogue(self) -> list[dict[str, Any]]:
        """Compare every catalogue entry the experiment relies on to the model.

        Reports, per behaviour: MATCH, PARTIAL, CONFLICT or NOT SUPPORTED,
        together with the field-by-field difference and the list of mandatory
        criteria the catalogue's field map has no way to state. It writes
        nothing back.
        """
        self.validation_results = []
        for behaviour, spec in RFC_BEHAVIOURS.items():
            rfc_rules = spec["field_rules"]
            entry = self.catalogue.get(behaviour)
            criteria = spec["mandatory_criteria"]
            inexpressible = sorted({
                c["id"] for c in criteria
                if _CRITERION_FIELD_COVER.get(c["id"]) is None
            })

            if not entry:
                self.validation_results.append({
                    "Behaviour": behaviour,
                    "Specification": f"{spec['rfc']} §{spec['section']}",
                    "Catalogue Entry": "MISSING",
                    "RFC Field Rules": _fmt(rfc_rules),
                    "Catalogue Field Rules": "MISSING",
                    "Field Differences": "the catalogue has no entry for this behaviour",
                    "Mandatory Criteria": len(criteria),
                    "Criteria Not Expressible As Field Rules": ", ".join(inexpressible),
                    "Result": "NOT SUPPORTED",
                    "Correct Interpretation": (
                        f"{spec['rfc']} §{spec['section']} defines this behaviour; the "
                        "catalogue must carry it before a run may declare it"),
                })
                continue

            cat_rules = ((entry.get("transition") or {}).get("rules") or {})
            differences = []
            for field, rfc_value in rfc_rules.items():
                cat_value = cat_rules.get(field)
                if cat_value is None:
                    differences.append(f"{field}: RFC says {rfc_value}, catalogue is silent")
                elif cat_value != rfc_value:
                    differences.append(f"{field}: RFC says {rfc_value}, catalogue says {cat_value}")
            extra = sorted(set(cat_rules) - set(rfc_rules))
            for field in extra:
                differences.append(
                    f"{field}: catalogue says {cat_rules[field]}, the RFC constrains no such field")

            conflicting = any("catalogue says" in d and "silent" not in d for d in differences
                              if not d.startswith(tuple(f"{f}:" for f in extra)))
            if conflicting:
                result = "CONFLICT"
            elif differences or inexpressible:
                result = "PARTIAL"
            else:
                result = "MATCH"

            if result == "PARTIAL" and inexpressible and not differences:
                interpretation = (
                    "the catalogue's field-level rules agree with the specification as far as "
                    "they go, but a field map cannot state a forwarding-basis or attribution "
                    "requirement. Those criteria are carried by this module and are mandatory "
                    "for a PASS; the catalogue is not wrong, it is not sufficient on its own.")
            elif result == "MATCH":
                interpretation = "the catalogue agrees with the specification on every field."
            else:
                interpretation = (
                    f"{spec['rfc']} §{spec['section']} governs. The catalogue is reported as "
                    "found and is not modified by this experiment.")

            self.validation_results.append({
                "Behaviour": behaviour,
                "Specification": f"{spec['rfc']} §{spec['section']}",
                "Catalogue Entry": f"{entry.get('specification')} §{entry.get('section')}",
                "RFC Field Rules": _fmt(rfc_rules),
                "Catalogue Field Rules": _fmt(cat_rules),
                "Field Differences": "; ".join(differences) or "none",
                "Mandatory Criteria": len(criteria),
                "Criteria Not Expressible As Field Rules": ", ".join(inexpressible) or "none",
                "Result": result,
                "Correct Interpretation": interpretation,
            })
        return self.validation_results

    def execution_rules(self) -> list[dict[str, Any]]:
        """One row per behaviour per mandatory criterion, for the workbook."""
        rows = []
        for behaviour, spec in RFC_BEHAVIOURS.items():
            for criterion in spec["mandatory_criteria"]:
                rows.append({
                    "Behaviour": behaviour,
                    "Specification": f"{spec['rfc']} §{spec['section']}",
                    "Expected Input": spec["expected_input"],
                    "Expected Processing": " | ".join(spec["processing"]),
                    "Expected Output": spec["expected_output"],
                    "Forwarding Consequence": spec["forwarding_consequence"],
                    "Observable Transitions": ", ".join(spec["observable_transitions"]),
                    "Criterion": criterion["id"],
                    "Criterion Kind": criterion["kind"],
                    "Criterion Reference": criterion["reference"],
                    "Criterion Requires": criterion["description"],
                })
        return rows


def _fmt(rules: dict[str, Any]) -> str:
    return "; ".join(f"{k}={v}" for k, v in sorted((rules or {}).items()))
