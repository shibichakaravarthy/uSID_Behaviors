#!/usr/bin/env python3
"""What each SRv6 behaviour is required to do to an observable packet state.

This is the expected side of the comparison, and it is kept strictly apart from
the observed side. The expectation is a function of the behaviour and the state
entering the node - never of the state that was actually observed leaving it,
because an expectation fitted to an observation cannot disagree with it.

Each behaviour is expressed as a set of per-field rules. A rule says how one
field must relate across the node, in one of four forms:

    UNCHANGED       the field must be identical entering and leaving
    SHIFTED         the destination advances by one uSID slot  (RFC 9800 4.1.1)
    DECREMENT       the field must be exactly one less          (RFC 8986)
    INDEXED         the destination becomes segment_list[segments_left']
    REMOVED         the field must be absent afterwards
    UNCONSTRAINED   this behaviour says nothing about the field

Expressing the behaviours as rules rather than as code means adding a behaviour
is a data change, and means the same comparison machinery serves both encodings.
The uncompressed and compressed contracts differ in exactly two rows -
segments_left and ipv6_destination - which is why Segments Left is the sharpest
single discriminator between them.

References: RFC 8986 sections 4.1 (End), 4.2 (End.X), 4.16 (H.Encaps),
4.6 (End.DX6); RFC 9800 sections 4.1.1 (uN) and 4.1.2 (uA).
"""

import sys
from pathlib import Path

_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from common.usid import shift_carrier, active_usid_in_block  # noqa: E402

UNCHANGED = "UNCHANGED"
SHIFTED = "SHIFTED"
DECREMENT = "DECREMENT"
INDEXED = "INDEXED"
REMOVED = "REMOVED"
UNCONSTRAINED = "UNCONSTRAINED"

# NEXT-CSID has two branches, and modelling only the first is the commonest way
# to get a compressed hop wrong. RFC 9800 4.1.1: when the Argument - the bits of
# the destination after the active uSID - is non-zero, the endpoint shifts the
# carrier and leaves the routing header alone. When the Argument is zero the
# container is exhausted, and the endpoint instead takes the next entry from the
# SRH segment list and decrements Segments Left, exactly as an uncompressed
# endpoint would.
#
# A model carrying only the shift branch reports a correct carrier-boundary hop
# as a contradiction. These two rules dispatch on the state of the carrier
# entering the node, so one behaviour definition covers both branches.
CSID_DESTINATION = "CSID_DESTINATION"
CSID_SEGMENTS_LEFT = "CSID_SEGMENTS_LEFT"

# The hop limit is decremented by every node that forwards the packet. It is not
# part of any behaviour's definition - it is ordinary IPv6 forwarding - but it is
# observable at every hop and gives a hop count derived independently of the
# destination-address progression, so it is carried here as a rule of its own.
FORWARDING_RULES = {"hop_limit": DECREMENT}

# One entry per behaviour this laboratory installs. `carrier` says whether the
# behaviour forwards the packet onward inside the SR domain (and so must leave a
# routing header behind it) or terminates the program.
BEHAVIOURS = {
    "uN": {
        "encoding": "NEXT-CSID",
        "reference": "RFC 9800 4.1.1",
        "terminates": False,
        "rules": {
            "ipv6_destination": CSID_DESTINATION,
            "segments_left": CSID_SEGMENTS_LEFT,
            "segment_list": UNCHANGED,
            "last_entry": UNCHANGED,
            "srh_present": UNCHANGED,
            "ipv6_source": UNCHANGED,
            "payload_length": UNCHANGED,
        },
    },
    "uA": {
        "encoding": "NEXT-CSID",
        "reference": "RFC 9800 4.1.2",
        "terminates": False,
        "rules": {
            "ipv6_destination": CSID_DESTINATION,
            "segments_left": CSID_SEGMENTS_LEFT,
            "segment_list": UNCHANGED,
            "last_entry": UNCHANGED,
            "srh_present": UNCHANGED,
            "ipv6_source": UNCHANGED,
            "payload_length": UNCHANGED,
        },
    },
    "End": {
        "encoding": "uncompressed",
        "reference": "RFC 8986 4.1",
        "terminates": False,
        "rules": {
            "ipv6_destination": INDEXED,
            "segments_left": DECREMENT,
            "segment_list": UNCHANGED,
            "last_entry": UNCHANGED,
            "srh_present": UNCHANGED,
            "ipv6_source": UNCHANGED,
            "payload_length": UNCHANGED,
        },
    },
    "End.X": {
        "encoding": "uncompressed",
        "reference": "RFC 8986 4.2",
        "terminates": False,
        "rules": {
            "ipv6_destination": INDEXED,
            "segments_left": DECREMENT,
            "segment_list": UNCHANGED,
            "last_entry": UNCHANGED,
            "srh_present": UNCHANGED,
            "ipv6_source": UNCHANGED,
            "payload_length": UNCHANGED,
        },
    },
    "H.Encaps": {
        "encoding": "any",
        "reference": "RFC 8986 5.1",
        "terminates": False,
        # Encapsulation replaces the outer header wholesale, so almost nothing
        # is constrained to carry across it. What *is* constrained is that a
        # routing header must appear where there was none, and that the packet
        # must grow - both checked, neither assumed.
        "rules": {
            "srh_present": "APPEARS",
            "packet_length": "GROWS",
            "ipv6_destination": UNCONSTRAINED,
            "segments_left": UNCONSTRAINED,
            "segment_list": UNCONSTRAINED,
        },
    },
    "End.DX6": {
        "encoding": "any",
        "reference": "RFC 8986 4.6",
        "terminates": True,
        # The defining observation of a decapsulation is the routing header
        # ceasing to exist and the packet shrinking. Both are directly visible.
        "rules": {
            "srh_present": REMOVED,
            "segments_left": REMOVED,
            "segment_list": REMOVED,
            "packet_length": "SHRINKS",
            "ipv6_destination": UNCONSTRAINED,
        },
    },
    "End.DT6": {
        "encoding": "any",
        "reference": "RFC 8986 4.4",
        "terminates": True,
        "rules": {
            "srh_present": REMOVED,
            "segments_left": REMOVED,
            "segment_list": REMOVED,
            "packet_length": "SHRINKS",
            "ipv6_destination": UNCONSTRAINED,
        },
    },
}


def behaviour_names():
    """Every behaviour this model can express an expectation for."""
    return sorted(BEHAVIOURS)


def rules_for(behaviour):
    """The per-field rules of one behaviour, plus the forwarding rules.

    An unknown behaviour yields no rules rather than an error. That is
    deliberate: a laboratory may install a behaviour this model has not been
    taught, and the correct response is to report every field as undetermined
    rather than to fail the run or to invent an expectation for it.
    """
    entry = BEHAVIOURS.get(behaviour)
    if entry is None:
        return {}
    rules = dict(FORWARDING_RULES)
    rules.update(entry["rules"])
    return rules


def is_known(behaviour):
    """Whether an expectation can be formed for this behaviour at all."""
    return behaviour in BEHAVIOURS


def expected_value(rule, field_name, before, block=None, node_len=16):
    """The value a field must hold after execution, or a sentinel.

    Returns a pair (kind, value):

        ("VALUE", v)      the field must equal v
        ("ABSENT", None)  the field must not be present
        ("PRESENT", None) the field must be present, value unconstrained
        ("GROWS", None) / ("SHRINKS", None)  ordered comparison against before
        ("FREE", None)    nothing is required of this field

    `before` is the observation entering the node. Only the fields the rule
    needs are read from it, so a rule that constrains nothing never touches the
    observed state - which keeps expectation independent of observation.
    """
    if rule == UNCHANGED:
        return ("VALUE", before.get(field_name))

    if rule == DECREMENT:
        value = before.get(field_name)
        if value is None:
            return ("FREE", None)
        return ("VALUE", value - 1)

    if rule in (CSID_DESTINATION, CSID_SEGMENTS_LEFT):
        exhausted = carrier_exhausted(before.get("ipv6_destination"))
        if exhausted is None:
            return ("FREE", None)
        if exhausted:
            # Container spent: the endpoint behaves as an uncompressed one,
            # taking the next segment from the SRH and decrementing SL.
            fallback = INDEXED if rule == CSID_DESTINATION else DECREMENT
            return expected_value(fallback, field_name, before)
        # Container still holds uSIDs: shift the carrier, leave the SRH alone.
        forward = SHIFTED if rule == CSID_DESTINATION else UNCHANGED
        return expected_value(forward, field_name, before)

    if rule == SHIFTED:
        carrier = before.get("ipv6_destination")
        if not carrier:
            return ("FREE", None)
        try:
            return ("VALUE", shift_carrier(carrier))
        except ValueError:
            # An address the arithmetic cannot parse is a finding for the caller
            # to report, not an expectation to invent.
            return ("FREE", None)

    if rule == INDEXED:
        segments = before.get("segment_list")
        left = before.get("segments_left")
        if not segments or left is None or left < 1:
            return ("FREE", None)
        # RFC 8986: the list is stored in reverse, so the next destination is the
        # entry the decremented Segments Left indexes.
        index = left - 1
        if index >= len(segments):
            return ("FREE", None)
        return ("VALUE", segments[index])

    if rule == REMOVED:
        return ("ABSENT", None)

    if rule == "APPEARS":
        return ("PRESENT", None)

    if rule in ("GROWS", "SHRINKS"):
        return (rule, before.get(field_name))

    return ("FREE", None)


def carrier_exhausted(destination, block_len=32, node_len=16):
    """Whether the uSID container in `destination` holds nothing after the active uSID.

    The Argument is the part of the destination below the Locator-Block and the
    active uSID. RFC 9800 reserves the uSID value 0 as the end-of-container
    marker, so an Argument of zero means the container is spent and the next
    instruction must come from the SRH instead of from the address.

    Returns None when the address cannot be parsed, so that the caller declines
    to form an expectation rather than inventing one.
    """
    import ipaddress
    try:
        value = int(ipaddress.IPv6Address(str(destination).strip()))
    except (ValueError, TypeError, AttributeError):
        return None
    argument_bits = 128 - block_len - node_len
    if argument_bits <= 0:
        return True
    return (value & ((1 << argument_bits) - 1)) == 0


def active_instruction(observation, block=None):
    """The instruction a packet is currently executing, and how that is known.

    Under a compressed encoding the active uSID is decoded out of the
    destination address using the declared locator geometry, so it is INFERRED -
    the bits are observed but their interpretation depends on configuration.
    Under an uncompressed encoding the active segment is read straight out of the
    segment list, so it is DIRECT.

    Returns (value, evidence_class, kind) where kind is "usid" or "sid".
    """
    from models.observation import DIRECT, INFERRED, MISSING, NOT_APPLICABLE

    destination = observation.get("ipv6_destination")

    if block:
        usid = active_usid_in_block(destination, block)
        if usid is not None:
            return (usid, INFERRED, "usid")

    if observation.get("srh_present"):
        segments = observation.get("segment_list")
        left = observation.get("segments_left")
        if segments and left is not None and 0 <= left < len(segments):
            return (segments[left], DIRECT, "sid")

    if observation.evidence_of("srh_present") == NOT_APPLICABLE:
        return (None, NOT_APPLICABLE, None)
    return (None, MISSING, None)
