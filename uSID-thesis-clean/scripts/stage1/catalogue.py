#!/usr/bin/env python3

"""Stage 1 - the RFC behaviour catalogue, and lookups into it.

`behaviour_catalogue.yaml` is the reference layer: every RFC 8986 endpoint
behaviour and every RFC 9800 compressed form, with its IANA codepoint, its SID
structure and the section it is defined in. This module is the only place that
knows the catalogue's shape.

It is separated from the collectors because it answers a different kind of
question. A collector asks "what does this lab declare?"; this module asks "what
does the RFC say that means?" - and the second answer is the same whichever lab
is being read.
"""

import re
import sys
from pathlib import Path

_SCRIPTS_ROOT = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_ROOT))

from common.documents import read_mapping  # noqa: E402

UNKNOWN_BEHAVIOUR = {
    "forwards_carrier": False,
    "binds_interface": True,
    "specification": None,
}

# The two compressed-encoding flavors from RFC 9800. The keys are how iproute2
# spells them; the values are how the catalogue records them in its
# "compression" field. Other flavors (PSP, USP, USD) are catalogue entries of
# their own but do not select a different behaviour entry.
CSID_COMPRESSION = {
    "next-csid": "NEXT-CSID",
    "replace-csid": "REPLACE-CSID",
}


# ----- Helpers -----

def load_catalogue(catalogue_file):
    """Read the catalogue YAML and return its four parts."""
    data = read_mapping(catalogue_file, "Behaviour catalogue", error=ValueError)

    catalogue = data.get("catalogue")
    if catalogue is None:
        catalogue = {}

    terminology = data.get("terminology")
    if terminology is None:
        terminology = {}

    observation_aspects = data.get("observation_aspects")
    if observation_aspects is None:
        observation_aspects = []

    encoding_notes = data.get("encoding_notes")
    if encoding_notes is None:
        encoding_notes = {}

    return catalogue, terminology, observation_aspects, encoding_notes


def behaviour_reference(behaviour, catalogue):
    """Return the catalogue entry for a behaviour, or the unknown default."""
    entry = catalogue.get(behaviour)
    if isinstance(entry, dict):
        return entry
    return UNKNOWN_BEHAVIOUR


# A compressed-encoding entry titles itself "<base> with <FLAVOR> flavor",
# and may put a long name in parentheses. That title is what an iproute2
# "action <base> flavors <flavor>" route declares.
COMPRESSED_TITLE_REGEX = re.compile(
    r"^(?P<base>\S+)(?: \([^)]*\))? with (?P<flavor>NEXT-CSID|REPLACE-CSID) flavor$")


def build_compressed_index(catalogue):
    """Build a lookup: (behaviour, CSID flavor) -> compressed catalogue name.

    We read this from the catalogue instead of hard-coding it, so a behaviour
    gains its compressed form as soon as the catalogue records one.
    """
    index = {}
    for name in catalogue:
        entry = catalogue[name]
        if not isinstance(entry, dict):
            continue

        compression = entry.get("compression")
        # Only keep entries whose compression is one of the two CSID flavors.
        if compression not in CSID_COMPRESSION.values():
            continue

        title = entry.get("title")
        if title is None:
            title = ""
        match = COMPRESSED_TITLE_REGEX.match(title)
        if match and match.group("flavor") == compression:
            base_name = match.group("base")
            index[(base_name, compression)] = name
    return index


def canonical_behaviour(action, flavors, compressed_index):
    """Return the catalogue entry an 'action ... flavors ...' route declares.

    A CSID flavor names a different behaviour (End with NEXT-CSID is uN, not
    End), so the flavor decides which entry the declared SID is read against.
    PSP, USP and USD do not change the entry.
    """
    for flavor in flavors:
        compression = CSID_COMPRESSION.get(flavor)
        if compression is not None:
            key = (action, compression)
            if key in compressed_index:
                return compressed_index[key]
    return action


def declared_flavor_entries(flavors, catalogue):
    """Return the non-CSID flavors a SID declares (PSP/USP/USD) as a list."""
    named = []
    for flavor in flavors:
        name = flavor.upper()
        entry = behaviour_reference(name, catalogue)
        if entry.get("kind") == "flavor":
            named.append(name)
    return named


def forwards_carrier(behaviour, catalogue):
    """Return True if the behaviour hands the packet on inside the encapsulation."""
    if not behaviour:
        return False
    entry = behaviour_reference(behaviour, catalogue)
    if entry.get("forwards_carrier"):
        return True
    return False


