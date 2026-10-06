"""The experiment identity of a run, declared once and never re-inferred.

Why this module exists
----------------------

Experiment identity used to be *inferred from the output directory path*::

    experiment = next((p for p in run_dir.parts
                       if p.startswith("EXP") and p[3:].isdigit()), None)

The results tree is policy-centric (``results/P01/run_001``), so that
expression matched nothing on every real run.  The generator therefore stamped
:data:`srv6obs.probe.EXPERIMENT_UNSET` (``EXP0``) into every pre-transmission
traffic manifest and into every PacketID, while derived tables were later
labelled ``E1`` by hand.  That is a provenance break: the raw manifest and the
result disagreed about which experiment the packets belonged to.

The fix is not to relabel derived data.  It is to make experiment identity a
*declared* fact of the run plan, frozen into ``run.yaml`` before the laboratory
is contacted, encoded into the probe payload of every packet, and then read
back by every downstream stage from the run's own frozen artefacts.  Path
inference survives only as a cross-check: if a run *is* filed under an
experiment tree, the declared tag must agree with it.

The chain this module exists to keep identical::

    ID_exp_run_plan = ID_exp_run_yaml = ID_exp_manifest
                    = ID_exp_observation = ID_exp_event = ID_exp_result
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from srv6obs.probe import EXPERIMENT_UNSET

#: The observation experiment this pipeline exists to run.  Declared, not
#: guessed: a run that means to be Experiment 1 says so before it transmits.
DEFAULT_EXPERIMENT = "E1"

#: A declared tag is ``E<n>`` (canonical) or ``EXP<n>`` (the legacy directory
#: spelling).  Four characters at most, because that is the width of the field
#: in the probe fingerprint — the identity has to fit on the wire.
_TAG = re.compile(r"^(?:E|EXP)\d{1,3}$")

#: Legacy: the experiment a *directory* claims.  Retained for cross-checking a
#: run that is filed under an experiment tree, never as the primary source.
_EXPERIMENT_DIR = re.compile(r"^EXP\d+$")


class IdentityError(ValueError):
    """A declared experiment identity is malformed, or a chain link disagrees."""


def normalise(tag: str | None) -> str:
    """Validate a declared experiment tag and return it unchanged.

    ``None`` becomes :data:`~srv6obs.probe.EXPERIMENT_UNSET`, which is what an
    undeclared run is called.  It is never silently upgraded to ``E1``.
    """
    if tag is None:
        return EXPERIMENT_UNSET
    tag = tag.strip()
    if not _TAG.match(tag):
        raise IdentityError(
            f"experiment tag {tag!r} is not of the form E<n> or EXP<n>")
    if len(tag) > 4:
        raise IdentityError(
            f"experiment tag {tag!r} does not fit the 4-byte probe fingerprint field")
    return tag


def declared(tag: str | None) -> bool:
    """Whether *tag* names an actual experiment, as opposed to ``EXP0``."""
    return bool(tag) and tag != EXPERIMENT_UNSET


def experiment_of_directory(run_dir: Path) -> str | None:
    """The experiment a run directory is *filed* under, or ``None``.

    This is the old inference.  It is kept only so that a run filed under an
    experiment tree can be checked against what it declares.
    """
    return next((part for part in Path(run_dir).parts
                 if _EXPERIMENT_DIR.match(part)), None)


def equivalent(first: str | None, second: str | None) -> bool:
    """Whether two spellings name the same experiment (``E1`` == ``EXP1``)."""
    def digits(tag: str | None) -> str | None:
        if not tag:
            return None
        match = re.match(r"^(?:E|EXP)(\d+)$", tag.strip())
        return str(int(match.group(1))) if match else None
    return digits(first) == digits(second) and digits(first) is not None


def resolve(declared_tag: str | None, run_dir: Path) -> str:
    """The experiment identity to stamp on a run, with the directory cross-check.

    A declared tag wins, because it is what the run plan asserts before
    anything is transmitted.  If the run is also filed under an experiment
    directory, the two must name the same experiment; disagreement is an error
    rather than a silent preference.
    """
    tag = normalise(declared_tag)
    filed = experiment_of_directory(run_dir)
    if filed and declared(tag) and not equivalent(tag, filed):
        raise IdentityError(
            f"run plan declares experiment {tag!r} but the run is filed under {filed!r}; "
            "a run is never labelled with an experiment it was not filed under")
    if filed and not declared(tag):
        return filed
    return tag


# ---------------------------------------------------------------------------
# Reading the identity back from a completed run
# ---------------------------------------------------------------------------

def _yaml(path: Path) -> dict[str, Any]:
    return (yaml.safe_load(path.read_text()) or {}) if path.is_file() else {}


def _json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text()) if path.is_file() else {}


def of_run(run_dir: Path) -> str:
    """The experiment this run declared, from its own frozen ``run.yaml``.

    Falls back to the directory only for runs written before the identity was
    declared, so historical evidence still reads back as what it actually was
    (``EXP0``) instead of being reinterpreted.
    """
    run_dir = Path(run_dir)
    document = _yaml(run_dir / "run.yaml")
    tag = document.get("experiment")
    if tag:
        return str(tag)
    return experiment_of_directory(run_dir) or EXPERIMENT_UNSET


def of_manifest(run_dir: Path) -> str:
    """The experiment the *pre-transmission* traffic manifest declared.

    This is the strongest link in the chain: it was written from the identity
    that was encoded into the probe payloads, before any packet was sent.
    """
    document = _json(Path(run_dir) / "raw" / "traffic" / "traffic_manifest.json")
    tags = {m.get("experiment") for m in document.get("manifests", []) if m.get("experiment")}
    if not tags:
        return EXPERIMENT_UNSET
    if len(tags) > 1:
        raise IdentityError(
            f"{run_dir}: traffic manifest declares more than one experiment: {sorted(tags)}")
    return str(next(iter(tags)))


def of_packet_ids(run_dir: Path) -> set[str]:
    """Every experiment tag appearing in the manifest's PacketIDs."""
    document = _json(Path(run_dir) / "raw" / "traffic" / "traffic_manifest.json")
    tags = set()
    for manifest in document.get("manifests", []):
        for packet in manifest.get("packets", []):
            packet_id = packet.get("packet_id") or ""
            if ":" in packet_id:
                tags.add(packet_id.split(":", 1)[0])
    return tags


def chain(run_dir: Path) -> dict[str, Any]:
    """The identity of every link, and whether they are the same experiment.

    Returned as data so an audit can print exactly which link broke rather than
    reporting a bare boolean.
    """
    run_dir = Path(run_dir)
    run_tag = of_run(run_dir)
    manifest_tag = of_manifest(run_dir)
    packet_tags = of_packet_ids(run_dir)
    links = {
        "run_plan": _yaml(run_dir / "run.yaml").get("experiment"),
        "run_yaml": run_tag,
        "traffic_manifest": manifest_tag,
        "packet_ids": sorted(packet_tags),
        "capture_manifest": _json(
            run_dir / "raw" / "pcaps" / "capture_manifest.json").get("experiment"),
    }
    consistent = (
        declared(run_tag)
        and equivalent(run_tag, manifest_tag)
        and packet_tags == {manifest_tag}
        and (links["capture_manifest"] is None
             or equivalent(run_tag, links["capture_manifest"]))
    )
    return {
        "run_directory": str(run_dir),
        "experiment": run_tag,
        "experiment_declared": declared(run_tag),
        "links": links,
        "consistent": bool(consistent),
    }
