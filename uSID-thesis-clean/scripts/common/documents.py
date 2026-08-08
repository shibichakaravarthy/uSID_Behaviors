"""Reading and writing the documents that join the stages.

Every stage boundary in this framework is a file, not an object: Stage 1 writes
the Observation Plan, Stage 2 the Evidence Package, Stage 3 the Verification
Report, Stage 4 the Network Program Profile. Each stage therefore ends in a
writer and begins in a reader, and before this module existed there were eight
readers and five writers, each with its own idea of what "missing", "empty" and
"not a mapping" should say.

That divergence is not cosmetic. A reader that silently accepts an empty
document hands the next stage a plan with no experiments, which surfaces much
later as an INCOMPLETE verdict with no obvious cause. Reading is uniform here so
that a malformed artefact is reported once, at the boundary that received it,
naming the file and the stage that should have produced it.

Each stage keeps its own exception type - `PlanError`, `EvidenceError`,
`ReportLoadError` - because a caller catching "the plan is bad" should not also
catch "the evidence is bad". The readers below take those types as arguments
rather than imposing one of their own.
"""

import logging
from pathlib import Path

import yaml


LOGGER = logging.getLogger(__name__)


class DocumentError(RuntimeError):
    """A stage artefact could not be read or written."""


# -- Reading -----------------------------------------------------------------


def read_mapping(path, what, error=DocumentError, schema_error=None, require=()):
    """Read a YAML document and return its root mapping.

    Args:
        path: the file to read.
        what: how to name this document in an error, e.g. "Observation plan".
        error: the exception type raised when the file cannot be read at all.
        schema_error: the exception type raised when the file read but its
            content is the wrong shape. Defaults to `error`, which is what a
            stage wants when it does not separate the two cases.
        require: top-level sections that must be present.

    Raises:
        error: the file is missing, unreadable, or not valid YAML.
        schema_error: the document is empty, is not a mapping, or is missing a
            required section.
    """
    if schema_error is None:
        schema_error = error

    path = Path(path)

    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise error(what + " not found: " + str(path)) from exc
    except OSError as exc:
        raise error(what + " cannot be read: " + str(path) + " (" + str(exc) + ")") from exc

    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise error(what + " is not valid YAML: " + str(path) + " (" + str(exc) + ")") from exc

    # An empty file parses to None. Say so plainly rather than reporting it as a
    # type error: an empty artefact usually means the stage before this one
    # failed part way through, and that is the useful thing to say.
    if document is None:
        raise schema_error(what + " is empty: " + str(path))

    if not isinstance(document, dict):
        raise schema_error(
            what + " is not a mapping (found " + type(document).__name__ + "): " + str(path)
        )

    for section in require:
        if section not in document:
            raise schema_error(what + " has no '" + section + "' section: " + str(path))

    return document


def read_first_document(path, what, error=DocumentError):
    """Read the first YAML document from a possibly multi-document file.

    Containerlab topologies are written this way; the stage artefacts are not.
    """
    path = Path(path)
    try:
        with path.open(encoding="utf-8") as handle:
            data = next(yaml.safe_load_all(handle), None)
    except FileNotFoundError as exc:
        raise error(what + " not found: " + str(path)) from exc
    except (OSError, yaml.YAMLError) as exc:
        raise error(what + " cannot be read: " + str(path) + " (" + str(exc) + ")") from exc

    if not isinstance(data, dict):
        raise error(what + " does not contain a mapping: " + str(path))
    return data


# -- Tolerant readers --------------------------------------------------------
#
# The stage artefacts are generated, so their shape is usually right. "Usually"
# is not "always": a hand-edited report, or one from an older version of the
# framework, can carry a string where a list belongs. These coerce rather than
# crash, and say what they ignored, so a partially-readable artefact still
# yields the parts that are readable.


def as_mapping(value, context):
    """`value` as a mapping, or an empty one."""
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    LOGGER.warning("%s: expected a mapping, found %s - ignored", context, type(value).__name__)
    return {}


def as_sequence(value, context):
    """`value` as a list, or an empty one."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    LOGGER.warning("%s: expected a list, found %s - ignored", context, type(value).__name__)
    return []


def as_text(value, context, default=""):
    """`value` as trimmed text, or `default` when it carries nothing."""
    if value is None:
        return default
    if isinstance(value, str):
        trimmed = value.strip()
        if trimmed == "":
            return default
        return trimmed
    LOGGER.debug("%s: expected text, found %s - coerced", context, type(value).__name__)
    return str(value)


def as_text_list(value, context):
    """The textual entries of `value`, skipping those that carry nothing."""
    result = []
    index = 0
    for entry in as_sequence(value, context):
        entry_text = as_text(entry, context + "[" + str(index) + "]")
        if entry_text:
            result.append(entry_text)
        index = index + 1
    return tuple(result)


def as_mapping_list(value, context):
    """The mapping entries of `value`, skipping those that are not mappings."""
    result = []
    index = 0
    for entry in as_sequence(value, context):
        entry_mapping = as_mapping(entry, context + "[" + str(index) + "]")
        if entry_mapping:
            result.append(entry_mapping)
        index = index + 1
    return result


def first_present(record, keys, default=None):
    """The first of `keys` that `record` actually carries.

    Evidence records have been written by more than one generation of the
    exporter, so a field can appear under more than one name.
    """
    for key in keys:
        if key in record and record[key] is not None:
            return record[key]
    return default


# -- Writing -----------------------------------------------------------------
#
# One serialisation setting for every artefact: key order preserved (these
# documents are read by people as well as by the next stage, and alphabetical
# order would scatter the provenance header), block style, and a width wide
# enough that an IPv6 segment list is not wrapped mid-address.


YAML_WIDTH = 100


def write_text(path, text, error=DocumentError):
    """Write `text` to `path`, creating the parent directory if needed."""
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise error("could not write " + str(path) + ": " + str(exc)) from exc
    LOGGER.info("wrote %s", path)
    return path


def write_yaml(path, document, error=DocumentError):
    """Serialise `document` to `path`, preserving key order."""
    text = yaml.safe_dump(
        document, sort_keys=False, default_flow_style=False, width=YAML_WIDTH
    )
    return write_text(path, text, error=error)


def write_json_lines(path, heading, records, error=DocumentError):
    """Write one JSON object per line, under a two-line comment header.

    Used for the Stage 2 evidence files, which are line-oriented so that a
    capture of any size can be read, filtered and joined with standard tools
    without loading the whole file.
    """
    import json

    lines = [
        "# " + heading,
        "# Format: one JSON object per following line (JSON Lines).",
    ]
    for record in records:
        lines.append(json.dumps(record, sort_keys=True, separators=(",", ":")))

    return write_text(path, "\n".join(lines) + "\n", error=error)


# -- Provenance --------------------------------------------------------------


def relative_to(path, base):
    """`path` expressed under `base` when it lies there, else unchanged.

    Artefacts record where their inputs came from. A repository-relative path
    stays meaningful when the run directory is archived or moved; an absolute
    one names a machine that may not exist any more.
    """
    try:
        return str(Path(path).resolve().relative_to(base))
    except ValueError:
        return str(path)


def timestamp():
    """Now, to the second, with the local offset stated."""
    from datetime import datetime

    return datetime.now().astimezone().isoformat(timespec="seconds")


def provenance(stage, produced_by, inputs, note, **extra):
    """The header block every stage artefact opens with.

    Four questions, answered the same way in all four artefacts: which stage
    produced this, which module did it, what did it read, and what may the
    reader conclude from it. `note` is the last of those and is not optional -
    it is where each stage states the boundary of its own claim.
    """
    block = {
        "stage": stage,
        "produced_by": produced_by,
        "inputs": inputs,
        "generated": timestamp(),
    }
    block.update(extra)
    block["note"] = note
    return block
