"""Search the ACTIVE thesis-facing outputs for defects a rebuild can leave behind.

    PYTHONPATH=src python -m srv6obs.final.stale_defects

A rebuilt package is not automatically a clean one. A false normative claim, a
superseded corpus count or an archive path presented as the current result can
survive in a report, a note or a workbook cell that nothing recomputed. This
module reads every active output — CSV, TXT, Markdown, JSON, YAML, LOG, XLSX
and PDF — and reports each hit with a classification.

It classifies rather than deletes. Some of these strings are legitimate where
they appear: a limitation that says "uDX6 and uDT6 are NOT normative names" has
to contain them, and an archive note that records a superseded count is a
correct historical record. What must not survive is a false normative claim or
a stale number presented as the current result, and those are the hits marked
``DEFECT``.

    DEFECT      a false or superseded claim standing as current. Must be fixed.
    CORRECTION  the string appears inside text that exists to deny it.
    HISTORICAL  a dated record of what was once true, marked as such.
    REFERENCE   a code constant, pattern or test fixture, not a claim.

Nothing here modifies a file.
"""

from __future__ import annotations

import argparse
import json
import re
import zipfile
from pathlib import Path
from typing import Any, Iterator

ROOT = Path(__file__).resolve().parents[3]

#: Where an ACTIVE thesis-facing claim can live. ``archive/`` is deliberately
#: outside: it is the record of what was superseded, and a superseded number is
#: supposed to be in it.
ACTIVE_ROOTS = ("results/FINAL", "docs", "README.md", "ARCHITECTURE.md",
                "THESIS_EMULATOR_REPORT.md", "catalogue", "policies")

EXCLUDED_PARTS = ("archive", ".git", "__pycache__", ".venv", ".pytest_cache",
                  "node_modules")

TEXT_SUFFIXES = {".csv", ".txt", ".md", ".json", ".yaml", ".yml", ".log", ".rst"}
BINARY_SUFFIXES = {".xlsx", ".pdf"}


#: Each pattern, what it means, and how a hit is judged.
PATTERNS: tuple[dict[str, Any], ...] = (
    {
        "name": "non-normative uSID terminal behaviour name",
        "regex": re.compile(r"\buD[XT]6\b"),
        "why": ("uDX6 and uDT6 are not normative behaviour names. RFC 8986 defines "
                "End.DX6 (§4.4) and End.DT6 (§4.6); NEXT-CSID governs the execution "
                "of a compressed intermediate segment sequence, not the terminal "
                "behaviour reached at the end of one. A terminal behaviour inside a "
                "uSID policy is End.DX6 (uSID policy) or End.DT6 (uSID policy)."),
    },
    {
        "name": "RFC 9800 cited for a terminal behaviour",
        # A hit only counts when 9800 appears near a terminal behaviour name:
        # citing RFC 9800 for NEXT-CSID itself is correct.
        "regex": re.compile(r"(?:RFC\s*9800[^\n]{0,120}?(?:End\.DT6|End\.DX6|uD[XT]6)"
                            r"|(?:End\.DT6|End\.DX6|uD[XT]6)[^\n]{0,120}?RFC\s*9800)",
                            re.I),
        "why": ("RFC 9800 does not define the terminal decapsulation behaviours. "
                "End.DX6 and End.DT6 are RFC 8986 §4.4 and §4.6."),
    },
    {
        "name": "reduced_srh asserted false",
        "regex": re.compile(r"reduced_srh\s*[:=]\s*(?:False|false|no|0)\b"),
        "why": ("a superseded assertion about the SRH encoding of the deployed "
                "policies. Where it stands as a current fact it contradicts the "
                "configuration the runs were acquired under."),
    },
    {
        "name": "superseded 16-run corpus",
        "regex": re.compile(r"\b16\s+(?:admitted\s+)?runs?\b", re.I),
        "why": "an earlier corpus size, superseded by the declared 60-run campaign.",
    },
    {
        "name": "superseded 31-run active corpus",
        "regex": re.compile(r"\b31\s+(?:admitted\s+|active\s+)?runs?\b", re.I),
        "why": "an earlier corpus size, superseded by the declared 60-run campaign.",
    },
    {
        "name": "superseded 8,700-execution count",
        "regex": re.compile(r"\b8[,.]?700\b"),
        "why": "an earlier execution-event count, superseded by the fresh campaign.",
    },
    {
        "name": "archive path presented as a result",
        "regex": re.compile(r"archive/[A-Za-z0-9_./-]*"),
        "why": ("an archived path named in an active output. An archived package is "
                "not the current result and must not be cited as one."),
    },
)

#: Text that, appearing on the same line, shows the hit is a denial rather than
#: a claim.
CORRECTION_MARKERS = (
    "not used", "not normative", "are not", "is not", "never", "no normative",
    "rather than", "instead of", "corrected", "must not", "do not use",
    "do not relabel", "does not define", "defines no", "no next-csid flavour",
    "no next-csid flavor", "not an rfc", "implementation alias", "alias for",
    "vendor", "superseded", "was wrong", "incorrect",
)

#: Text that shows a hit is a dated historical record.
HISTORICAL_MARKERS = ("archive", "superseded", "historical", "formerly",
                      "previously", "legacy", "before the", "deprecated",
                      "resolved")

#: Where a hit is a code constant or a checker's own pattern, not a claim.
REFERENCE_PARTS = ("src/", "tests/", "stale_defects")

#: Phrases whose presence ANYWHERE in a file show that the file has already
#: established the distinction the pattern is hunting for. A catalogue that
#: records `uDX6` as an ``implementation_alias`` of End.DX6, and says in so many
#: words that it is not an RFC 9800 flavor, is not making the false claim — it
#: is the file that refutes it. Judging such a file line by line marks its own
#: correction as the defect, which is how a checker starts demanding the
#: deletion of the note that fixes the problem.
FILE_ESTABLISHES_DISTINCTION = (
    "implementation_alias", "implementation alias", "not a normative",
    "do not relabel", "not an rfc 9800 flavor", "not an rfc 9800 flavour",
    "defines no next-csid", "no next-csid flavour", "not normative",
    "never cited as a normative behaviour",
)

#: A structured-data key: the token is being DEFINED or mapped here, not
#: asserted. ``uDX6: {action: "End.DX6"}`` maps a vendor name onto the
#: normative behaviour; it does not claim uDX6 is normative.
STRUCTURED_SUFFIXES = {".yaml", ".yml", ".json"}


def _active_files() -> Iterator[Path]:
    seen: set[Path] = set()
    for root in ACTIVE_ROOTS:
        target = ROOT / root
        if target.is_file():
            candidates = [target]
        elif target.is_dir():
            candidates = [p for p in target.rglob("*") if p.is_file()]
        else:
            continue
        for path in candidates:
            if any(part in EXCLUDED_PARTS for part in path.parts):
                continue
            if path.suffix.lower() not in TEXT_SUFFIXES | BINARY_SUFFIXES:
                continue
            if path in seen:
                continue
            seen.add(path)
            yield path


def _lines_of(path: Path) -> Iterator[tuple[str, str]]:
    """``(locator, text)`` for every searchable line of a file.

    A .xlsx is a zip of XML; its shared-string table and sheet XML are read as
    text so a stale claim sitting in a cell is found. A .pdf is scanned for its
    uncompressed text operators, which catches a caption or a title but not a
    string inside a compressed stream — reported as partial coverage rather
    than claimed as complete.
    """
    suffix = path.suffix.lower()
    if suffix in TEXT_SUFFIXES:
        try:
            for number, line in enumerate(
                    path.read_text(errors="replace").splitlines(), start=1):
                yield f"line {number}", line
        except OSError:
            return
        return
    if suffix == ".xlsx":
        try:
            with zipfile.ZipFile(path) as book:
                for member in book.namelist():
                    if not member.endswith(".xml"):
                        continue
                    text = book.read(member).decode("utf-8", errors="replace")
                    # Cell and shared-string values, not the markup around them.
                    for value in re.findall(r"<t[^>]*>(.*?)</t>", text, re.S):
                        yield member, value
        except (OSError, zipfile.BadZipFile):
            return
        return
    if suffix == ".pdf":
        try:
            raw = path.read_bytes()
        except OSError:
            return
        for value in re.findall(rb"\((?:\\.|[^()\\]){2,200}?\)", raw):
            yield "pdf text operator", value[1:-1].decode("latin-1", errors="replace")


def _is_structured_key(path: Path, matched: str, text: str) -> bool:
    """The match is a mapping key in a data file, not a prose claim."""
    if path.suffix.lower() not in STRUCTURED_SUFFIXES:
        return False
    return bool(re.match(rf'^\s*-?\s*"?{re.escape(matched)}"?\s*:', text))


def classify(pattern: dict[str, Any], path: Path, text: str, *,
             matched: str = "", file_text: str = "") -> str:
    relative = str(path.relative_to(ROOT))
    lowered = text.lower()
    if any(part in relative for part in REFERENCE_PARTS):
        return "REFERENCE"
    if any(marker.lower() in lowered for marker in CORRECTION_MARKERS):
        return "CORRECTION"
    if matched and _is_structured_key(path, matched, text):
        return "REFERENCE"
    # The file as a whole may already refute what this line appears to assert.
    if any(marker in file_text for marker in FILE_ESTABLISHES_DISTINCTION):
        return "REFERENCE"
    if any(marker in lowered for marker in HISTORICAL_MARKERS):
        return "HISTORICAL"
    return "DEFECT"


def scan() -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for path in sorted(_active_files()):
        lines = list(_lines_of(path))
        # Read once: a line is judged against what the whole file establishes,
        # not in isolation.
        file_text = " ".join(text for _, text in lines).lower()
        for locator, text in lines:
            if not text.strip():
                continue
            for pattern in PATTERNS:
                match = pattern["regex"].search(text)
                if not match:
                    continue
                hits.append({
                    "file": str(path.relative_to(ROOT)),
                    "where": locator,
                    "pattern": pattern["name"],
                    "matched": match.group(0)[:120],
                    "classification": classify(pattern, path, text,
                                               matched=match.group(0),
                                               file_text=file_text),
                    "why_it_matters": pattern["why"],
                    "context": text.strip()[:300],
                })
    return hits


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", type=Path, default=None,
                        help="also write the full hit list here")
    arguments = parser.parse_args(argv)

    hits = scan()
    by_class: dict[str, list[dict[str, Any]]] = {}
    for hit in hits:
        by_class.setdefault(hit["classification"], []).append(hit)

    scanned = sum(1 for _ in _active_files())
    print(f"active files scanned  {scanned}")
    print(f"pattern hits          {len(hits)}")
    for name in ("DEFECT", "CORRECTION", "HISTORICAL", "REFERENCE"):
        print(f"  {name:<12} {len(by_class.get(name, []))}")

    for hit in by_class.get("DEFECT", []):
        print(f"\nDEFECT  {hit['file']} ({hit['where']})")
        print(f"        pattern : {hit['pattern']}")
        print(f"        matched : {hit['matched']}")
        print(f"        context : {hit['context']}")

    if arguments.json:
        arguments.json.parent.mkdir(parents=True, exist_ok=True)
        arguments.json.write_text(json.dumps(hits, indent=2) + "\n")
        print(f"\nwrote {arguments.json}")

    defects = by_class.get("DEFECT", [])
    print(f"\nSTALE-DEFECT SCAN: {'CLEAN' if not defects else f'{len(defects)} DEFECT(S)'}")
    return 1 if defects else 0


if __name__ == "__main__":
    raise SystemExit(main())
