#!/usr/bin/env python3
"""Observation reporting - turn Stage 2 evidence into four thesis reports.

    read evidence files   (evidence_sources: detects which file holds what)
        -> control plane report      configuration and forwarding state
        -> data plane report         packet-level execution
        -> observation report        what the framework itself observed
        -> characterization summary  what the run as a whole showed

Every report is printed as a table and written to results/ as CSV and Excel.
This program classifies and summarises evidence; it never edits it, and it does
not decide whether what was observed was correct.

Usage:
    python3 observation_reports.py
    python3 observation_reports.py --evidence-dir <dir> --results-dir <dir>
"""

import argparse
import sys
from pathlib import Path

import pandas as pd

import report_sections
from evidence_sources import discover_sources, records_for

# The families the reports read, and what each one contributes.
REQUIRED_FAMILIES = {
    "kernel": "control plane report",
    "packet": "data plane report",
    "srv6": "data plane report",
    "capture": "observation report",
}

# Report name -> file stem used for the CSV and the Excel sheet.
REPORT_ORDER = (
    ("Control Plane Report", "control_plane"),
    ("Data Plane Report", "data_plane"),
    ("Observation Report", "observation"),
    ("Characterization Summary", "characterization"),
)

DEFAULT_TERMINAL_ROWS = 20
DEFAULT_COLUMN_WIDTH = 34


# ---------------------------------------------------------------------------
# Paths and arguments
# ---------------------------------------------------------------------------


def resolve_paths(evidence_override, results_override):
    """Work out where the evidence is read from and where results are written."""
    script_dir = Path(__file__).resolve().parent
    repo_root = script_dir.parents[1]

    if evidence_override:
        evidence_dir = Path(evidence_override).resolve()
    else:
        evidence_dir = repo_root / "scripts" / "stage2" / "evidence"

    if results_override:
        results_dir = Path(results_override).resolve()
    else:
        results_dir = script_dir / "results"

    return evidence_dir, results_dir


def parse_args():
    parser = argparse.ArgumentParser(
        description="Build Control Plane, Data Plane, Observation and Characterization "
        "reports from Stage 2 evidence."
    )
    parser.add_argument("--evidence-dir", help="Directory holding the Stage 2 evidence files.")
    parser.add_argument("--results-dir", help="Directory for the CSV and Excel outputs.")
    parser.add_argument(
        "--max-rows",
        type=int,
        default=DEFAULT_TERMINAL_ROWS,
        help="Rows to print per table (0 prints every row). Exports always hold every row.",
    )
    parser.add_argument(
        "--column-width",
        type=int,
        default=DEFAULT_COLUMN_WIDTH,
        help="Character width a printed cell is shortened to.",
    )
    parser.add_argument("--no-print", action="store_true", help="Export only, print no tables.")
    return parser.parse_args()


# ---------------------------------------------------------------------------
# Terminal output
# ---------------------------------------------------------------------------


def shorten(value, width):
    """Shorten one cell so wide fields (segment lists) keep the table readable."""
    text = str(value)
    if width and len(text) > width:
        return text[: width - 3] + "..."
    return text


def print_heading(title):
    print()
    print("=" * 78)
    print(title.upper())
    print("=" * 78)


def print_table(title, frame, max_rows, column_width):
    """Print one report as a plain, aligned table."""
    print_heading(title)

    if frame.empty:
        print("(no rows - the evidence for this report was not available)")
        return

    shown = frame if not max_rows or len(frame) <= max_rows else frame.head(max_rows)
    display = shown.map(lambda value: shorten(value, column_width))

    print(display.to_string(index=False))
    if len(shown) < len(frame):
        print("... %d of %d rows shown (the exported files hold all of them)" % (len(shown), len(frame)))
    else:
        print("%d row(s)" % len(frame))


# ---------------------------------------------------------------------------
# Exporting
# ---------------------------------------------------------------------------


def export_reports(reports, results_dir):
    """Write every report to results/ as CSV, plus one Excel workbook of sheets."""
    results_dir.mkdir(parents=True, exist_ok=True)
    written = []

    for title, stem in REPORT_ORDER:
        frame = reports[title]

        csv_path = results_dir / ("%s.csv" % stem)
        frame.to_csv(csv_path, index=False)
        written.append(csv_path)

        excel_path = results_dir / ("%s.xlsx" % stem)
        frame.to_excel(excel_path, index=False, sheet_name=stem[:31])
        written.append(excel_path)

    # One workbook with all four reports makes the set easy to hand over.
    combined_path = results_dir / "observation_reports.xlsx"
    with pd.ExcelWriter(combined_path, engine="openpyxl") as writer:
        for title, stem in REPORT_ORDER:
            reports[title].to_excel(writer, index=False, sheet_name=stem[:31])
    written.append(combined_path)

    return written


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def describe_sources(sources, skipped, warnings):
    """Report which input file was recognised as which evidence family."""
    print_heading("Evidence sources")

    if not sources:
        print("(no recognisable evidence files were found)")

    for family in sorted(sources):
        source = sources[family]
        print(
            "%-8s <- %-24s %6d record(s)"
            % (family, ", ".join(source.file_names), len(source))
        )
        if source.unreadable_lines:
            warnings.append(
                "%d unreadable line(s) in %s" % (source.unreadable_lines, ", ".join(source.file_names))
            )

    for family, purpose in sorted(REQUIRED_FAMILIES.items()):
        if family not in sources:
            warnings.append("no %s evidence found; the %s will be reduced" % (family, purpose))

    for name in skipped:
        warnings.append("ignored %s: it holds no recognisable evidence record" % name)

    return "%d file(s), %d family(ies)" % (
        sum(len(source.paths) for source in sources.values()),
        len(sources),
    )


def build_reports(sources, sources_summary, warnings):
    """Run every section builder over the loaded evidence."""
    kernel_records = records_for(sources, "kernel")
    packet_records = records_for(sources, "packet")
    srv6_records = records_for(sources, "srv6")
    capture_records = records_for(sources, "capture")

    # Stage 1: configuration and forwarding state, as each node reported it.
    control_df = report_sections.build_control_plane(kernel_records)

    # Stage 2: the packets themselves, joined with their SRH view.
    data_df = report_sections.build_data_plane(packet_records, srv6_records)

    # Stage 3: what the observation framework itself managed to capture.
    observation_df = report_sections.build_observation(
        capture_records, packet_records, srv6_records
    )

    # Stage 4: the run summarised, built from the three tables above.
    characterization_df = report_sections.build_characterization(
        sources_summary,
        control_df,
        data_df,
        observation_df,
        packet_records,
        srv6_records,
        warnings,
    )

    return {
        "Control Plane Report": control_df,
        "Data Plane Report": data_df,
        "Observation Report": observation_df,
        "Characterization Summary": characterization_df,
    }


def main():
    args = parse_args()
    warnings = []

    try:
        evidence_dir, results_dir = resolve_paths(args.evidence_dir, args.results_dir)
        print("Evidence directory: %s" % evidence_dir)
        print("Results directory:  %s" % results_dir)

        # Load every evidence file and decide what each one holds.
        sources, skipped = discover_sources(evidence_dir)
        sources_summary = describe_sources(sources, skipped, warnings)

        # Build the four reports.
        reports = build_reports(sources, sources_summary, warnings)

        # Show them, then write them out.
        if not args.no_print:
            for title, _ in REPORT_ORDER:
                print_table(title, reports[title], args.max_rows, args.column_width)

        written = export_reports(reports, results_dir)

        print_heading("Exported files")
        for path in written:
            print(path)

        if warnings:
            print_heading("Warnings")
            for warning in warnings:
                print("- %s" % warning)

        return 0

    except (FileNotFoundError, OSError, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
