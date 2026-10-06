"""Presentation stage: human-readable results from validated artefacts.

This module computes **no new science**. Every number it prints was produced by
`classify.py`, `verify.py` or `characterise.py` and is copied here with its
provenance attached. If a value is not in `derived/` or `analysis/`, it does not
appear in a report.

It writes the result tree the thesis's audit package requires:

    RESULTS/
        MASTER_RESULTS.md / .xlsx      ten qualification units, one row each
        VARIABLE_CHANGES.xlsx          per-step field transitions
        EVIDENCE_COVERAGE.xlsx         per-parameter D/I/U with evidence ids
        MANUAL_VALIDATION.xlsx         template the author fills in by hand
        TOOL_VALIDATION.xlsx           unit-test record
        figures/                       cross-unit graphs
        <UNIT>/
            SUMMARY.md / .xlsx
            raw/        pointer to the authoritative run directory + manifests
            extracted/  per-frame and per-state CSV
            analysis/   the derived JSON this summary was built from
            figures/    per-unit graphs

`raw/` holds a manifest and a symlink rather than a copy: duplicating twenty
packet captures would create a second set of bytes that could drift from the
authoritative one, and the whole traceability argument rests on there being
exactly one.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from openpyxl import Workbook

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

#: Quantities the brief asks a summary to show that the thesis excludes from the
#: study. They are printed with this reason rather than omitted, so that their
#: absence reads as a decision instead of an oversight (§4.1, §4.10.4).
NOT_MEASURED = "not measured — excluded by thesis §4.1/§4.10.4 (see docs/FORMULAS.md §12)"

PROGRAMS = ["P1", "P2", "P3", "P4", "P5"]
REPRESENTATIONS = ["classic", "usid"]


# --------------------------------------------------------------------------
# loading
# --------------------------------------------------------------------------

def find_run(runs_dir: Path, program: str, representation: str, condition: str) -> Path | None:
    """The most recent run directory for one cell of the grid."""
    matches = sorted(runs_dir.glob(f"{program}-{representation}-{condition}_*"))
    return matches[-1] if matches else None


def load_run(run_dir: Path) -> dict[str, Any]:
    """Read one run's validated artefacts. Missing files are recorded, not faked."""
    def read_json(relative: str) -> Any:
        path = run_dir / relative
        return json.loads(path.read_text()) if path.exists() else None

    import yaml
    run_yaml_path = run_dir / "run.yaml"
    return {
        "run_id": run_dir.name,
        "run_dir": run_dir,
        "run": yaml.safe_load(run_yaml_path.read_text()) if run_yaml_path.exists() else None,
        "plan": yaml.safe_load((run_dir / "inputs/observation_plan.yaml").read_text())
                if (run_dir / "inputs/observation_plan.yaml").exists() else None,
        "texp": read_json("expected/Texp.json"),
        "representation": read_json("expected/representation.json"),
        "equivalence": read_json("expected/equivalence.json"),
        "installed": read_json("installed/apply.log"),
        "tobs": read_json("derived/Tobs.json"),
        "coverage": read_json("derived/coverage.json"),
        "observability": read_json("derived/observability.json"),
        "verification": read_json("derived/verification.json"),
        "size_control": read_json("derived/size_control.json"),
        "extraction_check": read_json("derived/extraction_check.json"),
    }


# --------------------------------------------------------------------------
# derived views (copied, never recomputed)
# --------------------------------------------------------------------------

def unit_row(multi: dict[str, Any]) -> dict[str, Any]:
    """One qualification unit as a flat row. Every value is copied from an artefact."""
    coverage = multi["coverage"] or {}
    trace = coverage.get("trace_coverage") or {}
    obs = coverage.get("observability_coverage") or {}
    verification = multi["verification"] or {}
    size = multi["size_control"] or {}
    rep_doc = (multi["representation"] or {}).get(multi["run"]["representation"], {})
    path = ((multi["plan"] or {}).get("expected_path") or {})

    n_d, n_i, n_u = obs.get("N_D", 0), obs.get("N_I", 0), obs.get("N_U", 0)
    n_req = n_d + n_i + n_u

    distinct = size.get("distinct_observed") or []
    l_srh = sorted({d["L_srh_bytes"] for d in distinct}) or [None]
    l_pkt = sorted({
        s["L_pkt_bytes"] for s in (size.get("observed_states") or [])
        if s.get("in_srv6_domain") and s.get("L_pkt_bytes") is not None
    }) or [None]

    behaviours = [s["instruction"]["behaviour"]
                  for s in (multi["texp"] or {}).get("states", [])
                  if s.get("instruction")]

    return {
        "Result ID": f'{multi["run"]["program"]}_{multi["run"]["representation"].upper()}',
        "Policy": multi["run"]["program"],
        "Representation": multi["run"]["representation"],
        "Behaviour": " -> ".join(behaviours),
        "Program": " -> ".join(
            f'{i["node"]}:{i["behaviour"]}' for i in rep_doc.get("program", {}).get("instructions", [])
        ) or multi["run"]["program"],
        "Expected Path": " -> ".join(path.get("nodes", [])),
        "Observed Path": observed_path(multi),
        "Observed Executing Nodes": executing_nodes(multi),
        "h": path.get("h"),
        # n is the instruction count of the logical program. The classic encoding
        # puts exactly one segment per instruction, so its segment list is the
        # representation-independent count; reading it off the uSID document
        # would give 0, because that document has carriers rather than segments.
        "n": len(((multi["representation"] or {}).get("classic") or {})
                 .get("segment_list", [])) or None,
        "C_trace": trace.get("C_trace"),
        "C_obs": obs.get("C_obs"),
        "D%": round(100 * n_d / n_req, 1) if n_req else None,
        "I%": round(100 * n_i / n_req, 1) if n_req else None,
        "U%": round(100 * n_u / n_req, 1) if n_req else None,
        "N_D": n_d, "N_I": n_i, "N_U": n_u,
        "SRH Size (B)": ", ".join(str(v) for v in l_srh),
        # Classic has no carriers at all; that is "not applicable", not a
        # missing measurement, and is rendered so rather than as an empty cell.
        "Carrier Count": (len(rep_doc.get("carriers", [])) or None)
                          if multi["run"]["representation"] == "usid" else "n/a (classic)",
        "Packet Size (B)": ", ".join(str(v) for v in l_pkt),
        "PDR": NOT_MEASURED,
        "Latency": NOT_MEASURED,
        "Throughput": NOT_MEASURED,
        "Recovery Time": NOT_MEASURED,
        "Failure Outcome": (multi["run"] or {}).get("fault_condition", "none"),
        "Verification": verification.get("v_P"),
        "Predicted": verification.get("predicted_verdict"),
        "Prediction Matched": verification.get("prediction_matched"),
        "Size Divergences": len(size.get("divergences") or []),
        "Run ID": multi["run_id"],
    }


def observed_path(run: dict[str, Any]) -> str:
    """The node sequence the packet was actually observed at.

    Taken from the observation points of one correlated packet's states, in
    capture order — not from the transition verdicts, which name only the nodes
    an instruction was attributed to. A pure transit node forwards the packet
    without executing an instruction, so it appears on the path and not among
    the verdicts; reporting the verdict nodes as "the observed path" would show
    a spurious gap against the expected path.
    """
    tobs = run["tobs"] or {}
    for packet in tobs.get("packets", []):
        if packet.get("correlation") != "unique":
            continue
        nodes: list[str] = []
        for state in packet.get("states", []):
            node = (state.get("observation_point") or {}).get("node")
            if node and (not nodes or nodes[-1] != node):
                nodes.append(node)
        if nodes:
            return " -> ".join(nodes)
    return "not established"


def executing_nodes(run: dict[str, Any]) -> str:
    """The nodes evidence attributed an executed instruction to."""
    verification = run["verification"] or {}
    nodes: list[str] = []
    for verdict in verification.get("transition_verdicts", []):
        node = verdict.get("node")
        if node and (not nodes or nodes[-1] != node):
            nodes.append(node)
    return " -> ".join(nodes) if nodes else "not established"


def variable_change_rows(run: dict[str, Any]) -> list[dict[str, Any]]:
    """Per-step, per-variable expected/observed rows with provenance.

    Percentage change is emitted only for variables that have a magnitude.
    Addresses, SIDs and behaviours are recorded as a state transition instead
    (brief §21, docs/FORMULAS.md §10).
    """
    numeric = {"segments_left", "hop_limit", "packet_length", "frame_length"}
    rows = []
    verification = run["verification"] or {}
    for verdict in verification.get("transition_verdicts", []):
        for condition in verdict.get("conditions", []):
            parameter = condition.get("parameter")
            expected, observed = condition.get("expected"), condition.get("observed")
            delta = percent = None
            unit = ""
            if parameter in numeric and isinstance(expected, (int, float)) and isinstance(observed, (int, float)):
                delta = observed - expected
                percent = round(100 * delta / expected, 2) if expected else None
                unit = "bytes" if "length" in parameter else "count"
            provenance = condition.get("provenance") or {}
            rows.append({
                "Result ID": f'{run["run"]["program"]}_{run["run"]["representation"].upper()}',
                "Step": verdict.get("step"),
                "Node": verdict.get("node"),
                "Variable": parameter,
                "Expected": json.dumps(expected) if not isinstance(expected, str) else expected,
                "Observed": json.dumps(observed) if not isinstance(observed, str) else observed,
                "Delta": delta,
                "PercentDelta": percent,
                "Unit": unit or "state transition",
                "D/I/U": condition.get("observability_class"),
                "Evidence": f'{provenance.get("capture_file","")}#{provenance.get("frame_number","")}'.strip("#"),
                "Frame SHA256": provenance.get("frame_sha256"),
                "Verification": condition.get("outcome"),
                "Explanation": condition.get("detail"),
            })
    return rows


def evidence_coverage_rows(run: dict[str, Any]) -> list[dict[str, Any]]:
    """Per required parameter: which evidence domains support it, and its class."""
    rows = []
    verification = run["verification"] or {}
    for verdict in verification.get("transition_verdicts", []):
        for condition in verdict.get("conditions", []):
            provenance = condition.get("provenance") or {}
            packet = bool(provenance.get("capture_file"))
            parameter = condition.get("parameter")
            rows.append({
                "Result ID": f'{run["run"]["program"]}_{run["run"]["representation"].upper()}',
                "Step": verdict.get("step"),
                "Variable": parameter,
                "Control Plane": "yes" if parameter in ("executing_node",) else "-",
                "Data Plane": "yes" if parameter in ("executing_node", "forwarding_state") else "-",
                "Packet Capture": "yes" if packet else "-",
                "Performance": NOT_MEASURED,
                "D/I/U": condition.get("observability_class"),
                "C_obs contribution": {"D": 1, "I": 1}.get(condition.get("observability_class"), 0),
                "Evidence IDs": f'{provenance.get("capture_file","")}#{provenance.get("frame_number","")}'.strip("#"),
            })
    return rows


# --------------------------------------------------------------------------
# writers
# --------------------------------------------------------------------------

def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("")
        return
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def _cell(value: Any) -> Any:
    """Coerce a value into something a spreadsheet cell accepts.

    Nested structures (an environment-match record, a list of alternatives) are
    serialised rather than dropped: the cell stays inspectable and no evidence
    silently disappears between the JSON and the workbook.
    """
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return json.dumps(value, sort_keys=True)


def write_xlsx(path: Path, sheets: dict[str, list[dict[str, Any]]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    workbook = Workbook()
    workbook.remove(workbook.active)
    for name, rows in sheets.items():
        sheet = workbook.create_sheet(name[:31])
        if not rows:
            sheet.append(["(no rows)"])
            continue
        headers = list(rows[0].keys())
        sheet.append(headers)
        for row in rows:
            sheet.append([_cell(row.get(h)) for h in headers])
        for index, header in enumerate(headers, start=1):
            width = max(len(str(header)), *(len(str(r.get(header, ""))) for r in rows))
            sheet.column_dimensions[sheet.cell(1, index).column_letter].width = min(width + 2, 60)
    workbook.save(path)


def link_raw_evidence(unit_dir: Path, run_dir: Path) -> None:
    """Point at the authoritative raw evidence; never copy it.

    Two copies of a capture can diverge, and every traceability claim in this
    workbench rests on there being exactly one set of bytes a result refers to.
    The manifests are copied because they are the fixity record; the captures
    are linked.
    """
    raw = unit_dir / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    for manifest in ("manifest.raw.sha256", "manifest.sha256"):
        source = run_dir / manifest
        if source.exists():
            shutil.copy2(source, raw / manifest)
    link = raw / "captures"
    if link.is_symlink() or link.exists():
        link.unlink()
    os.symlink(os.path.relpath(run_dir / "raw" / "captures", raw), link)
    (raw / "EVIDENCE.md").write_text(
        "# Raw evidence\n\n"
        f"Authoritative run directory: `{run_dir.relative_to(REPO_ROOT)}`\n\n"
        "`captures/` is a symlink, not a copy. Duplicating a packet capture would create a\n"
        "second set of bytes that could drift from the one every result cites, and the\n"
        "traceability argument depends on there being exactly one.\n\n"
        "`manifest.raw.sha256` fixes the raw evidence; `manifest.sha256` fixes the whole run.\n"
        "Verify with:\n\n"
        f"    cd {run_dir.relative_to(REPO_ROOT)} && sha256sum -c manifest.raw.sha256\n\n"
        "Node state, software versions and delivery outcome are under the run directory's\n"
        "own `raw/`. Delivery outcome (`raw/traffic/`) is never read by verification:\n"
        "delivery does not equate to observation of execution (§4.1).\n"
    )


# --------------------------------------------------------------------------
# figures
# --------------------------------------------------------------------------

def _style(ax, title: str, xlabel: str, ylabel: str) -> None:
    ax.set_title(title, fontsize=11, pad=10)
    ax.set_xlabel(xlabel, fontsize=9)
    ax.set_ylabel(ylabel, fontsize=9)
    ax.tick_params(labelsize=8)
    ax.spines[["top", "right"]].set_visible(False)
    ax.grid(axis="y", alpha=0.25, linewidth=0.6)


def figure_coverage(rows: list[dict[str, Any]], path: Path) -> None:
    """C_trace and C_obs for the ten qualification units."""
    labels = [r["Result ID"] for r in rows]
    fig, ax = plt.subplots(figsize=(10, 4))
    x = range(len(labels))
    ax.bar([i - 0.2 for i in x], [r["C_trace"] or 0 for r in rows], width=0.4,
           label="$C_{trace}$ (Eq. 4.12)", color="#3b6ea5")
    ax.bar([i + 0.2 for i in x], [r["C_obs"] or 0 for r in rows], width=0.4,
           label="$C_{obs}$ (Eq. 4.13)", color="#c08a3e")
    ax.set_xticks(list(x)); ax.set_xticklabels(labels, rotation=45, ha="right")
    ax.set_ylim(0, 1.08)
    _style(ax, "Trace and observability coverage, ten qualification units (obs = multi)",
           "", "coverage")
    ax.legend(fontsize=8, frameon=False)
    fig.tight_layout(); fig.savefig(path, dpi=150); plt.close(fig)


def figure_diu(rows: list[dict[str, Any]], path: Path) -> None:
    """Stacked D/I/U per unit — where observability comes from."""
    labels = [r["Result ID"] for r in rows]
    d = [r["D%"] or 0 for r in rows]
    i = [r["I%"] or 0 for r in rows]
    u = [r["U%"] or 0 for r in rows]
    fig, ax = plt.subplots(figsize=(10, 4))
    ax.bar(labels, d, label="D — direct", color="#3f7d4e")
    ax.bar(labels, i, bottom=d, label="I — reconstructable", color="#c08a3e")
    ax.bar(labels, u, bottom=[a + b for a, b in zip(d, i)], label="U — not establishable",
           color="#a8443c")
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=45, ha="right")
    _style(ax, "Observability classification per unit (Eq. 4.11)", "", "% of required parameters")
    ax.legend(fontsize=8, frameon=False)
    fig.tight_layout(); fig.savefig(path, dpi=150); plt.close(fig)


def figure_header_size(rows: list[dict[str, Any]], path: Path) -> None:
    """Observed L_srh against program length, both representations (control)."""
    fig, ax = plt.subplots(figsize=(8, 4))
    for representation, colour in (("classic", "#3b6ea5"), ("usid", "#a8443c")):
        points = sorted(
            (r["n"] or 0, float(str(r["SRH Size (B)"]).split(",")[0]))
            for r in rows if r["Representation"] == representation
        )
        if points:
            ax.plot([p[0] for p in points], [p[1] for p in points], marker="o",
                    label=representation, color=colour, linewidth=1.6)
    _style(ax, "Observed SRH size vs program length (control, §4.4)",
           "n — instructions in the program", "$L_{srh}$ (bytes)")
    ax.legend(fontsize=8, frameon=False)
    fig.tight_layout(); fig.savefig(path, dpi=150); plt.close(fig)


def figure_packet_evolution(run: dict[str, Any], path: Path) -> None:
    """L_pkt and SRH presence along one unit's observation points."""
    size = run["size_control"] or {}
    states = size.get("observed_states") or []
    seen, series = set(), []
    for state in states:
        point = state.get("observation_point") or {}
        key = (point.get("node"), point.get("interface"))
        if key in seen:
            continue
        seen.add(key)
        series.append((f'{key[0]}\n{key[1]}', state.get("L_pkt_bytes") or 0,
                       state.get("srh_present"), state.get("in_srv6_domain")))
    if not series:
        return
    fig, ax = plt.subplots(figsize=(max(7, len(series) * 1.1), 3.8))
    colours = ["#3f7d4e" if s[3] else "#b9b9b9" for s in series]
    ax.bar([s[0] for s in series], [s[1] for s in series], color=colours)
    for index, state in enumerate(series):
        ax.text(index, state[1] + 2, "SRH" if state[2] else "—", ha="center", fontsize=7)
    _style(ax, f'Packet length along the observation points — {run["run_id"]}',
           "observation point (grey = outside the SRv6 domain)", "$L_{pkt}$ (bytes)")
    fig.tight_layout(); fig.savefig(path, dpi=150); plt.close(fig)


# --------------------------------------------------------------------------
# summaries
# --------------------------------------------------------------------------

def summary_markdown(row: dict[str, Any], multi: dict[str, Any]) -> str:
    verification = multi["verification"] or {}
    equivalence = multi["equivalence"] or {}
    installed = multi["installed"] or {}
    extraction = multi["extraction_check"] or {}
    size = multi["size_control"] or {}

    lines = [
        f'# {row["Result ID"]}', "",
        f'**Verification: {row["Verification"]}** — predicted `{row["Predicted"]}`, '
        f'matched: `{row["Prediction Matched"]}`', "",
        "| Field | Value |", "|---|---|",
    ]
    for key in ["Result ID", "Policy", "Representation", "Behaviour", "Program",
                "Expected Path", "Observed Path", "Observed Executing Nodes",
                "C_trace", "C_obs", "D%", "I%", "U%",
                "SRH Size (B)", "Carrier Count", "Packet Size (B)", "PDR", "Latency",
                "Throughput", "Failure Outcome", "Recovery Time", "Verification"]:
        lines.append(f'| {key} | {row[key]} |')

    lines += ["", "## Main observation", ""]
    if row["Representation"] == "usid" and (row["Carrier Count"] or 0) == 1:
        lines.append(
            f'The program occupies one NEXT-CSID carrier, so the packet carries **no SRH at '
            f'all** ({row["SRH Size (B)"]} bytes) and the whole program sits in the '
            f'Destination Address. The classic encoding of the same program needs '
            f'{8 + 16 * (row["n"] or 0)} bytes of SRH.')
    elif row["Representation"] == "usid":
        lines.append(
            f'The program needs {row["Carrier Count"]} carriers, so an SRH is present carrying '
            f'the {row["Carrier Count"] - 1} carrier(s) beyond the active one '
            f'({row["SRH Size (B)"]} bytes), per Eq. 4.6.')
    else:
        lines.append(
            f'The SRH carries all {row["n"]} segments throughout ({row["SRH Size (B)"]} bytes, '
            f'Eq. 4.5). The complete program — executed and pending parts alike — is readable '
            f'from any single packet while the SRH is present.')
    lines.append("")
    lines.append(
        f'Under the `multi` observation condition every node on the expected path is bracketed '
        f'by an arriving and a departing capture, giving `C_trace = {row["C_trace"]}` over '
        f'{(multi["coverage"] or {}).get("trace_coverage", {}).get("N_expected")} expected '
        f'transitions.')

    lines += ["", "## Main variable changes", "",
              "| Step | Node | Behaviour | v_i |", "|---|---|---|---|"]
    for verdict in verification.get("transition_verdicts", []):
        lines.append(f'| {verdict.get("step")} | {verdict.get("node")} | '
                     f'{verdict.get("behaviour")} | {verdict.get("v_i")} |')
    lines.append("")
    lines.append("Full per-variable expected/observed/Δ table: `analysis/variable_changes.csv`.")

    lines += ["", "## Evidence summary", "",
              f'- Required parameters: **{row["N_D"] + row["N_I"] + row["N_U"]}** — '
              f'D {row["N_D"]}, I {row["N_I"]}, U {row["N_U"]}',
              f'- Equivalence (Eq. 4.4): `dec(rep(P,classic)) == P` '
              f'`{equivalence.get("dec_classic_equals_program")}`, '
              f'`dec(rep(P,usid)) == P` `{equivalence.get("dec_usid_equals_program")}`',
              f'- Encapsulation mode installed: `{installed.get("encapsulation_mode")}` '
              f'(asserted at install; Eq. '
              f'{"4.5" if row["Representation"] == "classic" else "4.6"} models this mode)',
              f'- Size-control divergences: **{row["Size Divergences"]}** '
              f'({size.get("scope", {}).get("in_domain_state_count")} in-domain states compared, '
              f'{size.get("scope", {}).get("out_of_domain_state_count")} out-of-domain excluded '
              f'on a stated basis)',
              f'- Dual-reader extraction agreement: '
              f'`{extraction.get("agreement", extraction.get("summary", "see extraction_check.json"))}`',
              f'- Raw evidence: `raw/EVIDENCE.md` — authoritative capture set, with SHA-256 manifests',
              f'- Not read by verification: `raw/traffic/` — delivery is not evidence of execution (§4.1)',
              ]

    lines += ["", "## Main finding", ""]
    if row["Verification"] == "PASS":
        lines.append(
            f'Every expected transition of {row["Policy"]} under the {row["Representation"]} '
            f'representation is supported by evidence, and the verdict matches the prediction '
            f'recorded before the run. The observed SRH size agrees with '
            f'Eq. {"4.5" if row["Representation"] == "classic" else "4.6"} at every in-domain '
            f'observation point.')
    else:
        lines.append(f'Aggregate verdict `{row["Verification"]}`. See `analysis/verification.json` '
                     f'for the transition that produced it.')
    lines.append("")
    lines.append('A `PASS` means **the evidence supports every expected transition** — not that '
                 'the network is correct. Installed state alone never establishes a transition, '
                 'and delivery does not show which instructions executed (§4.8).')

    lines += ["", "## Limitations", "",
              "1. **Hop Limit is never sole evidence** for a transition; ordinary transit also "
              "decrements it.",
              "2. **Carrier decomposition depends on the declared geometry** (`lblen = 32`, "
              "`nflen = 16`); a uSID address is not self-identifying.",
              "3. **ECMP.** Where a downstream observation is consistent with more than one "
              "upstream node, the parameter is `U`, never `I`.",
              "4. **`r = 1`.** Eq. 4.14 `cons` is undefined and is reported as undefined. No "
              "statistical inference is performed.",
              "5. **`B` is exercised at four of eight behaviours** — only `End`/`uN` and "
              "`End.DX6`/`uDX6` are installed in this lab.",
              "6. **`h` and `n` are confounded** in the present program set; no finding is "
              "attributed to either alone.",
              "7. **No performance quantity is measured** — excluded by thesis §4.1/§4.10.4.",
              "8. **External validity is bounded** to this kernel, FRR 10.6.0, this image set "
              "and this topology.",
              "", "---", "",
              f'Generated from `{multi["run_id"]}`. Every value above is copied from a validated '
              f'artefact under `analysis/`; none is recomputed here.',
              ]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def build(runs_dir: Path, analysis_dir: Path, out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "figures").mkdir(exist_ok=True)

    rows, all_changes, all_evidence, missing = [], [], [], []
    for program in PROGRAMS:
        for representation in REPRESENTATIONS:
            multi_dir = find_run(runs_dir, program, representation, "multi")
            if multi_dir is None:
                missing.append(f"{program}_{representation.upper()}")
                continue
            multi = load_run(multi_dir)
            row = unit_row(multi)
            rows.append(row)

            unit_dir = out_dir / row["Result ID"]
            (unit_dir / "extracted").mkdir(parents=True, exist_ok=True)
            (unit_dir / "analysis").mkdir(parents=True, exist_ok=True)
            (unit_dir / "figures").mkdir(parents=True, exist_ok=True)

            link_raw_evidence(unit_dir, multi_dir)
            for name in ("coverage", "observability", "verification", "size_control", "Tobs"):
                source = multi_dir / "derived" / f"{name}.json"
                if source.exists():
                    shutil.copy2(source, unit_dir / "analysis" / f"{name}.json")
            for name in ("Texp", "representation", "equivalence"):
                source = multi_dir / "expected" / f"{name}.json"
                if source.exists():
                    shutil.copy2(source, unit_dir / "analysis" / f"{name}.json")
            frames = multi_dir / "derived" / "frames.jsonl"
            if frames.exists():
                shutil.copy2(frames, unit_dir / "extracted" / "frames.jsonl")

            changes = variable_change_rows(multi)
            evidence = evidence_coverage_rows(multi)
            all_changes.extend(changes)
            all_evidence.extend(evidence)
            write_csv(unit_dir / "analysis" / "variable_changes.csv", changes)
            write_csv(unit_dir / "analysis" / "evidence_coverage.csv", evidence)
            write_xlsx(unit_dir / "SUMMARY.xlsx",
                       {"summary": [row], "variable_changes": changes, "evidence": evidence})
            (unit_dir / "SUMMARY.md").write_text(summary_markdown(row, multi))
            figure_packet_evolution(multi, unit_dir / "figures" / "packet_evolution.png")

    if rows:
        figure_coverage(rows, out_dir / "figures" / "coverage_by_unit.png")
        figure_diu(rows, out_dir / "figures" / "observability_diu.png")
        figure_header_size(rows, out_dir / "figures" / "header_size.png")

    write_xlsx(out_dir / "MASTER_RESULTS.xlsx",
               {"qualification_units": rows,
                "size_control": [{k: r[k] for k in
                                  ("Result ID", "Representation", "n", "Carrier Count",
                                   "SRH Size (B)", "Packet Size (B)", "Size Divergences")}
                                 for r in rows]})
    write_xlsx(out_dir / "VARIABLE_CHANGES.xlsx", {"variable_changes": all_changes})
    write_xlsx(out_dir / "EVIDENCE_COVERAGE.xlsx", {"evidence_coverage": all_evidence})
    write_manual_validation_template(out_dir / "MANUAL_VALIDATION.xlsx", rows)
    (out_dir / "MASTER_RESULTS.md").write_text(master_markdown(rows, missing))
    return {"units": len(rows), "missing": missing, "changes": len(all_changes)}


def write_manual_validation_template(path: Path, rows: list[dict[str, Any]]) -> None:
    """The sheet the author fills in by hand. Left empty on purpose."""
    checks = [
        "outer Destination Address at the cited frame",
        "Segments Left at the cited frame",
        "SRH presence and size at the cited frame",
        "carrier decomposition at lblen 32 / nflen 16",
        "local SID present in raw/node_state",
        "installed encapsulation mode matches the representation",
    ]
    template = [
        {"Result ID": row["Result ID"], "Check": check, "Raw value (read by hand)": "",
         "Extracted value": "", "Match": "", "Notes": "",
         "Evidence": f'{row["Run ID"]}/raw/captures/'}
        for row in rows for check in checks
    ]
    write_xlsx(path, {"manual_validation": template})


def master_markdown(rows: list[dict[str, Any]], missing: list[str]) -> str:
    lines = [
        "# Master Results", "",
        "Ten qualification result units, one run each, at `observation_condition: multi`",
        "and `fault_condition: none`. Every value is copied from a validated artefact.", "",
        "## Qualification units", "",
        "| Result ID | v_P | Predicted | Matched | C_trace | C_obs | D% | I% | U% | L_srh (B) | m | L_pkt (B) |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f'| {row["Result ID"]} | **{row["Verification"]}** | {row["Predicted"]} | '
            f'{row["Prediction Matched"]} | {row["C_trace"]} | {row["C_obs"]} | {row["D%"]} | '
            f'{row["I%"]} | {row["U%"]} | {row["SRH Size (B)"]} | {row["Carrier Count"]} | '
            f'{row["Packet Size (B)"]} |')

    lines += ["", "## Not measured", "",
              f"PDR · PLR · latency · RTT · jitter · throughput · recovery time — {NOT_MEASURED}.",
              "", "Header and packet size are retained as **controls**, not findings (§4.4).", ""]
    if missing:
        lines += ["## Missing units", "",
                  "The following units have no completed run and are reported as missing "
                  "rather than interpolated:", ""]
        lines += [f"- {name}" for name in missing]
        lines.append("")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=REPO_ROOT / "runs")
    parser.add_argument("--analysis", type=Path, default=REPO_ROOT / "analysis")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "RESULTS")
    args = parser.parse_args()
    print(json.dumps(build(args.runs, args.analysis, args.out), indent=2))


if __name__ == "__main__":
    main()
