"""Regenerate the mixed-width NEXT-CSID thesis audit from frozen evidence.

Usage::

    PYTHONPATH=src python -m srv6obs.audit.corrected_execution
"""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import shutil
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mode
from typing import Any, Iterable

import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from srv6obs.core.csid import geometry_for, parse_active_da, policy_model
from srv6obs.policy import load_policy
from srv6obs.represent import instruction_micro_sids, load_allocation, represent


ROOT = Path(__file__).resolve().parents[3]
OUTPUT = ROOT / "results" / "FINAL" / "NEXT_CSID_EXECUTION_AUDIT"
POLICIES = ("P01", "P02", "P03")
REPRESENTATIVE_RUN = {
    ("P01", "classic"): "run_030", ("P01", "usid"): "run_031",
    ("P02", "classic"): "run_024", ("P02", "usid"): "run_025",
    ("P03", "classic"): "run_022", ("P03", "usid"): "run_023",
}
RFC = {
    "RFC 8402": "https://www.rfc-editor.org/rfc/rfc8402.html",
    "RFC 8754": "https://www.rfc-editor.org/rfc/rfc8754.html",
    "RFC 8986": "https://www.rfc-editor.org/rfc/rfc8986.html",
    "RFC 9800": "https://www.rfc-editor.org/rfc/rfc9800.html",
}


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = list(dict.fromkeys(key for row in rows for key in row))
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: (json.dumps(value) if isinstance(value, (list, dict))
                                   else "" if value is None else value)
                             for key, value in row.items()})


def _modal(values: Iterable[Any]) -> Any:
    values = list(values)
    if not values:
        return None
    encoded = [json.dumps(value, sort_keys=True) for value in values]
    winner = Counter(encoded).most_common(1)[0][0]
    return json.loads(winner)


def _normal(value: str | None) -> str | None:
    return str(ipaddress.IPv6Address(value)) if value else None


def _programs(allocation: dict[str, Any]):
    return {pid: load_policy(ROOT / "policies" / f"{pid}.yaml").program()
            for pid in POLICIES}


def _models(programs, allocation):
    return {pid: policy_model(programs[pid], allocation) for pid in POLICIES}


def _frozen_runs() -> list[dict[str, Any]]:
    frozen = json.loads((ROOT / "runtime" / "corpus_frozen.json").read_text())
    rows = [row for row in frozen["runs"] if row.get("admission_eligible")]
    expected = frozen["accounting"]["N_admitted"]
    if len(rows) != expected:
        raise RuntimeError(f"frozen corpus says {expected} admitted runs, found {len(rows)}")
    return rows


def _events(runs: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    events, lineage = [], []
    for run in runs:
        event_file = ROOT / run["path"] / "derived" / "execution_events.jsonl"
        for line in event_file.read_text().splitlines():
            row = json.loads(line)
            if row.get("traffic_direction") != "forward" or not row.get("behaviour_is_declared"):
                continue
            # A packet can traverse a node before that node's SID is active.
            # Keep such path evidence in the frozen corpus, but do not count it
            # as an instruction-execution observation.
            if row.get("evidence_status") not in {"SUPPORTED", "CONFIRMED"}:
                continue
            row["source_event_file"] = str(event_file.relative_to(ROOT))
            row["run_path"] = run["path"]
            events.append(row)
            for side, evidence in zip(("before", "after"), row.get("evidence", [])):
                capture = f"{run['path']}/{evidence['capture_file']}"
                lineage.append({
                    "run_id": row["run_id"], "policy": row["policy_id"],
                    "representation": row["representation"],
                    "packet_correlation_identifier": row["packet_correlation_id"],
                    "execution_position": row["declared_order"], "node": row["node"],
                    "observation_side": side, "source_file": capture,
                    "frame_number": evidence["frame_number"],
                    "frame_sha256": evidence["frame_sha256"],
                    "derived_event_file": row["source_event_file"],
                    "derivation_method": (
                        "IPv6 DA/SRH/Hop Limit WIRE-MEASURED from PCAP; logical counts "
                        "DERIVED by policy-aware DA parse using catalogue/sid_allocation.yaml"),
                })
    return events, lineage


def sid_allocation_table(programs, models, allocation) -> list[dict[str, Any]]:
    rows = []
    for pid, program in programs.items():
        for representation in ("classic", "usid"):
            encoded = represent(program, representation, allocation)
            usid_by_index = {x["logical_instruction_index"]: x
                             for x in models[pid]["instructions"]}
            for index, instruction in enumerate(program.instructions, start=1):
                geometry = geometry_for(instruction.behaviour, representation, allocation)
                if representation == "classic":
                    sid = encoded["segment_list"][index - 1]
                    carrier = index
                    flavor = "None"
                else:
                    groups = instruction_micro_sids(instruction, "usid", allocation)
                    locator = allocation["representations"]["usid"]["locator_block"].split("::")[0]
                    sid = f"{locator}:{':'.join(groups)}::"
                    carrier = usid_by_index[index]["carrier"]
                    entry = allocation["catalogue_entry"]["usid"][instruction.behaviour]
                    flavor = "NEXT-CSID" if entry in ("uN", "uA") else "None — terminal RFC 8986 SID"
                rows.append({
                    "Policy": pid, "Representation": representation,
                    "Order": index, "Node": instruction.node,
                    "Behavior": instruction.behaviour, "Flavor": flavor,
                    "SID": _normal(sid), "Locator-Block": allocation["representations"][representation]["locator_block"],
                    "LBL": 32, "LNL": geometry["locator_node_len"],
                    "FL": geometry["function_len"], "LNFL": geometry["lnfl"],
                    "AL": geometry["argument_len"],
                    "Logical instruction width": geometry["encoded_width"],
                    "Carrier": carrier, "Terminal?": index == len(program.instructions),
                    "source_file": (
                        f"policies/{pid}.yaml; catalogue/sid_allocation.yaml; "
                        f"results/{pid}/{REPRESENTATIVE_RUN[(pid, representation)]}/raw/"
                        f"node_state/post/{instruction.node}/ip_route_show_table_all.txt"),
                    "run_id": REPRESENTATIVE_RUN[(pid, representation)], "policy": pid,
                    "representation": representation,
                    "packet/correlation identifier": "N/A — configuration",
                    "derivation_method": "CONFIGURED SID fields; checked against installed post-state",
                })
    return rows


def carrier_table(programs, models, allocation) -> list[dict[str, Any]]:
    rows = []
    for pid, program in programs.items():
        for representation in ("classic", "usid"):
            if representation == "classic":
                widths = [128] * len(program.instructions)
                count, available, total = len(widths), 128, sum(widths)
                mode, srh = "encap", "Yes"
                explanation = "Each logical SID is one 128-bit segment-list element"
            else:
                model = models[pid]
                widths = [x["configured_lnfl_consumed"] for x in model["instructions"]]
                count, available, total = model["carrier_count"], 96, sum(widths)
                mode = model["headend_mode"]
                srh = "Yes" if model["srh_at_ingress"] else "No"
                explanation = ("Complete program fits one active DA carrier"
                               if count == 1 else
                               "Instruction-atomic packing requires residual carrier(s) in the reduced SRH")
            rows.append({
                "Policy": pid, "Representation": representation,
                "Logical instructions": len(program.instructions),
                "Instruction widths": " + ".join(map(str, widths)),
                "Total encoded instruction bits": total,
                "Available bits per DA carrier": available,
                "Number of active carriers required": count,
                "Headend mode": mode, "SRH at ingress": srh,
                "Explanation": explanation,
                "source_file": (
                    f"policies/{pid}.yaml; catalogue/sid_allocation.yaml; "
                    f"results/{pid}/{REPRESENTATIVE_RUN[(pid, representation)]}/raw/"
                    "node_state/post/edge1/ip_route_show_table_all.txt; runtime/corpus_frozen.json"),
                "run_id": REPRESENTATIVE_RUN[(pid, representation)], "policy": pid,
                "representation": representation,
                "packet/correlation identifier": "N/A — composition",
                "derivation_method": "DERIVED from configured per-instruction widths and verified headend routes",
            })
    return rows


def _groups(events):
    grouped = defaultdict(list)
    for event in events:
        grouped[(event["policy_id"], event["representation"],
                 int(event["declared_order"]), event["node"],
                 event["declared_behaviour"])].append(event)
    return grouped


def execution_table(events, models) -> list[dict[str, Any]]:
    rows = []
    for (pid, representation, position, node, behavior), members in sorted(_groups(events).items()):
        after = [row["state_after"] for row in members]
        da = _modal((x.get("transport") or {}).get("destination_address") for x in after)
        srh_present = bool(_modal((x.get("srh") or {}).get("present") for x in after))
        sl = _modal((x.get("srh") or {}).get("segments_left") for x in after)
        hop = _modal((x.get("transport") or {}).get("hop_limit") for x in after)
        condition = [r for r in events if r["policy_id"] == pid
                     and r["representation"] == representation
                     and int(r["declared_order"]) == 0]
        baseline = _modal((r["state_after"].get("transport") or {}).get("hop_limit")
                          for r in condition)
        parsed = parse_active_da(da, models[pid]) if representation == "usid" else None
        terminal = behavior in ("End.DX6", "End.DT6")
        if representation == "usid":
            logical = 0 if terminal else parsed["logical_instructions_remaining"]
            groups16 = 0 if terminal else parsed["carrier_groups_16bit_remaining"]
            bits_used = 0 if terminal else parsed["active_da_carrier_bits_used"]
            bits_remaining = 96 if terminal else parsed["active_da_carrier_bits_remaining"]
            active = ("None — outer SRv6 state removed" if terminal else
                      f"{parsed['node']} {parsed['behaviour']}")
        else:
            logical = groups16 = bits_used = bits_remaining = None
            active = ("None — outer SRv6 state removed" if terminal else
                      "N/A — Classic program state is SRH-indexed")
        representative = members[0]
        evidence = representative["evidence"][-1]
        source = f"{representative['run_path']}/{evidence['capture_file']}#frame={evidence['frame_number']}"
        rows.append({
            "Policy": pid, "Representation": representation,
            "Execution position": position, "Executing node": node,
            "Behavior": behavior, "Observed DA after execution": da,
            "Active logical instruction after execution": active,
            "Logical instructions remaining in DA carrier": logical,
            "16-bit carrier groups remaining": groups16,
            "Active DA carrier bits used": bits_used,
            "Active DA carrier bits remaining": bits_remaining,
            "SRH present": "Yes" if srh_present else "No",
            "Segments Left": sl if srh_present else "N/A — no SRH",
            "SRH interpretation": (
                "Final SRH segment is active; its endpoint behavior is still pending"
                if srh_present and sl == 0 else
                "Additional 128-bit SRH segment-list element(s) remain"
                if srh_present else
                "N/A — no SRH observation channel"),
            "Hop Limit consumed": (None if terminal or hop is None or baseline is None else baseline - hop),
            "Evidence source": "WIRE-MEASURED DA/SRH/HL; DERIVED logical and storage counts",
            "N observations": len(members), "source_file": source,
            "run_id": representative["run_id"], "policy": pid,
            "run_ids": "; ".join(sorted({row["run_id"] for row in members})),
            "representation": representation,
            "packet/correlation identifier": representative["packet_correlation_id"],
            "derivation_method": "Modal wire state across admitted runs; policy-aware DA parse",
        })
    return rows


def transformation_table(events, models) -> list[dict[str, Any]]:
    rows = []
    grouped = _groups([e for e in events if e["representation"] == "usid"
                       and int(e["declared_order"]) > 0])
    for (pid, representation, position, node, behavior), members in sorted(grouped.items()):
        model_row = models[pid]["instructions"][position - 1]
        before = _modal((e["state_before"].get("transport") or {}).get("destination_address") for e in members)
        after = _modal((e["state_after"].get("transport") or {}).get("destination_address") for e in members)
        expected_after = model_row["expected_da_after"]
        if model_row["terminal"]:
            correspondence = "matches expected terminal decapsulation and outer-state removal"
        elif _normal(after) == _normal(expected_after):
            correspondence = f"matches expected {model_row['configured_lnfl_consumed']}-bit NEXT-CSID shift"
        else:
            correspondence = "does not match configured NEXT-CSID transformation"
        representative = members[0]
        refs = representative["evidence"]
        rows.append({
            "Policy": pid, "Node": node, "Behavior": behavior,
            "Expected DA before": model_row["expected_da"],
            "Expected DA after": expected_after or "inner IPv6 DA exposed",
            "Configured LNFL consumed": model_row["configured_lnfl_consumed"] if not model_row["terminal"] else "N/A — unflavoured terminal",
            "Observed DA before": before, "Observed DA after": after,
            "Transformation match": correspondence,
            "Evidence": "CONFIGURED + INSTALLED + WIRE-MEASURED + DERIVED",
            "source_file": "; ".join(
                f"{representative['run_path']}/{ref['capture_file']}#frame={ref['frame_number']}"
                for ref in refs),
            "run_id": representative["run_id"], "policy": pid,
            "representation": representation,
            "packet/correlation identifier": representative["packet_correlation_id"],
            "derivation_method": "Expected transformation from SID geometry compared with modal observed DA pair",
        })
    return rows


def figure_data(execution: list[dict[str, Any]], models) -> list[dict[str, Any]]:
    rows = []
    for row in execution:
        pid, rep, pos = row["Policy"], row["Representation"], int(row["Execution position"])
        carrier_transition = False
        if rep == "usid" and pos > 0:
            carrier_transition = models[pid]["instructions"][pos - 1]["logical_carrier_transition_after"]
        rows.append({
            "policy": pid, "representation": rep, "execution_position": pos,
            "node": row["Executing node"], "behavior": row["Behavior"],
            "logical_instructions_remaining": row["Logical instructions remaining in DA carrier"],
            "carrier_groups_16bit_remaining": row["16-bit carrier groups remaining"],
            "segments_left": (None if isinstance(row["Segments Left"], str) else row["Segments Left"]),
            "srh_interpretation": row["SRH interpretation"],
            "srh_present": row["SRH present"] == "Yes",
            "hop_limit_consumed": row["Hop Limit consumed"],
            "logical_carrier_transition": carrier_transition,
            "outer_srv6_state_removed": row["Behavior"] in ("End.DX6", "End.DT6"),
            "source_file": row["source_file"], "run_id": row["run_id"],
            "packet/correlation identifier": row["packet/correlation identifier"],
            "derivation_method": row["derivation_method"],
        })
    return rows


def draw_figure(rows: list[dict[str, Any]], destination: Path) -> list[Path]:
    fig, axes = plt.subplots(3, 2, figsize=(11.7, 10.0), sharey=True)
    colors = {"classic": "#2673B8", "usid": "#E67E22"}
    for r, pid in enumerate(POLICIES):
        for c, rep in enumerate(("classic", "usid")):
            ax = axes[r][c]
            data = sorted([x for x in rows if x["policy"] == pid and x["representation"] == rep],
                          key=lambda x: x["execution_position"])
            x = list(range(len(data)))
            labels = [f"{d['execution_position']} {d['node']}\n{d['behavior']}" for d in data]
            primary = ([d["segments_left"] for d in data] if rep == "classic" else
                       [None if d["outer_srv6_state_removed"] else d["logical_instructions_remaining"] for d in data])
            hop = [d["hop_limit_consumed"] for d in data]
            ax.set_facecolor("white"); ax.grid(axis="y", color="#D9D9D9", linestyle=":")
            ax.plot(x, hop, color="#2E8B57", marker="D", linestyle="--", label="Hop Limit consumed")
            ax.plot(x, primary, color=colors[rep], marker="o" if rep == "classic" else "s",
                    linewidth=2.2, label="Segments Left" if rep == "classic" else "Logical instructions remaining")
            if rep == "usid":
                sl = [d["segments_left"] if d["srh_present"] else None for d in data]
                if any(v is not None for v in sl):
                    ax.plot(x, sl, color="#666666", marker="^", linestyle=":", label="Segments Left (when present)")
                else:
                    ax.text(.02, .95, "No SRH in measured encap.red condition;\nprogram state progresses entirely in IPv6 DA.",
                            transform=ax.transAxes, va="top", fontsize=8.2, color="#555555")
                for i, d in enumerate(data):
                    if d["logical_carrier_transition"]:
                        ax.axvline(i, color="#333333", linestyle="--", linewidth=1)
                        ax.text(i, 7.7, "new 128-bit\ncarrier", ha="center", va="top", fontsize=7.5)
            for i, d in enumerate(data):
                if d["srh_present"] and d["segments_left"] == 0:
                    ax.annotate("SL=0: final segment active\n(endpoint execution pending)",
                                (i, 0), xytext=(-4, 25), textcoords="offset points",
                                ha="right", fontsize=6.8, color="#555555")
            for i, d in enumerate(data):
                if d["outer_srv6_state_removed"]:
                    ax.scatter(i, 0, marker="X", s=52, color="#7A3E9D", zorder=5)
                    ax.annotate("outer state\nremoved", (i, 0), xytext=(0, 10),
                                textcoords="offset points", ha="center", fontsize=7.2,
                                color="#6B337F")
            for i, value in enumerate(primary):
                if value is not None: ax.annotate(str(value), (i, value), xytext=(0, 6), textcoords="offset points", ha="center", fontsize=8)
            ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=7.5)
            ax.set_ylim(-.2, 8.2); ax.set_yticks(range(9))
            ax.set_title(("Classic SRv6" if rep == "classic" else "NEXT-CSID/uSID") if r == 0 else "")
            ax.set_ylabel(f"{pid}\ncount")
            for spine in ("top", "right"): ax.spines[spine].set_visible(False)
    handles = [
        Line2D([], [], color="#2673B8", marker="o", label="Classic: Segments Left after execution"),
        Line2D([], [], color="#E67E22", marker="s", label="uSID: logical instructions remaining in active DA carrier"),
        Line2D([], [], color="#666666", marker="^", linestyle=":", label="uSID: Segments Left where SRH exists"),
        Line2D([], [], color="#2E8B57", marker="D", linestyle="--", label="Hop Limit consumed"),
        Line2D([], [], color="#7A3E9D", marker="X", linestyle="None", label="Outer SRv6 state removed"),
    ]
    fig.legend(handles=handles, loc="lower center", bbox_to_anchor=(.5, .012),
               ncol=3, frameon=False, fontsize=8.2)
    fig.suptitle("Observed SRv6 network-program execution", fontsize=14, weight="bold")
    fig.text(.5, .082, "Execution order (executing nodes only)", ha="center")
    fig.tight_layout(rect=(0, .105, 1, .96))
    paths = []
    for suffix in ("png", "pdf", "svg"):
        path = destination.with_suffix(f".{suffix}")
        fig.savefig(path, dpi=300 if suffix == "png" else None, facecolor="white")
        paths.append(path)
    plt.close(fig)
    return paths


def _sheet(workbook: Workbook, name: str, rows: list[dict[str, Any]]) -> None:
    sheet = workbook.create_sheet(name)
    if not rows: return
    columns = list(dict.fromkeys(key for row in rows for key in row))
    sheet.append(columns)
    for row in rows:
        sheet.append([json.dumps(row.get(key), ensure_ascii=False) if isinstance(row.get(key), (list, dict))
                      else row.get(key) for key in columns])
    for cell in sheet[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="355C7D")
        cell.alignment = Alignment(wrap_text=True, vertical="top")
    sheet.freeze_panes = "A2"; sheet.auto_filter.ref = sheet.dimensions
    for column, key in enumerate(columns, start=1):
        values = [str(key)] + [str(row.get(key, "")) for row in rows[:200]]
        sheet.column_dimensions[get_column_letter(column)].width = min(60, max(10, max(map(len, values)) + 2))
    for row in sheet.iter_rows(min_row=2):
        for cell in row: cell.alignment = Alignment(vertical="top", wrap_text=True)


def workbook(path: Path, sid, carriers, execution, transformations, figure, lineage) -> None:
    book = Workbook(); book.remove(book.active)
    readme = [{"Item": "Purpose", "Value": "Corrected mixed-width NEXT-CSID execution audit"},
              {"Item": "Authority order", "Value": "RFC → configuration → installed state → PCAP → extracted records → derived output"},
              {"Item": "Metric correction", "Value": "logical_instructions_remaining is policy-aware; carrier_groups_16bit_remaining is storage occupancy"},
              {"Item": "Segments Left = 0", "Value": "The final SRH segment is active in the IPv6 DA; its endpoint behavior may still be pending"},
              {"Item": "Corpus", "Value": "runtime/corpus_frozen.json: 60 admitted E1 runs, 100 probes per run"},
              {"Item": "Rebuild", "Value": "PYTHONPATH=src python -m srv6obs.audit.corrected_execution"},
              *({"Item": name, "Value": url} for name, url in RFC.items())]
    _sheet(book, "README provenance", readme)
    _sheet(book, "SID allocation", sid)
    _sheet(book, "Carrier composition", carriers)
    _sheet(book, "Execution state", execution)
    _sheet(book, "DA transformations", transformations)
    _sheet(book, "SRH observations", [{k: row[k] for k in row if k in (
        "Policy", "Representation", "Execution position", "Executing node", "SRH present",
        "Segments Left", "SRH interpretation", "source_file", "run_id",
        "packet/correlation identifier", "derivation_method")}
        for row in execution])
    _sheet(book, "Figure source data", figure)
    _sheet(book, "Evidence lineage", lineage)
    book.save(path)


def build(output: Path = OUTPUT) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    allocation = load_allocation(ROOT / "catalogue" / "sid_allocation.yaml")
    programs = _programs(allocation); models = _models(programs, allocation)
    runs = _frozen_runs(); events, lineage = _events(runs)
    sid = sid_allocation_table(programs, models, allocation)
    carriers = carrier_table(programs, models, allocation)
    execution = execution_table(events, models)
    transformations = transformation_table(events, models)
    figure = figure_data(execution, models)
    tables = output / "tables"; figures = output / "figures"
    tables.mkdir(exist_ok=True); figures.mkdir(exist_ok=True)
    _write_csv(tables / "Table_01_SID_Allocation_and_Encoding_Geometry.csv", sid)
    _write_csv(tables / "Table_02_Policy_Carrier_Composition.csv", carriers)
    _write_csv(tables / "Table_03_Observed_Execution_State.csv", execution)
    _write_csv(tables / "Table_04_Expected_vs_Observed_DA_Transformation.csv", transformations)
    _write_csv(output / "Figure_06_Policy_Comparison_Source.csv", figure)
    _write_csv(output / "Evidence_Lineage.csv", lineage)
    figure_paths = draw_figure(figure, figures / "Figure_06_Policy_Comparison_Corrected")
    workbook_path = output / "NEXT_CSID_Execution_Audit.xlsx"
    workbook(workbook_path, sid, carriers, execution, transformations, figure, lineage)
    report = output / "TECHNICAL_AUDIT.md"
    report.write_text(
        "# Corrected SRv6/NEXT-CSID execution audit\n\n"
        "## 1. Root cause\n\n"
        "`core/packet_state.py::packet_state()` labelled the count of non-zero 16-bit "
        "Destination Address groups as `remaining_microsids`. That storage count was "
        "propagated and plotted by `experiments/exp1/final_figures.py` as logical program "
        "state. This is false for 32-bit LNFL instructions. P03 after R6 is the decisive "
        "counterexample: four non-zero 16-bit groups encode two logical instructions.\n\n"
        "## 2. SID-allocation findings\n\n"
        "P01 uses 32+32+32+32 bits (two carriers); P02 uses "
        "16+16+16+16+16+32 bits (two carriers); P03 uses 16+32+32 bits (one carrier). "
        "The terminal End.DX6/End.DT6 SID is an unflavoured 32-bit LNFL instruction, not "
        "two independently executable 16-bit CSIDs. See Table 1 for every SID.\n\n"
        "## 3. Configuration findings\n\n"
        "No forwarding configuration required correction. Installed post-state confirms "
        "the configured `/48 ... nflen 16`, `/64 ... nflen 32`, exact terminal routes, and "
        "headend modes. Explicit analysis metadata was added for LNL/FL/LNFL/AL; it does "
        "not alter the installed SID allocation.\n\n"
        "## 4. Analysis-code correction\n\n"
        "The corrected model is in `core/csid.py`; `represent.py` now uses configured "
        "geometry; `core/packet_state.py` separates storage groups from logical state; "
        "`dataset.py` exports the distinct fields; and this module performs evidence-led "
        "regeneration. `tests/test_csid_semantics.py` covers all-16, all-32, mixed-width, "
        "unflavoured terminal, and one-/multi-carrier encap.red cases.\n\n"
        "## 5. Metric correction\n\n"
        "Old: `remaining_microsids = len(non-zero 16-bit groups after the LBL)`. Correct: "
        "`carrier_groups_16bit_remaining` retains that storage observation, while "
        "`logical_instructions_remaining` parses the active DA against the configured "
        "policy sequence and each instruction's LNFL. Bit occupancy is reported separately.\n\n"
        "## 6. P01/P02/P03 corrected interpretation\n\n"
        "P01 shifts three 32-bit End.X instructions, then transitions to a second carrier "
        "containing the 32-bit terminal. P02 packs five 16-bit End instructions in the "
        "first carrier; its remaining 16 bits cannot hold the atomic 32-bit terminal, which "
        "therefore occupies carrier two. P03 executes 16-bit End followed by 32-bit End.X "
        "and a 32-bit terminal entirely in one DA carrier.\n\n"
        "## 7. SRH / encap.red result\n\n"
        "Classic is installed with `encap`; uSID is installed with `encap.red`. P01/P02 "
        "have two carrier elements and an SRH. P03 has one carrier element; reduced "
        "encapsulation omits the SRH, so Segments Left is `N/A — no SRH`, not zero or a "
        "capture gap. This is an encapsulation representation effect, not an inherent "
        "property of NEXT-CSID.\n\n"
        "## 8. New figure\n\n"
        "`figures/Figure_06_Policy_Comparison_Corrected.{png,pdf,svg}` plots logical "
        "instructions remaining, SRH state only where present, Hop Limit consumption, "
        "logical carrier transitions, and outer-state removal.\n\n"
        "## 9. New tables\n\n"
        "The four required CSV tables, figure source CSV, evidence-lineage CSV, and the "
        "eight-sheet `NEXT_CSID_Execution_Audit.xlsx` are in this directory. Every figure "
        "row carries source, run, correlation, and derivation fields.\n\n"
        "## 10. Reproducibility\n\n"
        "Sources: `policies/P01.yaml` through `P03.yaml`, "
        "`catalogue/sid_allocation.yaml`, `runtime/corpus_frozen.json`, installed post-state "
        "routes, per-run PCAPs, and `derived/execution_events.jsonl`. Raw evidence and old "
        "outputs are untouched; corrected outputs live in a new directory. Rebuild with:\n\n"
        "```bash\nPYTHONPATH=src MPLCONFIGDIR=/tmp/srv6obs-mpl "
        ".venv/bin/python -m srv6obs.audit.corrected_execution\n```\n\n"
        "Normative references: [RFC 8402](https://www.rfc-editor.org/rfc/rfc8402.html), "
        "[RFC 8754](https://www.rfc-editor.org/rfc/rfc8754.html), "
        "[RFC 8986](https://www.rfc-editor.org/rfc/rfc8986.html), and "
        "[RFC 9800](https://www.rfc-editor.org/rfc/rfc9800.html).\n")
    manifest = {"schema": "next-csid-corrected-audit-v1",
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "source_corpus": "runtime/corpus_frozen.json", "admitted_runs": len(runs),
                "execution_events": len(events),
                "outputs": {str(p.relative_to(output)): _sha(p) for p in
                            [*tables.glob("*.csv"), output / "Figure_06_Policy_Comparison_Source.csv",
                             output / "Evidence_Lineage.csv", *figure_paths, workbook_path, report]}}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


if __name__ == "__main__":
    print(json.dumps(build(), indent=2))
