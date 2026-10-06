"""Excel report generation for Experiment 1."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import pandas as pd

def _sheet(writer, name: str, rows: list[dict[str, Any]]) -> None:
    """Write one sheet, or record in it that there was nothing to write.

    A sheet with no rows says so; it never carries placeholder text that reads
    like data.
    """
    frame = pd.DataFrame(rows) if rows else pd.DataFrame(
        [{"status": "NO DATA", "detail": f"no rows were produced for {name}"}])
    frame.to_excel(writer, sheet_name=name, index=False)


def generate_exp1_workbook(analysis_results: list[dict[str, Any]], output_path: Path) -> None:
    """The E1 workbook: run metadata, execution events, transformations, metrics."""
    
    with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
        # 00_Dashboard
        dash_data = []
        for r in analysis_results:
            if not r["valid"]:
                continue
            summary = r["summary"]
            events = r.get("events", [])
            dash_data.append({
                "Run ID": r["run_id"],
                "Policy": r.get("policy_id", ""),
                "Representation": r.get("representation", ""),
                "Forward Events": r.get("events_forward"),
                "Other-direction Events": r.get("events_other_direction"),
                "STC": r.get("stc"),
                **{f"Evidence {k}": v
                   for k, v in sorted((r.get("evidence_status_counts") or {}).items())},
            })
        _sheet(writer, "00_Dashboard", dash_data)
            
        # 08_Execution_Events
        evt_data = []
        for r in analysis_results:
            if r["valid"]:
                for e in r.get("events", []):
                    evt_data.append({
                        "Run ID": r["run_id"],
                        "Policy": r.get("policy_id", ""),
                        "Representation": r.get("representation", ""),
                        "Event ID": e.get("event_id"),
                        "Node": e.get("node"),
                        "Direction": e.get("traffic_direction"),
                        "Declared Behaviour": e.get("declared_behaviour"),
                        "Observed Transition": e.get("observed_transition"),
                        "Evidence Status": e.get("evidence_status"),
                        "Bracket": e.get("bracket_basis"),
                        "PTD": e.get("packet_transformation_density"),
                    })
        _sheet(writer, "08_Execution_Events", evt_data)
        
        # 09_State_Transitions
        trans_data = []
        for r in analysis_results:
            if r["valid"]:
                for t in r.get("transitions", []):
                    trans_data.append({"Run ID": r["run_id"],
                                       "Policy": r.get("policy_id", ""),
                                       "Representation": r.get("representation", ""),
                                       **t})
        _sheet(writer, "09_State_Transitions", trans_data)
        
        # 10_PTD
        ptd_data = []
        for r in analysis_results:
            if r["valid"]:
                for p in r.get("ptd_data", []):
                    ptd_data.append({
                        "Run ID": r["run_id"],
                        "Event ID": p["event_id"],
                        "PTD": p["ptd"],
                    })
        _sheet(writer, "10_PTD", ptd_data)

        # No placeholder sheets. A workbook sheet exists because a table is
        # scientifically needed, not to make the workbook look complete; this
        # module used to write fifteen sheets containing the literal text
        # "Data for <sheet name>".

        # 11_By_Behaviour — the E1 dependent variables, grouped by the
        # behaviour under study, which is what E1 actually asks about.
        behaviour_rows = []
        for r in analysis_results:
            if not r["valid"]:
                continue
            for behaviour, entry in (r.get("by_behaviour") or {}).items():
                ptd = entry["ptd"]
                behaviour_rows.append({
                    "Run ID": r["run_id"],
                    "Policy": r.get("policy_id", ""),
                    "Representation": r.get("representation", ""),
                    "Declared Behaviour": behaviour,
                    "Nodes": ", ".join(entry["nodes"]),
                    "Events": entry["events"],
                    "STC": entry["stc_total"],
                    "PTD mean": ptd["mean"],
                    "PTD stddev": ptd["stddev"],
                    "PTD N": ptd["N"],
                    "Evidence status": ", ".join(
                        f"{k}={v}" for k, v in sorted(entry["evidence_status"].items())),
                    "Observed transition": ", ".join(
                        f"{k}={v}" for k, v in sorted(entry["observed_transition"].items())),
                })
        _sheet(writer, "11_By_Behaviour", behaviour_rows)

        # 12_Data_Completeness — which dependent variables were observable, and
        # explicitly which were never counted at all.
        completeness_rows = []
        for r in analysis_results:
            if not r["valid"]:
                continue
            for variable, counts in (r.get("completeness") or {}).items():
                completeness_rows.append({
                    "Run ID": r["run_id"],
                    "Policy": r.get("policy_id", ""),
                    "Representation": r.get("representation", ""),
                    "Variable": variable,
                    "Observed": counts["observed_count"],
                    "Unavailable": counts["unavailable_count"],
                    # NOT COUNTED is distinct from 0% coverage.
                    "Coverage %": (counts["coverage_pct"] if counts["counted"]
                                   else "NOT COUNTED"),
                })
        _sheet(writer, "12_Data_Completeness", completeness_rows)

        # ------------------------------------------------------------------
        # Comparison sheets. These exist only when a workbook holds more than
        # one condition; they are what E1 actually asks — what differs between
        # the classic and the compressed representation of the same policy.
        # Every value below is copied from the per-run analysis above. Nothing
        # here recomputes a dependent variable.
        # ------------------------------------------------------------------
        valid = [r for r in analysis_results if r["valid"]]

        # 01_Representation_Comparison — one row per condition.
        comparison_rows = []
        for r in sorted(valid, key=lambda x: (x.get("policy_id", ""),
                                              x.get("representation", ""))):
            sl = (r.get("completeness") or {}).get("segments_left") or {}
            statuses = r.get("evidence_status_counts") or {}
            comparison_rows.append({
                "Policy": r.get("policy_id", ""),
                "Representation": r.get("representation", ""),
                "Run ID": r["run_id"],
                "Forward Events": r.get("events_forward"),
                "STC (total)": r.get("stc"),
                "Behaviours Declared": len(r.get("by_behaviour") or {}),
                "SL Observed": sl.get("observed_count"),
                "SL Unavailable": sl.get("unavailable_count"),
                # NOT COUNTED is not 0%: it means the variable was never examined.
                "SL Coverage %": (sl.get("coverage_pct") if sl.get("counted")
                                  else "NOT COUNTED"),
                **{f"Evidence {k}": v for k, v in sorted(statuses.items())},
            })
        _sheet(writer, "01_Representation_Comparison", comparison_rows)

        # 02_SL_By_Step — the Segments Left trajectory, per condition, per
        # execution step. A step the journey visits twice stays two rows.
        sl_rows = []
        for r in sorted(valid, key=lambda x: (x.get("policy_id", ""),
                                              x.get("representation", ""))):
            seen: dict[tuple, dict] = {}
            for t in r.get("transitions", []):
                if t.get("field") != "segments_left":
                    continue
                key = (t.get("journey_position"), t.get("node"),
                       t.get("declared_behaviour"))
                entry = seen.setdefault(key, {"pairs": set(), "n": 0})
                entry["pairs"].add((t.get("before"), t.get("after")))
                entry["n"] += 1
            for (position, node, behaviour), entry in sorted(
                    seen.items(), key=lambda kv: (kv[0][0] is None, kv[0][0])):
                pairs = sorted(entry["pairs"])
                sl_rows.append({
                    "Policy": r.get("policy_id", ""),
                    "Representation": r.get("representation", ""),
                    "Journey Position": position,
                    "Node": node,
                    "Declared Behaviour": behaviour,
                    "SL Before": pairs[0][0] if len(pairs) == 1 else "VARIED",
                    "SL After": pairs[0][1] if len(pairs) == 1 else "VARIED",
                    "SL Decremented": ((pairs[0][1] < pairs[0][0])
                                       if len(pairs) == 1 else "VARIED"),
                    "Observations": entry["n"],
                    "Distinct Observed Pairs": "; ".join(f"{b}->{a}" for b, a in pairs),
                })
        _sheet(writer, "02_SL_By_Step", sl_rows)

        # 03_Observability — coverage of each dependent variable, per condition.
        # This is the observability comparison: which variables a representation
        # let the capture establish at all.
        observability_rows = []
        variables = []
        for r in valid:
            for variable in (r.get("completeness") or {}):
                if variable not in variables:
                    variables.append(variable)
        for variable in variables:
            row: dict[str, Any] = {"Variable": variable}
            for r in sorted(valid, key=lambda x: (x.get("policy_id", ""),
                                                  x.get("representation", ""))):
                counts = (r.get("completeness") or {}).get(variable) or {}
                label = f"{r.get('policy_id', '')} {r.get('representation', '')}"
                row[label] = (counts.get("coverage_pct") if counts.get("counted")
                              else "NOT COUNTED")
            observability_rows.append(row)
        _sheet(writer, "03_Observability", observability_rows)
