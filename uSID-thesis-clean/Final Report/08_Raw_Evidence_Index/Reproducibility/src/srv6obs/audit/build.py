"""Generate the scientific-audit artefacts under ``results/reports``.

    python -m srv6obs.audit.build

Every table is computed here from the frozen corpus. No number is copied from a
previously generated result file.
"""

from __future__ import annotations

import collections
import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from srv6obs.audit.ablation import ablate, collect, separability
from srv6obs.audit.geometry import (
    installed_state, load_corpus, shift_observations,
)

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "results" / "reports"


def _write_csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


# ---------------------------------------------------------------- encapsulation

def encap_confound(corpus: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """One row per (representation, dimension), read from installed state."""
    per_rep: dict[str, dict[str, set]] = collections.defaultdict(
        lambda: collections.defaultdict(set))
    evidence: dict[str, set[str]] = collections.defaultdict(set)
    for run in corpus["runs"]:
        rep = run["representation"]
        state = installed_state(ROOT, run)
        head = state["headend"]
        if head:
            per_rep[rep]["headend_mode"].add(head["mode"])
            per_rep[rep]["headend_node"].add(head["node"])
            per_rep[rep][f"segments_{run['policy']}"].add(head["segments"])
            evidence[rep].add(head["evidence"])
        for sid in state["local_sids"]:
            per_rep[rep]["local_sid_actions"].add(sid["action"])
            per_rep[rep]["csid_flavour"].add(str(sid["flavour"]))
            if sid["nflen"] is not None:
                per_rep[rep]["installed_nflen"].add(sid["nflen"])
                per_rep[rep]["installed_lblen"].add(sid["lblen"])

    def val(rep: str, key: str) -> str:
        return "; ".join(sorted(str(v) for v in per_rep[rep].get(key, set()))) or "NOT_OBSERVED"

    dimensions = [
        ("Headend encapsulation mode", "headend_mode",
         "The mode the kernel actually held on the steering route"),
        ("Headend node", "headend_node", "Where the policy was installed"),
        ("Segments in headend route (P01)", "segments_P01", "Length of the installed segment list"),
        ("Segments in headend route (P02)", "segments_P02", "Length of the installed segment list"),
        ("Segments in headend route (P03)", "segments_P03", "Length of the installed segment list"),
        ("Local SID actions installed", "local_sid_actions", "seg6local actions bound in the domain"),
        ("CSID flavour", "csid_flavour", "NEXT-CSID flavour, or None for unflavoured RFC 8986"),
        ("Installed LBL", "installed_lblen", "Locator-Block length as installed"),
        ("Installed LNFL", "installed_nflen", "Locator-Node+Function length as installed"),
    ]
    rows = []
    for label, key, note in dimensions:
        c, u = val("classic", key), val("usid", key)
        rows.append({
            "Dimension": label, "Classic": c, "NEXT-CSID": u,
            "Equal": "YES" if c == u else "NO",
            "Possible Confound": _confound_verdict(key, c, u),
            "Evidence": "raw/node_state/pre/<node>/ip_route_show_table_all.txt of every admitted run",
            "Note": note,
        })
    summary = {
        "classic_modes": sorted(per_rep["classic"].get("headend_mode", set())),
        "usid_modes": sorted(per_rep["usid"].get("headend_mode", set())),
        "usid_nflen_values": sorted(per_rep["usid"].get("installed_nflen", set())),
        "runs_examined": len(corpus["runs"]),
    }
    return rows, summary


def _confound_verdict(key: str, classic: str, usid: str) -> str:
    if classic == usid:
        return "NO - identical in both arms"
    if key == "headend_mode":
        return ("YES - CONFOUNDED WITH REPRESENTATION. The two arms differ in "
                "encapsulation mode as well as in SID encoding, so an observed "
                "difference at or downstream of the headend cannot be attributed "
                "to NEXT-CSID encoding alone")
    if key in {"installed_nflen", "installed_lblen", "csid_flavour"}:
        return ("NO - intrinsic to the representation: Classic carries no CSID "
                "geometry because it has no compressed SIDs")
    if key.startswith("segments_"):
        return ("EXPECTED - the segment count is what compression changes; it is "
                "the measured effect, not a confound")
    return "REVIEW"


# ---------------------------------------------------------------- bit structure

def bit_structure(corpus: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Configured geometry against the shift measured on the wire."""
    configured: dict[tuple[str, str], dict[str, Any]] = {}
    for run in corpus["runs"]:
        if run["representation"] != "usid":
            continue
        for sid in installed_state(ROOT, run)["local_sids"]:
            configured.setdefault((run["policy"], sid["node"]), sid)

    observed: dict[tuple[str, str, str], collections.Counter] = collections.defaultdict(
        collections.Counter)
    example: dict[tuple[str, str, str], tuple[str, str, str]] = {}
    for run in corpus["runs"]:
        if run["representation"] != "usid":
            continue
        for row in shift_observations(ROOT, run):
            if not row["da_changed"]:
                continue
            key = (row["policy"], row["node"], str(row["behaviour"]))
            observed[key][row["observed_shift_bits"]] += 1
            example.setdefault(key, (row["da_before"], row["da_after"],
                                     row["packet_correlation_id"]))

    rows = []
    for (policy, node, behaviour), counts in sorted(observed.items()):
        cfg = configured.get((policy, node), {})
        widths = sorted((w for w in counts if w is not None))
        n_shift = sum(v for k, v in counts.items() if k is not None)
        n_none = counts.get(None, 0)
        nflen = cfg.get("nflen")
        lblen = cfg.get("lblen")
        if nflen is None:
            verdict = ("NOT_APPLICABLE - installed without a NEXT-CSID flavour; "
                       "no Locator-Node-Function field exists")
        elif widths == [nflen] and n_none == 0:
            verdict = "MATCH - every observed shift equals the installed nflen"
        elif widths == [nflen]:
            verdict = (f"MATCH on {n_shift} intra-carrier advances; {n_none} "
                       f"transitions are not a pure shift (carrier boundary, "
                       f"encapsulation or decapsulation)")
        elif not widths:
            verdict = (f"NO INTRA-CARRIER SHIFT OBSERVED - all {n_none} transitions "
                       f"cross a header or carrier boundary")
        else:
            verdict = f"MISMATCH - observed {widths}, installed nflen={nflen}"
        ex = example.get((policy, node, behaviour), ("", "", ""))
        rows.append({
            "Policy": policy, "Node": node, "Behaviour": behaviour,
            "Installed prefix": cfg.get("prefix", "NOT_OBSERVED"),
            "Installed action": cfg.get("action", "NOT_OBSERVED"),
            "Flavour": cfg.get("flavour") or "none (unflavoured RFC 8986)",
            "LBL": lblen if lblen is not None else "N/A",
            "LNFL": nflen if nflen is not None else "N/A",
            "AL = 128-LBL-LNFL": (128 - lblen - nflen) if (lblen and nflen) else "N/A",
            "K = floor((128-LBL)/LNFL)": ((128 - lblen) // nflen) if (lblen and nflen) else "N/A",
            "Expected shift (bits)": nflen if nflen is not None else "N/A",
            "Observed shift (bits)": "; ".join(str(w) for w in widths) or "none",
            "Observations with a pure shift": n_shift,
            "Observations not a pure shift": n_none,
            "Verdict": verdict,
            "Example DA before": ex[0], "Example DA after": ex[1],
            "Example packet": ex[2],
            "Configuration evidence": cfg.get("evidence", "NOT_OBSERVED"),
        })
    summary = {
        "distinct_installed_nflen": sorted({r["LNFL"] for r in rows if r["LNFL"] != "N/A"}),
        "mismatches": [r for r in rows if r["Verdict"].startswith("MISMATCH")],
        "rows": len(rows),
    }
    return rows, summary


def main() -> int:
    corpus = load_corpus(ROOT)
    OUT.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    enc_rows, enc_sum = encap_confound(corpus)
    n1 = _write_csv(OUT / "encap_confound_audit.csv",
                    ["Dimension", "Classic", "NEXT-CSID", "Equal",
                     "Possible Confound", "Evidence", "Note"], enc_rows)

    bit_rows, bit_sum = bit_structure(corpus)
    n2 = _write_csv(OUT / "next_csid_bit_structure_audit.csv",
                    list(bit_rows[0].keys()) if bit_rows else ["Policy"], bit_rows)

    measured = collect(ROOT, corpus)
    pairs = separability(measured)
    abl = ablate(measured, pairs)
    n3 = _write_csv(OUT / "five_level_ablation.csv", list(abl[0].keys()), abl)
    n4 = _write_csv(OUT / "behaviour_separability.csv", list(pairs[0].keys()), pairs)

    (OUT / "audit_summary.json").write_text(json.dumps({
        "generated": stamp,
        "corpus": {"campaign_id": corpus.get("campaign_id"),
                   "runs": len(corpus["runs"]),
                   "run_id_set_sha256": corpus.get("run_id_set_sha256")},
        "encapsulation": enc_sum,
        "bit_structure": {k: v for k, v in bit_sum.items() if k != "mismatches"},
        "bit_structure_mismatch_count": len(bit_sum["mismatches"]),
        "ablation": {
            "execution_events_examined": measured["events"],
            "behaviour_pairs_compared": len(pairs),
            "pairs_not_separable_by_O_P": sum(
                1 for p in pairs if p["Separable by O_P alone"] == "NO"),
            "pairs_not_separable_by_O_DP": sum(
                1 for p in pairs if p["Separable by O_DP alone"] == "NO"),
            "pairs_needing_O_CP": sum(
                1 for p in pairs if p["Separable by O_P alone"] == "NO"
                and p["Separable by O_DP alone"] == "NO"),
        },
    }, indent=2) + "\n")

    print(f"encap_confound_audit.csv          {n1} rows")
    print(f"next_csid_bit_structure_audit.csv {n2} rows")
    print(f"classic headend modes : {enc_sum['classic_modes']}")
    print(f"uSID headend modes    : {enc_sum['usid_modes']}")
    print(f"installed LNFL values : {enc_sum['usid_nflen_values']}")
    print(f"bit-structure mismatches: {len(bit_sum['mismatches'])}")
    print(f"five_level_ablation.csv           {n3} rows")
    print(f"behaviour_separability.csv        {n4} rows")
    print(f"behaviour pairs needing O_CP: "
          f"{sum(1 for p in pairs if p['Separable by O_P alone'] == 'NO' and p['Separable by O_DP alone'] == 'NO')}"
          f" of {len(pairs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
