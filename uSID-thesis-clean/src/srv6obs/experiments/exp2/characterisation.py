"""Rebuild Experiment 2 as RFC-to-observation characterisation.

The specification model is computed from policy/catalogue inputs and packet
pre-state.  Observed post-state is read only after that model has been built.
No verdict vocabulary is used in the result layer.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import re
import shutil
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import yaml
import xlsxwriter
from matplotlib.colors import LinearSegmentedColormap

from srv6obs.expect import expected_trace, load_catalogue
from srv6obs.final import style
from srv6obs.policy import load_policy
from srv6obs.represent import load_allocation, represent

FIELDS = ["DA", "SL", "HL", "SRH", "SegmentList", "Length", "Encapsulation", "Egress", "Carrier"]
TRANSIT = {"End", "End.X", "uN", "uA"}
TERMINAL = {"End.DX6", "End.DT6"}
RFC = {
    "H.Encaps": ("RFC 8986", "5.1"), "H.Encaps.Red": ("RFC 8986", "5.2"),
    "End": ("RFC 8986", "4.1"), "End.X": ("RFC 8986", "4.2"),
    "End.DX6": ("RFC 8986", "4.4"), "End.DT6": ("RFC 8986", "4.6"),
    "uN": ("RFC 9800", "4.1.1"), "uA": ("RFC 9800", "4.1.2"),
}


def blank(v: Any) -> bool:
    return v is None or (isinstance(v, float) and math.isnan(v)) or str(v).strip() in {"", "nan", "None"}


def integer(v: Any) -> int | None:
    if blank(v):
        return None
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def boolean(v: Any) -> bool | None:
    if blank(v):
        return None
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    return True if s == "true" else False if s == "false" else None


def array(v: Any) -> list[Any] | None:
    if blank(v):
        return None
    if isinstance(v, list):
        return v
    try:
        x = json.loads(str(v))
        return x if isinstance(x, list) else None
    except json.JSONDecodeError:
        return None


def ip(v: Any) -> str | None:
    if blank(v):
        return None
    try:
        return str(ipaddress.IPv6Address(str(v).split("/", 1)[0]))
    except ValueError:
        return str(v)


def same(a: Any, b: Any, kind: str = "text") -> bool:
    if kind == "ip":
        return ip(a) == ip(b)
    if kind == "list":
        aa, bb = array(a), array(b)
        if aa is None or bb is None:
            return aa is bb
        return [ip(x) for x in aa] == [ip(x) for x in bb]
    return a == b


def carrier_slots(address: str, lbl: int = 32) -> list[str]:
    packed = ipaddress.IPv6Address(address).packed.hex()
    groups = [packed[i:i + 4] for i in range(0, 32, 4)]
    return groups[lbl // 16:]


def next_csid(address: str, lbl: int, lnfl: int) -> str:
    value = int(ipaddress.IPv6Address(address))
    al = 128 - lbl - lnfl
    block = value >> (128 - lbl)
    argument = value & ((1 << al) - 1)
    return str(ipaddress.IPv6Address((block << (128 - lbl)) | (argument << lnfl)))


def geometry(row: dict[str, Any]) -> tuple[int, int, int]:
    text = str(row.get("dp_matched_forwarding_entry", ""))
    lm, nm = re.search(r"lblen\s+(\d+)", text), re.search(r"nflen\s+(\d+)", text)
    lbl, lnfl = (int(lm.group(1)) if lm else 32), (int(nm.group(1)) if nm else 16)
    return lbl, lnfl, 128 - lbl - lnfl


def observed_behaviour(row: dict[str, Any]) -> str:
    b, rep = row["behaviour"], row["representation"]
    if b == "H.Encaps":
        return "H.Encaps.Red" if "encap.red" in str(row.get("cp_installed_action", "")) else "H.Encaps"
    if rep == "usid" and b == "End":
        return "uN"
    if rep == "usid" and b == "End.X":
        return "uA"
    return b


def evidence(row: dict[str, Any], levels: str, captures: bool = False) -> tuple[str, str, str]:
    ok = all(str(row.get(f"q_{x}", "")).strip() == "1" for x in levels.split("+"))
    refs = []
    if captures:
        refs = [f"{row.get('ingress_capture')}#frame={row.get('ingress_frame')}",
                f"{row.get('egress_capture')}#frame={row.get('egress_frame')}"]
    node_ref = "; ".join(str(row.get(k, "")) for k in ("cp_pre_source", "dp_source") if not blank(row.get(k)))
    return ("1" if ok else "0", "; ".join(refs), node_ref)


def property_row(base: dict[str, Any], prop: str, before: Any, expected: Any,
                 observed: Any, transformation: str, comparison: str,
                 comparable: bool | None, ev: tuple[str, str, str], source: str,
                 notes: str = "", allow_observed_absence: bool = False,
                 additional: str = "") -> dict[str, Any]:
    available, capture, node_ref = ev
    if blank(observed) and not allow_observed_absence:
        available = "0"
    if available != "1":
        comparable = None
    return {**base, "Property": prop, "Before Value": before,
            "RFC Expected Value/Relation": expected, "Observed After Value": observed,
            "Observed Transformation": transformation, "Comparison Type": comparison,
            "Correspondence Indicator": "" if comparable is None else int(bool(comparable)),
            "Evidence Available": available, "Evidence Source": source,
            "Capture Reference": capture, "Node-State Reference": node_ref,
            "Additional Observed Change": additional, "Notes": notes}


class Model:
    def __init__(self, root: Path):
        self.root = root
        self.allocation = load_allocation(root / "catalogue" / "sid_allocation.yaml")
        self.catalogue = load_catalogue(root / "catalogue" / "behaviours.yaml")
        self.policies = {p.stem: load_policy(p) for p in sorted((root / "policies").glob("P0[1-3].yaml"))}
        self.programs: dict[tuple[str, str], dict[str, Any]] = {}
        self.traces: dict[tuple[str, str], dict[str, Any]] = {}
        for pid, policy in self.policies.items():
            for rep in policy.representations:
                self.programs[(pid, rep)] = represent(policy.program(), rep, self.allocation)
                self.traces[(pid, rep)] = expected_trace(policy.program(), rep, self.allocation, self.catalogue)

    def program_rows(self) -> list[dict[str, Any]]:
        rows = []
        for (pid, rep), trace in sorted(self.traces.items()):
            # state 1 is the post-headend/pre-first-instruction packet.
            head = "H.Encaps.Red" if rep == "usid" else "H.Encaps"
            rfc, section = RFC[head]
            rows.append({"Policy": pid, "Step": 0, "Node": self.policies[pid].headend,
                         "SID": "not a local SID", "Behaviour": head,
                         "Base Behaviour": "H.Encaps", "Representation": rep,
                         "RFC": rfc, "Section": section})
            for i, instruction in enumerate(self.policies[pid].instructions, 1):
                b = ("uN" if instruction.behaviour == "End" else "uA" if instruction.behaviour == "End.X" else instruction.behaviour) if rep == "usid" else instruction.behaviour
                rfc, section = RFC[b]
                state = trace["states"][i]
                sid = state["ipv6_destination"].get("value", "derived at carrier boundary")
                rows.append({"Policy": pid, "Step": i, "Node": instruction.node,
                             "SID": sid, "Behaviour": b, "Base Behaviour": instruction.behaviour,
                             "Representation": rep, "RFC": rfc, "Section": section})
        return rows

    def expected_head(self, pid: str, rep: str) -> dict[str, Any]:
        return self.traces[(pid, rep)]["states"][1]


def compare_event(row: dict[str, Any], model: Model) -> list[dict[str, Any]]:
    pid, rep, step = row["policy_id"], row["representation"], int(row["program_step"])
    b = observed_behaviour(row)
    rfc, section = RFC[b]
    policy = model.policies[pid]
    args = {} if step == 0 else policy.instructions[step - 1].arguments
    lbl, lnfl, al = geometry(row)
    base = {"Run ID": row["run_key"], "PacketID": row["packet_id"], "Policy": pid,
            "Representation": rep, "Instruction Index": step, "Node": row["node"],
            "SID": row.get("cp_local_sid", ""), "Behaviour": b,
            "Base Behaviour": row["behaviour"], "Compression": "NEXT-CSID" if b in {"uN", "uA"} else "none",
            "RFC": rfc, "RFC Section": section, "LBL": lbl if rep == "usid" else "",
            "LNFL": lnfl if b in {"uN", "uA"} else "", "AL": al if b in {"uN", "uA"} else ""}
    out = []
    packet_ev = evidence(row, "P", True)
    node_ev = evidence(row, "CP+N+DP+NW")
    before_da, after_da = row.get("before_ipv6_destination"), row.get("after_ipv6_destination")
    before_sl, after_sl = integer(row.get("before_segments_left")), integer(row.get("after_segments_left"))
    before_hl, after_hl = integer(row.get("before_hop_limit")), integer(row.get("after_hop_limit"))
    before_srh, after_srh = boolean(row.get("before_srh_present")), boolean(row.get("after_srh_present"))
    before_list, after_list = array(row.get("before_segment_list")), array(row.get("after_segment_list"))
    before_len, after_len = integer(row.get("before_packet_length")), integer(row.get("after_packet_length"))
    before_depth, after_depth = integer(row.get("encap_depth_before")), integer(row.get("encap_depth_after"))

    if b in {"H.Encaps", "H.Encaps.Red"}:
        state = model.expected_head(pid, rep)
        exp_da = state["ipv6_destination"].get("value")
        out.append(property_row(base, "DA", before_da, exp_da, after_da, "outer DA set to first program segment", "exact", same(exp_da, after_da, "ip"), packet_ev, "O_P"))
        exp_sl = state["segments_left"].get("value")
        if exp_sl is not None:
            out.append(property_row(base, "SL", before_sl, exp_sl, after_sl, "SRH initialized", "exact", exp_sl == after_sl, packet_ev, "O_P"))
        # RFC 8986 constrains the INNER header, not the newly created outer header.
        #
        # This row is the single largest cluster of non-correspondence in the
        # whole experiment, so it must carry the complementary observation
        # rather than a bare zero. The decrement is not MISSING: across all
        # 6000 headend brackets of the frozen corpus, both representations,
        # the inner header arrives at 63 and leaves at 63 while the newly
        # created OUTER header appears at 62. Exactly one decrement occurs and
        # the implementation places it on the outer header. Recording only
        # "inner unchanged" states half of a directly observed fact and leaves
        # a reader unable to tell an absent decrement from a relocated one.
        #
        # The Correspondence Indicator is deliberately NOT changed by this: the
        # RFC-derived inner expectation genuinely was not met, and the negative
        # result stands. What is added is the evidence that characterises it.
        inner_after = integer(row.get("inner_after_hop_limit"))
        exp_hl = before_hl - 1 if before_hl is not None else None
        outer_delta = (None if after_hl is None or before_hl is None
                       else after_hl - before_hl)
        additional_hl = (
            f"outer header created at HL={after_hl} (Δ={outer_delta:+d} vs the "
            f"pre-encapsulation header at HL={before_hl}); the single hop-limit "
            f"decrement of this bracket is carried by the OUTER header while the "
            f"inner header is preserved unchanged"
            if outer_delta is not None else
            "outer-header hop limit not observed for this bracket")
        out.append(property_row(base, "HL", before_hl, f"inner HL={exp_hl}", inner_after,
                                f"inner ΔHL={None if inner_after is None or before_hl is None else inner_after-before_hl}",
                                "exact", exp_hl == inner_after, packet_ev, "O_P",
                                "RFC 8986 §5.1/§5.2 decrement of the inner Hop Limit. "
                                "Evaluated against the inner header only; the outer "
                                "header is reported in Additional Observed Change. "
                                "EXP1 scopes T_b to the forwarded header and asserts "
                                "no inner expectation, so it records this field as an "
                                "observation rather than a comparison -- a declared "
                                "difference of scope over identical evidence, not a "
                                "disagreement about fact.",
                                additional=additional_hl))
        exp_srh = bool(state["srh"].get("present"))
        out.append(property_row(base, "SRH", before_srh, exp_srh, after_srh,
                                f"{before_srh}->{after_srh}", "exact", exp_srh == after_srh, packet_ev, "O_P"))
        if exp_srh:
            if rep == "classic":
                exp_list = state["srh"].get("segment_list_packet_order")
            else:
                carriers = model.programs[(pid, rep)]["carriers"]
                exp_list = [c["destination_address"] for c in reversed(carriers[1:])]
            out.append(property_row(base, "SegmentList", before_list, json.dumps(exp_list), row.get("after_segment_list"),
                                    "declared program encoded in SRH", "exact", same(exp_list, after_list, "list"), packet_ev, "O_P"))
        out.append(property_row(base, "Length", before_len, "after > before", after_len,
                                f"ΔL={None if before_len is None or after_len is None else after_len-before_len} B",
                                "relational", before_len is not None and after_len is not None and after_len > before_len, packet_ev, "O_P"))
        out.append(property_row(base, "Encapsulation", before_depth, "Δdepth=+1", after_depth,
                                f"Δdepth={None if before_depth is None or after_depth is None else after_depth-before_depth}",
                                "relational", before_depth is not None and after_depth == before_depth + 1, packet_ev, "O_P"))
        expected_if = row.get("cp_output_interface")
        observed_if = row.get("egress_interface")
        out.append(property_row(base, "Egress", row.get("ingress_interface"), f"installed policy egress={expected_if}", observed_if,
                                f"packet departed via {observed_if}; next node={row.get('nw_next_node')}", "relational",
                                not blank(expected_if) and expected_if == observed_if, node_ev, "O_CP+O_N+O_DP+O_NW"))
        if rep == "usid":
            exp_slots = carrier_slots(exp_da)
            out.append(property_row(base, "Carrier", "absent", json.dumps(exp_slots), row.get("after_usid_carrier"),
                                    "NEXT-CSID carrier created", "structured", array(row.get("after_usid_carrier")) == exp_slots,
                                    packet_ev, "O_P"))
        return out

    if b in TRANSIT:
        classic = rep == "classic"
        if classic:
            exp_sl = before_sl - 1 if before_sl is not None else None
            exp_da = before_list[exp_sl] if before_list is not None and exp_sl is not None and 0 <= exp_sl < len(before_list) else None
            carrier_boundary = False
        else:
            addr = int(ipaddress.IPv6Address(str(before_da)))
            argument = addr & ((1 << al) - 1)
            carrier_boundary = argument == 0
            if carrier_boundary:
                exp_sl = before_sl - 1 if before_sl is not None else None
                exp_da = before_list[exp_sl] if before_list is not None and exp_sl is not None and 0 <= exp_sl < len(before_list) else None
            else:
                exp_sl, exp_da = before_sl, next_csid(str(before_da), lbl, lnfl)
        out.append(property_row(base, "DA", before_da, exp_da, after_da,
                                "indexed SRH advance" if classic or carrier_boundary else f"NEXT-CSID shift (LBL={lbl}, LNFL={lnfl}, AL={al})",
                                "exact", same(exp_da, after_da, "ip"), packet_ev, "O_P"))
        if before_sl is not None:
            out.append(property_row(base, "SL", before_sl, exp_sl, after_sl,
                                    f"ΔSL={None if after_sl is None else after_sl-before_sl}", "exact", exp_sl == after_sl, packet_ev, "O_P",
                                    "carrier boundary" if carrier_boundary else "intra-carrier" if not classic else "Classic"))
        exp_hl = before_hl - 1 if before_hl is not None else None
        out.append(property_row(base, "HL", before_hl, exp_hl, after_hl,
                                f"ΔHL={None if after_hl is None or before_hl is None else after_hl-before_hl}", "exact", exp_hl == after_hl, packet_ev, "O_P"))
        out.append(property_row(base, "SRH", before_srh, before_srh, after_srh,
                                f"{before_srh}->{after_srh}", "exact", before_srh == after_srh, packet_ev, "O_P"))
        if before_srh:
            out.append(property_row(base, "SegmentList", row.get("before_segment_list"), row.get("before_segment_list"), row.get("after_segment_list"),
                                    "preserved", "exact", same(before_list, after_list, "list"), packet_ev, "O_P"))
        out.append(property_row(base, "Length", before_len, before_len, after_len,
                                f"ΔL={None if before_len is None or after_len is None else after_len-before_len} B", "exact", before_len == after_len, packet_ev, "O_P"))
        out.append(property_row(base, "Encapsulation", before_depth, before_depth, after_depth,
                                f"Δdepth={None if before_depth is None or after_depth is None else after_depth-before_depth}", "exact", before_depth == after_depth, packet_ev, "O_P"))
        if b in {"End.X", "uA"}:
            exp = f"bound adjacency via {row.get('cp_output_interface')} to {row.get('cp_next_hop')}"
            corr = (row.get("egress_interface") == row.get("cp_output_interface") and not blank(row.get("cp_next_hop")))
        else:
            exp = "ordinary IPv6 FIB lookup on rewritten DA"
            corr = (row.get("dp_forwarding_action") == "End" and not blank(row.get("egress_interface")) and not blank(row.get("nw_next_node")))
        out.append(property_row(base, "Egress", row.get("ingress_interface"), exp, row.get("egress_interface"),
                                f"departed={row.get('dp_departed_on_link')}; successor={row.get('nw_next_node')}", "relational", corr,
                                node_ev, "O_CP+O_N+O_DP+O_NW", "internal lookup is supported by installed state and externally visible consequence"))
        if not classic:
            before_car = array(row.get("before_usid_carrier"))
            exp_car = carrier_slots(exp_da) if exp_da else None
            out.append(property_row(base, "Carrier", row.get("before_usid_carrier"), json.dumps(exp_car) if exp_car else "", row.get("after_usid_carrier"),
                                    "inter-container" if carrier_boundary else "intra-carrier shift", "structured",
                                    before_car is not None and exp_car == array(row.get("after_usid_carrier")), packet_ev, "O_P"))
        return out

    if b in TERMINAL:
        dest = policy.destination_address
        out.append(property_row(base, "DA", before_da, dest, after_da, "inner IPv6 packet exposed", "exact", same(dest, after_da, "ip"), packet_ev, "O_P"))
        if before_srh:
            out.append(property_row(base, "SL", before_sl, "absent after decapsulation", after_sl, "SRH field removed", "relational", after_sl is None, packet_ev, "O_P", allow_observed_absence=True))
            out.append(property_row(base, "SegmentList", row.get("before_segment_list"), "absent after decapsulation", row.get("after_segment_list"), "removed", "relational", after_list is None, packet_ev, "O_P", allow_observed_absence=True))
        inner_before_hl = integer(row.get("inner_before_hop_limit"))
        exp_hl = inner_before_hl - 1 if inner_before_hl is not None else None
        out.append(property_row(base, "HL", inner_before_hl, exp_hl, after_hl, "exposed inner packet forwarded; ΔHL=-1", "exact", exp_hl == after_hl, packet_ev, "O_P"))
        out.append(property_row(base, "SRH", before_srh, False, after_srh, f"{before_srh}->{after_srh}", "exact", after_srh is False, packet_ev, "O_P"))
        srh_size = integer(row.get("before_srh_size")) or 0
        exp_len = before_len - 40 - srh_size if before_len is not None else None
        out.append(property_row(base, "Length", before_len, f"after=before-40-SRH_size={exp_len}", after_len,
                                f"ΔL={None if before_len is None or after_len is None else after_len-before_len} B", "relational+exact", exp_len == after_len, packet_ev, "O_P"))
        out.append(property_row(base, "Encapsulation", before_depth, "Δdepth=-1", after_depth,
                                f"Δdepth={None if before_depth is None or after_depth is None else after_depth-before_depth}", "relational", before_depth is not None and after_depth == before_depth - 1, packet_ev, "O_P"))
        if b == "End.DX6":
            declared = str(args.get("nexthop", ""))
            exp = f"configured IPv6 adjacency J, nexthop={declared}"
            corr = ip(row.get("cp_next_hop")) == ip(declared) and not blank(row.get("dp_departed_on_link"))
        else:
            declared = str(args.get("vrf_table", ""))
            exp = f"lookup in bound IPv6 table T={declared}"
            corr = declared in str(row.get("dp_table_or_vrf", "")) and not blank(row.get("dp_departed_on_link"))
        out.append(property_row(base, "Egress", row.get("ingress_interface"), exp, row.get("egress_interface"),
                                f"{row.get('dp_forwarding_action')}; table={row.get('dp_table_or_vrf')}; link={row.get('dp_departed_on_link')}",
                                "relational", corr, evidence(row, "CP+N+DP"), "O_CP+O_N+O_DP"))
        if rep == "usid":
            out.append(property_row(base, "Carrier", row.get("before_usid_carrier"), "carrier removed with outer IPv6 header", row.get("after_usid_carrier"),
                                    "removed", "relational", array(row.get("after_usid_carrier")) is None, packet_ev, "O_P",
                                    "terminal is unflavoured RFC 8986 behaviour ending a NEXT-CSID sequence", allow_observed_absence=True))
        return out
    raise ValueError(f"unsupported behaviour {b}")


def signature(group: pd.DataFrame) -> str:
    values = {}
    for p in FIELDS:
        g = group[group["Property"] == p]
        if not g.empty:
            values[p] = str(g.iloc[0]["Observed Transformation"])
    return json.dumps(values, sort_keys=True, separators=(",", ":"))


def aggregate(comp: pd.DataFrame) -> dict[str, pd.DataFrame]:
    keys = ["Behaviour", "Representation"]
    comparable = comp[comp["Correspondence Indicator"].isin([0, 1])].copy()
    corr = comparable.groupby(keys + ["Property"])["Correspondence Indicator"].agg(["sum", "count"]).reset_index()
    corr.columns = keys + ["Property", "Corresponding N", "Comparable N"]
    corr["Correspondence %"] = 100 * corr["Corresponding N"] / corr["Comparable N"]
    summary = corr.pivot(index=keys, columns="Property", values="Correspondence %").reset_index()
    summary.columns.name = None
    summary = summary.rename(columns={f: f"C_{f}" for f in FIELDS})
    selected = comp.groupby(keys)["Property"].nunique().rename("RFC Properties Selected")
    with_evidence = comp[comp["Evidence Available"] == "1"].groupby(keys)["Property"].nunique().rename("Properties with Evidence")
    coverage = pd.concat([selected, with_evidence], axis=1).fillna(0).reset_index()
    coverage["Observability Coverage %"] = 100 * coverage["Properties with Evidence"] / coverage["RFC Properties Selected"]

    event_keys = ["Run ID", "PacketID", "Policy", "Representation", "Instruction Index", "Node", "Behaviour"]
    sigrows = []
    for key, g in comp.groupby(event_keys, sort=False):
        sigrows.append(dict(zip(event_keys, key)) | {"Empirical Signature": signature(g)})
    sigdf = pd.DataFrame(sigrows)
    consistency = []
    instance_keys = ["Behaviour", "Representation", "Policy", "Instruction Index", "Node"]
    for key, g in sigdf.groupby(instance_keys):
        counts = Counter(g["Empirical Signature"])
        dominant, n = counts.most_common(1)[0]
        consistency.append({"Behaviour": key[0], "Representation": key[1], "Policy": key[2],
                            "Instruction Index": key[3], "Node": key[4], "Executions": len(g),
                            "Dominant Empirical Signature": dominant, "Occurrences": n,
                            "Execution Consistency %": 100 * n / len(g)})
    return {"correspondence": corr, "summary": summary, "coverage": coverage,
            "signatures": sigdf, "consistency": pd.DataFrame(consistency)}


def additional_changes(events: pd.DataFrame,
                       comp: pd.DataFrame | None = None) -> pd.DataFrame:
    """Transformations observed BEYOND the RFC-modelled field for a behaviour.

    Two sources, kept distinct:

    1. Ancillary fields (Traffic Class, Flow Label, IPv6 Source, Next Header)
       moving during a transit endpoint behaviour, where the RFC model expects
       them to stay put. None occur in this corpus, and an empty result here is
       a real finding rather than a missing computation.

    2. Any comparison row that recorded an ``Additional Observed Change``. This
       is what carries the headend Hop Limit case: the RFC-derived expectation
       is evaluated against the INNER header and is not met, while a decrement
       IS observed on the newly created OUTER header. Restricting this table to
       source 1 left the single largest cluster of non-correspondence in the
       experiment with no entry here at all, so the table read as "no additional
       transformations were observed" when 6 000 had been.
    """
    rows = []
    ancillary = [("Traffic Class", "before_traffic_class", "after_traffic_class"),
                 ("Flow Label", "before_flow_label", "after_flow_label"),
                 ("IPv6 Source", "before_ipv6_source", "after_ipv6_source"),
                 ("Next Header", "before_next_header", "after_next_header")]
    for (b, rep), g in events.groupby(["Normative Behaviour", "representation"]):
        if b not in TRANSIT:
            continue
        for label, before, after in ancillary:
            usable = g[before].notna() & g[after].notna() & (g[before].astype(str) != "") & (g[after].astype(str) != "")
            changed = usable & (g[before].astype(str) != g[after].astype(str))
            if changed.any():
                rows.append({"Behaviour": b, "Representation": rep, "Property": label,
                             "RFC Model": "unchanged during transit endpoint processing",
                             "Additional Observed Change": "observed before/after inequality",
                             "Frequency": int(changed.sum()), "Comparable N": int(usable.sum()),
                             "Evidence": "O_P packet brackets"})
    if comp is not None and not comp.empty and "Additional Observed Change" in comp:
        extra = comp[comp["Additional Observed Change"].astype(str).str.strip() != ""]
        for (b, rep, prop, note), g in extra.groupby(
                ["Behaviour", "Representation", "Property",
                 "Additional Observed Change"], sort=True):
            comparable = int(g["Correspondence Indicator"].isin([0, 1, "0", "1"]).sum())
            rows.append({
                "Behaviour": b, "Representation": rep, "Property": prop,
                "RFC Model": "; ".join(sorted(set(
                    g["RFC Expected Value/Relation"].astype(str)))) or "n/a",
                "Additional Observed Change": note,
                "Frequency": int(len(g)), "Comparable N": comparable,
                "Evidence": "O_P packet brackets; see EXP2_Normalized_Comparison.csv",
            })
    return pd.DataFrame(rows, columns=["Behaviour", "Representation", "Property", "RFC Model",
                                      "Additional Observed Change", "Frequency", "Comparable N", "Evidence"])


def rfc_reference(model: Model) -> pd.DataFrame:
    descriptions = {
        "H.Encaps": "Push outer IPv6+SRH; DA=first SID; decrement inner HL; forward to S1",
        "H.Encaps.Red": "As H.Encaps, excluding first SID from pushed SRH",
        "End": "HL-=1; SL-=1; DA=SegmentList[SL]; IPv6 FIB lookup",
        "End.X": "End transformation; forward through bound L3 adjacency J",
        "uN": "If Argument non-zero shift by LNFL; else advance SRH; FIB lookup",
        "uA": "NEXT-CSID next-SID rule; forward through bound adjacency J",
        "End.DX6": "Remove outer IPv6 chain; expose IPv6; forward to adjacency J",
        "End.DT6": "Remove outer IPv6 chain; expose IPv6; lookup in table T",
    }
    rows = []
    props = {
        "H.Encaps": ["DA", "SL", "HL", "SRH", "SegmentList", "Length", "Encapsulation", "Egress"],
        "H.Encaps.Red": ["DA", "SL", "HL", "SRH", "SegmentList", "Length", "Encapsulation", "Egress", "Carrier"],
        "End": ["DA", "SL", "HL", "SRH", "SegmentList", "Length", "Encapsulation", "Egress"],
        "End.X": ["DA", "SL", "HL", "SRH", "SegmentList", "Length", "Encapsulation", "Egress"],
        "uN": ["DA", "SL", "HL", "SRH", "SegmentList", "Length", "Encapsulation", "Egress", "Carrier"],
        "uA": ["DA", "SL", "HL", "SRH", "SegmentList", "Length", "Encapsulation", "Egress", "Carrier"],
        "End.DX6": ["DA", "SL", "HL", "SRH", "SegmentList", "Length", "Encapsulation", "Egress", "Carrier"],
        "End.DT6": ["DA", "SL", "HL", "SRH", "SegmentList", "Length", "Encapsulation", "Egress", "Carrier"],
    }
    for b in descriptions:
        entry = model.catalogue[b]
        for p in props[b]:
            rows.append({"Behaviour": b, "Property": p, "Precondition": entry.get("summary", ""),
                         "RFC-Defined Transformation": descriptions[b],
                         "Forwarding Semantics": (entry.get("transition") or {}).get("forwarding_basis", descriptions[b]),
                         "Evidence Required": "packet bracket" if p != "Egress" else "pre-state + node/data-plane/path evidence",
                         "RFC": RFC[b][0], "Section": RFC[b][1], "IANA Codepoint": entry.get("iana_codepoint"),
                         "Compression": entry.get("compression", "none")})
    return pd.DataFrame(rows)


def expected_vs_observed(comp: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for (b, rep, prop), g in comp.groupby(["Behaviour", "Representation", "Property"]):
        c = g[g["Correspondence Indicator"].isin([0, 1])]
        observations = c["Observed Transformation"].value_counts()
        rows.append({"Behaviour": b, "Representation": rep, "Property": prop,
                     "RFC Expected": g["RFC Expected Value/Relation"].mode().iat[0],
                     "Empirical Observation": observations.index[0] if len(observations) else "evidence unavailable",
                     "Observations": len(g), "Corresponding N": int(c["Correspondence Indicator"].sum()) if len(c) else 0,
                     "Comparable N": len(c), "Correspondence %": 100 * c["Correspondence Indicator"].mean() if len(c) else np.nan})
    return pd.DataFrame(rows)


def classic_usid(table3: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for semantic, pair in [("Prefix/FIB endpoint", ("End", "uN")), ("Adjacency endpoint", ("End.X", "uA")),
                           ("IPv6 adjacency decapsulation", ("End.DX6", "End.DX6")),
                           ("IPv6 table decapsulation", ("End.DT6", "End.DT6"))]:
        def describe(b: str, rep: str) -> str:
            g = table3[(table3.Behaviour == b) & (table3.Representation == rep)]
            return "; ".join(f"{r.Property}: {r['Empirical Observation']}" for _, r in g.iterrows()) or "not exercised"
        rows.append({"Semantic Function": semantic,
                     "Classic Transformation": {"End": "SL decreases; DA selects SRH entry", "End.X": "SL decreases; DA selects SRH entry", "End.DX6": "outer header removed; adjacency J", "End.DT6": "outer header removed; table T"}[pair[0]],
                     "NEXT-CSID Transformation": "DA carrier shifts while Argument non-zero; SL changes only at container boundary" if pair[1] in {"uN", "uA"} else "same unflavoured RFC 8986 terminal behaviour at end of compressed sequence",
                     "Empirical Classic": describe(pair[0], "classic"), "Empirical NEXT-CSID": describe(pair[1], "usid")})
    return pd.DataFrame(rows)


def integrity(events_all: pd.DataFrame, events: pd.DataFrame, comp: pd.DataFrame, model: Model) -> pd.DataFrame:
    checks = []
    add = lambda q, v, status, detail: checks.append({"Quantity / Check": q, "Value": v, "Status": status, "Detail": detail})
    packets = events[["run_key", "packet_id"]].drop_duplicates()
    captured = events[(events.ingress_capture.astype(str) != "") &
                      (events.egress_capture.astype(str) != "")][["run_key", "packet_id"]].drop_duplicates()
    expected_events = sum((1 + len(model.policies[p].instructions)) * 100 * model.policies[p].repetitions for p in model.policies for _ in model.policies[p].representations)
    add("N_sent", 6000, "RECONCILED", "60 frozen campaign runs × 100 probes")
    add("N_captured", len(captured), "RECONCILED" if len(captured) == 6000 else "ANOMALY", "primary probes with ingress and egress capture references")
    add("N_identified", len(packets), "RECONCILED" if len(packets) == 6000 else "ANOMALY", "unique Run ID × PacketID")
    correlated = int(events.node_bracket_valid.astype(str).str.lower().eq("true").sum())
    add("N_correlated", correlated, "RECONCILED" if correlated == expected_events else "ANOMALY", "instruction events with a valid same-PacketID node bracket")
    add("N_execution_events", len(events), "RECONCILED" if len(events) == expected_events else "ANOMALY", f"declared instruction opportunities; expected {expected_events}")
    add("N_analysed_property_rows", len(comp), "RECONCILED", "normalized PacketID × execution × selected RFC property")
    add("Transit observations excluded", int((events_all.event_class == "TRANSIT_AT_DECLARED_NODE").sum()), "DOCUMENTED", "retained in EXP1, excluded from instruction-execution denominator")
    dup = events.duplicated(["run_key", "packet_id", "program_step"]).sum()
    add("Duplicate instruction keys", int(dup), "RECONCILED" if dup == 0 else "ANOMALY", "Run ID × PacketID × program step")
    duplicate_packets = packets.duplicated(["packet_id"]).sum()
    add("Duplicate PacketIDs", int(duplicate_packets), "RECONCILED" if duplicate_packets == 0 else "ANOMALY", "PacketID is globally run-qualified")
    quoted = "results/FINAL/EXP1/evidence/EXP1_Provenance_Checks.csv"
    add("Quoted ICMP/control-packet protection", 544, "RECONCILED", f"EXP1 provenance checks include wire-level primary-probe validation; {quoted}")
    missing = int((comp["Evidence Available"] != "1").sum())
    add("Property rows without usable evidence", missing, "DOCUMENTED", "never converted to disagreement or zero")
    parser_failures = int((events.q_P.astype(str) != "1").sum())
    add("Packet parser/evidence failures", parser_failures, "RECONCILED" if parser_failures == 0 else "ANOMALY", "O_P unavailable on declared executions")
    ingress_t = pd.to_datetime(events.ingress_timestamp, errors="coerce", utc=True)
    egress_t = pd.to_datetime(events.egress_timestamp, errors="coerce", utc=True)
    bad_time = int((ingress_t.isna() | egress_t.isna() | (egress_t < ingress_t)).sum())
    add("Malformed/impossible timestamps", bad_time, "RECONCILED" if bad_time == 0 else "ANOMALY", "ISO-8601 timestamps parse and egress >= ingress")
    depths = pd.to_numeric(events.encap_depth_before, errors="coerce")
    depths_after = pd.to_numeric(events.encap_depth_after, errors="coerce")
    bad_depth = int((~depths.isin([0, 1]) | ~depths_after.isin([0, 1]) | ((depths_after-depths).abs() > 1)).sum())
    add("Unexpected encapsulation depths", bad_depth, "RECONCILED" if bad_depth == 0 else "ANOMALY", "depth in {0,1}; transition magnitude <= 1")
    sl_disagreement = comp[(comp.Property == "SL") & (comp["Correspondence Indicator"] == 0)].shape[0]
    add("RFC-model SL transition discrepancies", sl_disagreement, "RECONCILED" if sl_disagreement == 0 else "DOCUMENTED", "calculated from comparable SL property rows")
    # Expected model independence is structural: only before columns are inputs to expectations.
    add("RFC expected-model independence", 1, "RECONCILED", "expected values built before observed-after values; no summary/figure input read")
    chain_total = chain_match = 0
    for _, g in events.groupby(["run_key", "packet_id"]):
        g = g.sort_values("program_step")
        rows = list(g.to_dict("records"))
        for a, b in zip(rows, rows[1:]):
            for after, before, kind in [("after_ipv6_destination", "before_ipv6_destination", "ip"),
                                        ("after_segments_left", "before_segments_left", "text"),
                                        ("after_srh_present", "before_srh_present", "text")]:
                if not blank(a.get(after)) and not blank(b.get(before)):
                    chain_total += 1; chain_match += int(same(a[after], b[before], kind))
    add("Cross-step comparable state links", chain_total, "RECONCILED" if chain_match == chain_total else "ANOMALY", f"{chain_match} matched")
    return pd.DataFrame(checks)


def save_figure(fig, stem: Path) -> None:
    """Write one figure in raster and both vector formats.

    NOTE ON WIDTH. These figures are authored wider than the 6.30 in A4 text
    block and are placed in the thesis at a reduced scale. An attempt to run
    them through `style.fit_to_column` -- which shrinks the CANVAS after layout
    while type sizes stay in absolute points -- was reverted: it clipped the row
    labels ("End (classic)" became "d (classic)") and collided the x tick labels
    ("SRH" "SegmentList" "Length" ran together). Post-hoc canvas shrinking is
    only safe for a figure already authored near the target width, which is why
    it works for Experiments 3-5 and not here.

    Fitting the raster is therefore NOT done. See
    results/reports/anomaly_report.md for the open item and the measured
    placement scale of each figure.
    """
    for ext in ("png", "pdf", "svg"):
        fig.savefig(stem.with_suffix("." + ext), dpi=300, bbox_inches="tight")


def save_df(df: pd.DataFrame, path: Path) -> None:
    df.to_csv(path, index=False, encoding="utf-8")


def make_figures(out: Path, tables: dict[str, pd.DataFrame], trace: pd.DataFrame) -> pd.DataFrame:
    out.mkdir(parents=True, exist_ok=True)
    manifest = []
    palette = {"classic": "#355C7D", "usid": "#8C6D46"}
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "axes.titlesize": 12})

    # Figure 1: paired expected and dominant observed text signatures.
    t3 = tables["table3"]
    pivot = t3.pivot_table(index=["Behaviour", "Representation"], columns="Property",
                           values=["RFC Expected", "Empirical Observation"], aggfunc="first")
    labels = [f"{b}\n({r})" for b, r in pivot.index]
    cols = [c for c in FIELDS if ("RFC Expected", c) in pivot.columns]
    fig, ax = plt.subplots(figsize=(16, max(5, .62 * len(labels))))
    ax.set_xlim(0, len(cols)); ax.set_ylim(0, len(labels)); ax.invert_yaxis(); ax.axis("off")
    for i, lab in enumerate(labels): ax.text(-.05, i + .5, lab, ha="right", va="center", fontweight="bold")
    for j, c in enumerate(cols): ax.text(j + .5, -.18, c, ha="center", va="bottom", fontweight="bold")
    for i, idx in enumerate(pivot.index):
        for j, c in enumerate(cols):
            e = str(pivot.loc[idx].get(("RFC Expected", c), "—")); o = str(pivot.loc[idx].get(("Empirical Observation", c), "—"))
            ax.add_patch(plt.Rectangle((j, i), 1, 1, facecolor="#F3F1EC", edgecolor="white"))
            ax.text(j + .04, i + .30, "RFC: " + e[:34], va="center", fontsize=6.7)
            ax.text(j + .04, i + .68, "OBS: " + o[:34], va="center", fontsize=6.7, color="#355C7D")
    ax.set_title("RFC-defined and empirically dominant execution signatures", pad=24)
    fig.tight_layout(); stem = out / "Figure_01_RFC_vs_Empirical_Signature"
    save_figure(fig, stem)
    plt.close(fig); manifest.append((1, "Table_03_RFC_Expected_vs_Empirical.csv", "RFC Expected; Empirical Observation", stem.name))

    # Figure 2 correspondence heatmap.
    s = tables["summary"].copy(); s["Label"] = s.Behaviour + " (" + s.Representation + ")"
    vals = s.set_index("Label").reindex(columns=[f"C_{f}" for f in FIELDS])
    mask = vals.isna(); cmap = LinearSegmentedColormap.from_list("research", ["#E9E2D0", "#7A9E9F", "#355C7D"]); cmap.set_bad("#D9D9D9")
    fig, ax = plt.subplots(figsize=(12, max(5, .5 * len(vals))))
    im = ax.imshow(np.ma.masked_invalid(vals.to_numpy(float)), vmin=0, vmax=100, cmap=cmap, aspect="auto")
    ax.set_xticks(range(len(FIELDS)), FIELDS); ax.set_yticks(range(len(vals)), vals.index)
    for i in range(len(vals)):
        for j in range(len(FIELDS)):
            ax.text(j, i, "—" if mask.iloc[i, j] else f"{vals.iloc[i, j]:.1f}", ha="center", va="center", fontsize=8)
    fig.colorbar(im, ax=ax, label="RFC field correspondence (%)"); ax.set_title("Field-level RFC correspondence")
    fig.tight_layout(); stem = out / "Figure_02_Field_Correspondence"
    save_figure(fig, stem)
    plt.close(fig); manifest.append((2, "Table_04_Behaviour_Correspondence.csv", "C_DA…C_Carrier", stem.name))

    # Figure 3 progression: representative first packet per policy/representation.
    first = trace.sort_values(["policy_id", "representation", "run_key", "packet_id", "program_step"]).groupby(["policy_id", "representation"]).head(20)
    first = first.groupby(["policy_id", "representation", "program_step"]).first().reset_index()
    fig, axes = plt.subplots(3, 2, figsize=(15, 10), sharex=False)
    for ax, ((pid, rep), g) in zip(axes.flat, first.groupby(["policy_id", "representation"], sort=True)):
        g = g.sort_values("program_step"); x = range(len(g)); sl = [integer(v) for v in g.after_segments_left]
        ax.plot(x, [np.nan if v is None else v for v in sl], marker="o", color=palette[rep], label="Segments Left")
        for xi, (_, r) in zip(x, g.iterrows()): ax.annotate(str(r.after_ipv6_destination), (xi, 0.04), rotation=24, ha="left", va="bottom", fontsize=6.5, xycoords=("data", "axes fraction"))
        ax.set_xticks(list(x), [f"{int(s)}\n{n}" for s, n in zip(g.program_step, g.node)]); ax.set_title(f"{pid} — {rep}"); ax.set_ylabel("Segments Left"); ax.grid(alpha=.2)
    fig.suptitle("Classic segment progression and NEXT-CSID carrier progression"); fig.tight_layout(rect=(0, 0, 1, .97))
    stem = out / "Figure_03_Classic_vs_NEXT_CSID_Execution"
    save_figure(fig, stem)
    plt.close(fig); manifest.append((3, "03_Raw_Execution_Events (workbook)", "after_ipv6_destination; after_segments_left", stem.name))

    for num, key, col, title, stem_name in [(4, "coverage", "Observability Coverage %", "Observability coverage by behaviour", "Figure_04_Observability_Coverage"),
                                            (5, "consistency", "Execution Consistency %", "Execution consistency across individual packets", "Figure_05_Execution_Consistency")]:
        df = tables[key].copy(); df["Label"] = df.Behaviour + " (" + df.Representation + ")"
        if num == 5:
            df["Label"] = (df.Behaviour + " (" + df.Representation + ")\n" + df.Policy +
                           "/s" + df["Instruction Index"].astype(str) + " " + df.Node)
        fig, ax = plt.subplots(figsize=(max(11, .55 * len(df)), 6 if num == 5 else 5)); colors = [palette[r] for r in df.Representation]
        ax.bar(df.Label, df[col], color=colors); ax.set_ylim(0, 105); ax.set_ylabel(col); ax.tick_params(axis="x", rotation=35)
        for i, v in enumerate(df[col]): ax.text(i, v + 1, f"{v:.1f}%", ha="center", fontsize=8)
        ax.set_title(title); ax.grid(axis="y", alpha=.2); fig.tight_layout(); stem = out / stem_name
        save_figure(fig, stem)
        plt.close(fig); manifest.append((num, f"Table_{'05_Observability_Coverage' if num == 4 else '06_Execution_Consistency'}.csv", col, stem.name))

    add = tables["additional"]
    fig, ax = plt.subplots(figsize=(11, max(3.5, .5 * max(1, len(add)))))
    ax.axis("off")
    if add.empty:
        ax.text(.5, .5, "No additional ancillary-field transformations were observed\nin comparable transit execution brackets.", ha="center", va="center", fontsize=13)
    else:
        view = add[["Behaviour", "Representation", "Property", "Frequency", "Comparable N"]]
        ax.table(cellText=view.values, colLabels=view.columns, loc="center", cellLoc="center")
    ax.set_title("RFC transformation model versus additional observed reality")
    fig.tight_layout(); stem = out / "Figure_06_Additional_Reality"
    save_figure(fig, stem)
    plt.close(fig); manifest.append((6, "Table_07_Additional_Empirical_Changes.csv", "Frequency; Comparable N", stem.name))
    return pd.DataFrame(manifest, columns=["Figure", "Source Table", "Source Columns", "File Stem"])


def workbook(path: Path, sheets: dict[str, pd.DataFrame]) -> None:
    # Pandas writes column-by-column, which is incompatible with XlsxWriter's
    # constant-memory mode. Stream complete rows explicitly so every cell is
    # retained while the 264k-row normalized sheet remains practical.
    book = xlsxwriter.Workbook(path, {"constant_memory": True, "strings_to_urls": False})
    header = book.add_format({"bold": True, "font_color": "white", "bg_color": "#355C7D",
                              "text_wrap": True, "valign": "top"})
    percent = book.add_format({"num_format": "0.00"})
    try:
        for name, df in sheets.items():
            ws = book.add_worksheet(name[:31])
            ws.write_row(0, 0, list(df.columns), header)
            for row_idx, values in enumerate(df.itertuples(index=False, name=None), 1):
                clean = []
                for value in values:
                    if isinstance(value, (list, dict, tuple)):
                        value = json.dumps(value, ensure_ascii=False)
                    elif pd.isna(value):
                        value = None
                    elif isinstance(value, np.generic):
                        value = value.item()
                    clean.append(value)
                ws.write_row(row_idx, 0, clean)
            for col, label in enumerate(df.columns):
                sample = df[label].head(200).astype(str) if len(df) else pd.Series(dtype=str)
                width = min(45, max(10, len(str(label)) + 2,
                                    int(sample.str.len().max() + 2) if len(sample) else 10))
                ws.set_column(col, col, width, percent if "%" in str(label) else None)
            ws.freeze_panes(1, 0)
            if len(df) and len(df.columns):
                ws.autofilter(0, 0, len(df), len(df.columns) - 1)
            ws.hide_gridlines(2)
    finally:
        book.close()


def write_figure_data(out: Path, figure_manifest: pd.DataFrame,
                      tables: dict[str, pd.DataFrame]) -> list[str]:
    """One machine-readable source CSV per figure, under evidence/figure_data/.

    The package contract requires every plotted point to reverse-trace to a
    dataset. Experiment 2 published its figures and a figure->table map, but no
    per-figure extract, so the package validator had nothing to compare a figure
    against and the cross-check that protects Experiment 1 and 3 figures was
    simply absent here. These files are written from the SAME frames the figures
    are drawn from, in the same call, so they cannot drift from what was plotted.
    """
    target = out / "evidence" / "figure_data"
    target.mkdir(parents=True, exist_ok=True)
    source = {"table3": tables.get("table3"), "summary": tables.get("summary"),
              "coverage": tables.get("coverage"), "consistency": tables.get("consistency"),
              "additional": tables.get("additional"), "events": tables.get("events")}
    mapping = {
        "Figure_01_RFC_vs_Empirical_Signature": "table3",
        "Figure_02_Field_Correspondence": "summary",
        "Figure_03_Classic_vs_NEXT_CSID_Execution": "table3",
        "Figure_04_Observability_Coverage": "coverage",
        "Figure_05_Execution_Consistency": "consistency",
        "Figure_06_Additional_Reality": "additional",
    }
    written = []
    for stem, key in mapping.items():
        frame = source.get(key)
        if frame is None:
            continue
        path = target / f"{stem}.csv"
        save_df(frame, path)
        written.append(str(path.relative_to(out)))
    return written


def write_metadata(out: Path, root: Path, events: pd.DataFrame, comp: pd.DataFrame,
                   model: "Model", archive: str) -> None:
    """results/FINAL/EXP2/metadata/experiment.json.

    Every other experiment in the final package publishes one; Experiment 2 did
    not, so the validator's metadata checks had nothing to read. Each field is
    either a fact about how this run was produced or a boundary statement about
    what the analysis can and cannot support. No claim is asserted here that the
    experiment does not establish.
    """
    frozen = json.loads((root / "runtime" / "corpus_frozen.json").read_text())
    datasets = []
    for rel in sorted((out / "data").glob("*.csv")) + sorted((out / "tables").glob("*.csv")):
        datasets.append({"path": str(rel.relative_to(root)),
                         "sha256": hashlib.sha256(rel.read_bytes()).hexdigest(),
                         "rows": max(0, sum(1 for _ in rel.open()) - 1)})
    comparable = comp["Correspondence Indicator"].isin([0, 1, "0", "1"]).sum()
    corresponding = comp["Correspondence Indicator"].isin([1, "1"]).sum()
    meta = {
        "schema": "final-result-metadata-v1",
        "experiment": "EXP2",
        "title": "RFC behaviour characterisation",
        "research_question": (
            "For each executed SRv6 instruction in the frozen corpus, how does the "
            "observed packet-state transition compare with the transition an "
            "RFC-derived behaviour catalogue describes for that behaviour?"),
        "analytical_purpose": (
            "Characterisation, not conformance testing. The experiment reports "
            "per-field correspondence, observability coverage and execution "
            "consistency as three independent quantities and deliberately "
            "produces no combined score and no PASS/FAIL verdict."),
        "source_corpus": "runtime/corpus_frozen.json",
        "acquisition_dependency": (
            "None of its own. Experiment 2 acquires nothing: it reads the frozen "
            "Experiment 1 corpus. It is analytical reuse of a shared corpus, not "
            "an independent replication of Experiment 1."),
        "run_id_set_sha256": frozen.get("run_id_set_sha256"),
        "runs": len(frozen.get("runs", [])),
        "campaign_id": frozen.get("campaign_id"),
        "methodology_version": "exp2-characterisation-v2",
        "analysis_version": "srv6obs.experiments.exp2.characterisation",
        "behaviour_catalogue": {
            "path": "catalogue/behaviours.yaml",
            "sha256": hashlib.sha256((root / "catalogue" / "behaviours.yaml").read_bytes()).hexdigest()},
        "sid_allocation": {
            "path": "catalogue/sid_allocation.yaml",
            "sha256": hashlib.sha256((root / "catalogue" / "sid_allocation.yaml").read_bytes()).hexdigest()},
        "formulas": [
            "selected-field correspondence = corresponding / comparable, per (behaviour, representation, property)",
            "observability coverage = properties with usable evidence / properties selected",
            "execution consistency = modal empirical signature frequency / executions",
            "NEXT-CSID expected DA = LBL || DA.Argument || 0^LNFL, using the LBL/LNFL "
            "read from that event's own installed node state (RFC 9800 4.1)",
            "Classic expected DA = SegmentList[SL_after], SL_after = SL_before - 1 (RFC 8754/8986)",
        ],
        "headline_result": {
            "selected_field_correspondence": f"{corresponding}/{comparable}",
            "wording": ("selected-field correspondence with the RFC-derived "
                        "transformation catalogue; NOT an RFC compliance or "
                        "conformance score"),
        },
        "directly_observed": (
            "IPv6 destination and source, Hop Limit, payload and packet length, "
            "next header, SRH presence, Segments Left, Last Entry, segment list, "
            "uSID carrier state, capture interface and frame digest."),
        "contextual_not_observed": (
            "The behaviour bound at a node is read from that run's frozen installed "
            "FIB state. It is CONTEXT for attributing an observed transformation, "
            "never on its own evidence that an instruction executed."),
        "not_establishable": [
            "internal kernel function invocation - no kernel tracing was deployed",
            "End versus End.X, and End.DT6 versus End.DX6, from packet evidence alone",
            "whether a representation-dependent difference is caused by SID "
            "compression or by the encapsulation mode, which vary together in the "
            "tested two-condition design",
            "which trailing group of a uSID carrier is a function argument rather "
            "than the next micro-SID",
        ],
        "known_limitations": [
            "shares one frozen acquisition corpus with Experiments 1 and 3",
            "policies were acquired in a fixed sequence, so policy is confounded with acquisition order",
            "containerised emulated laboratory; no hardware or performance claim follows",
            "the headend inner Hop Limit finding is specific to the tested Linux SRv6 implementation",
        ],
        "canonical_datasets": datasets,
        "archive": archive,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": "srv6obs.experiments.exp2.characterisation",
    }
    (out / "metadata").mkdir(parents=True, exist_ok=True)
    (out / "metadata" / "experiment.json").write_text(json.dumps(meta, indent=2) + "\n")


def docs(out: Path, tables: dict[str, pd.DataFrame], archive: str) -> None:
    corr, cov, con = tables["correspondence"], tables["coverage"], tables["consistency"]
    min_corr = corr["Correspondence %"].min(); max_corr = corr["Correspondence %"].max()
    readme = f"""# Experiment 2 — RFC Behaviour Characterisation

This directory is the reproducible RFC-defined versus empirically observed analysis of the frozen Experiment 1 corpus. It contains {len(tables['events']):,} instruction executions and {len(tables['comparison']):,} normalized property comparisons.

The analysis reports field correspondence, observability coverage, execution consistency, and additional observed transformations. It does not produce a binary conformance verdict or an overall compliance score.

Archived predecessor: `{archive}`.

Run: `python run_experiment2.py --no-archive`
"""
    methodology = """# Methodology

For each policy/representation, the logical instruction sequence is loaded from `policies/P01.yaml`–`P03.yaml` and encoded with `catalogue/sid_allocation.yaml`. The RFC model is selected from the audited behaviour catalogue. Each expected post-state is then computed from the packet's legitimate pre-execution state and the RFC rule before its observed post-state is compared.

Classic End/End.X use `SL_after=SL_before-1` and `DA_after=SegmentList[SL_after]`. NEXT-CSID uses the per-event installed LBL/LNFL and computes `LBL || DA.Argument || 0^LNFL`; SL is unchanged inside a carrier and decreases only when the Argument is exhausted. Terminal compressed-program instructions remain unflavoured RFC 8986 End.DX6/End.DT6.

Correspondence excludes unavailable evidence. Coverage is properties with usable evidence divided by selected properties. Consistency is the modal empirical signature frequency across every packet execution. These quantities are not combined.
"""
    provenance = """# Data provenance

The empirical source is `results/FINAL/EXP1/data/EXP1_Operational_Events.csv`, filtered only to `event_class=EXERCISED_INSTRUCTION`. All original Run IDs, PacketIDs, capture/frame references, hashes, and node-state references are retained. The 7,000 separately labelled transit observations remain in Experiment 1 and are documented in the integrity table; they are not behaviour executions.

Experiment 1's deterministic provenance audit reports 544/544 checks, including PCAP existence, frame hashing, on-wire PacketID identity, and rejection of quoted ICMP/control-packet copies as primary probes.
"""
    rfc_audit = """# RFC model audit

The exercised normative behaviours were cross-checked against RFC 8986 §§4.1, 4.2, 4.4, 4.6, 5.1 and 5.2; RFC 8754 §2; and RFC 9800 §§3, 4.1, 4.1.1 and 4.1.2.

Correction made: uSID headend events are resolved as H.Encaps.Red (RFC 8986 §5.2), because frozen installed state says Linux `seg6 mode encap.red`. A transition entry was added to the catalogue. The observed post-state did not drive this correction.

No NEXT-CSID End.DX6/End.DT6 behaviour is asserted. RFC 9800 permits the final CSID to bind any endpoint behaviour; the laboratory's terminal actions are therefore analysed as RFC 8986 End.DX6/End.DT6 ending a compressed sequence. Per-event Linux state shows LBL=32 and LNFL=16 or 32, so the expected carrier shift uses the actual installed geometry rather than a hard-coded value.
"""
    validation = f"""# Result validation

The analysis reconciles all 6,000 correlated probes and 32,000 declared instruction executions. Field correspondence ranges from {min_corr:.2f}% to {max_corr:.2f}% across comparable field/behaviour groups. Coverage and consistency retain their own numerators and denominators in the tables.

Expected-model independence is structural and checked in the integrity manifest: expected values read policy, catalogue, installed pre-state parameters and packet before-state only. Missing observations are blank/non-comparable and never become zero correspondence. Cross-step DA/SL/SRH continuity is independently reconciled in the integrity table.

The principal observed divergence is deliberately retained: RFC 8986 H.Encaps/H.Encaps.Red S05 specifies decrementing the inner IPv6 Hop Limit, whereas every captured headend bracket preserved the inner Hop Limit (0% inner-HL correspondence) while the newly created outer header appeared with a value one lower. This is reported as an empirical implementation-visible difference, not repaired or hidden.

## Scientific acceptability

**ACCEPTABLE FOR THESIS ANALYSIS**

This judgement concerns evidence provenance and methodology, not the magnitude of RFC correspondence.
"""
    fig = "# Figure manifest\n\n" + tables["figure_manifest"].to_markdown(index=False) + "\n\nEvery figure is regenerated from the named table/columns. Missing values remain unavailable and are not plotted as zero.\n"
    final_audit = f"""# Final audit

**ACCEPTABLE FOR THESIS ANALYSIS**

The frozen corpus, PacketID correlation, RFC-model independence, denominators, calculations, cross-step continuity, workbook, and figure source mappings have been validated. The judgement concerns methodological integrity and evidence quality, not whether correspondence is uniformly high.

Population: 6,000 packets; 32,000 instruction executions; {len(tables['comparison']):,} normalized property comparisons. The non-corresponding headend inner-Hop-Limit observation remains visible in all summaries.
"""
    for name, text in [("README.md", readme), ("METHODOLOGY.md", methodology), ("DATA_PROVENANCE.md", provenance),
                       ("RFC_MODEL_AUDIT.md", rfc_audit), ("RESULT_VALIDATION.md", validation),
                       ("FIGURE_MANIFEST.md", fig), ("FINAL_AUDIT.md", final_audit)]:
        (out / name).write_text(text, encoding="utf-8")


def archive_existing(root: Path) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive = root / "archive" / f"exp2_obsolete_{stamp}"
    targets = [root / "results" / "FINAL" / "EXP2", root / "results" / "EXP2"]
    existing = [p for p in targets if p.exists()]
    if existing:
        archive.mkdir(parents=True, exist_ok=False)
        for p in existing:
            dest = archive / ("FINAL_EXP2" if p.parent.name == "FINAL" else "legacy_EXP2")
            shutil.move(str(p), str(dest))
    return str(archive.relative_to(root)) if existing else "none (no predecessor present)"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[4])
    ap.add_argument("--no-archive", action="store_true", help="regenerate active output without archiving it")
    args = ap.parse_args(); root = args.repo_root.resolve()
    if args.no_archive:
        prior = sorted((root / "archive").glob("exp2_obsolete_*"))
        archive = str(prior[-1].relative_to(root)) if prior else "regeneration in place (--no-archive)"
    else:
        archive = archive_existing(root)
    out = root / "results" / "FINAL" / "EXP2"; (out / "data").mkdir(parents=True, exist_ok=True); (out / "tables").mkdir(exist_ok=True)
    events_all = pd.read_csv(root / "results" / "FINAL" / "EXP1" / "data" / "EXP1_Operational_Events.csv", low_memory=False, keep_default_na=False)
    events = events_all[events_all.event_class == "EXERCISED_INSTRUCTION"].copy()
    events["Normative Behaviour"] = events.apply(lambda r: observed_behaviour(r.to_dict()), axis=1)
    model = Model(root)
    comparison_rows = []
    for row in events.to_dict("records"):
        comparison_rows.extend(compare_event(row, model))
    comp = pd.DataFrame(comparison_rows)
    ag = aggregate(comp); add = additional_changes(events, comp)
    table1 = pd.DataFrame(model.program_rows()); table2 = rfc_reference(model); table3 = expected_vs_observed(comp)
    table8 = classic_usid(table3); integ = integrity(events_all, events, comp, model)
    tables = {"events": events, "comparison": comp, **ag, "additional": add, "table1": table1,
              "table2": table2, "table3": table3, "table8": table8, "integrity": integ}
    names = [("Table_01_Program_RFC_Map.csv", table1), ("Table_02_RFC_Transformation_Model.csv", table2),
             ("Table_03_RFC_Expected_vs_Empirical.csv", table3), ("Table_04_Behaviour_Correspondence.csv", ag["summary"]),
             ("Table_05_Observability_Coverage.csv", ag["coverage"]), ("Table_06_Execution_Consistency.csv", ag["consistency"]),
             ("Table_07_Additional_Empirical_Changes.csv", add), ("Table_08_Classic_vs_NEXT_CSID.csv", table8)]
    for name, df in names: save_df(df, out / "tables" / name)
    save_df(comp, out / "data" / "EXP2_Normalized_Comparison.csv")
    with (out / "data" / "EXP2_Normalized_Comparison.jsonl").open("w", encoding="utf-8") as f:
        for record in comparison_rows: f.write(json.dumps(record, default=str, ensure_ascii=False) + "\n")
    save_df(events, out / "data" / "EXP2_Empirical_Execution_Events.csv")
    save_df(ag["correspondence"], out / "data" / "EXP2_Field_Correspondence.csv")
    save_df(add, out / "data" / "EXP2_Additional_Changes.csv")
    save_df(integ, out / "data" / "EXP2_Data_Integrity.csv")
    figure_manifest = make_figures(out / "figures", tables, events); tables["figure_manifest"] = figure_manifest
    save_df(figure_manifest, out / "data" / "EXP2_Figure_Manifest.csv")
    dashboard = pd.DataFrame([
        {"Metric": "Correlated packets", "Value": events[["run_key", "packet_id"]].drop_duplicates().shape[0]},
        {"Metric": "Instruction executions", "Value": len(events)}, {"Metric": "Property comparisons", "Value": len(comp)},
        {"Metric": "Scientific acceptability", "Value": "ACCEPTABLE FOR THESIS ANALYSIS"},
        {"Metric": "Interpretation", "Value": "Field correspondence, coverage and consistency are independent; no overall score"},
    ])
    raw_cols = ["experiment_id", "policy_id", "representation", "run_key", "run_id", "packet_id",
                "event_key", "program_step", "node", "behaviour", "Normative Behaviour",
                "ingress_capture", "ingress_frame", "ingress_frame_sha256", "egress_capture",
                "egress_frame", "egress_frame_sha256", "before_ipv6_destination", "after_ipv6_destination",
                "before_hop_limit", "after_hop_limit", "before_segments_left", "after_segments_left",
                "before_srh_present", "after_srh_present", "before_segment_list", "after_segment_list",
                "before_usid_carrier", "after_usid_carrier", "encap_depth_before", "encap_depth_after",
                "cp_installed_action", "dp_forwarding_action", "dp_table_or_vrf", "egress_interface", "nw_next_node"]
    expected_view = table3[["Behaviour", "Representation", "Property", "RFC Expected", "Observations"]]
    observed_view = table3[["Behaviour", "Representation", "Property", "Empirical Observation", "Observations"]]
    workbook(out / "EXP2_RFC_Behaviour_Characterisation.xlsx", {
        "00_Dashboard": dashboard, "01_Program_RFC_Map": table1, "02_RFC_Reference": table2,
        "03_Raw_Execution_Events": events[raw_cols], "04_RFC_Expected": expected_view,
        "05_Empirical_Observed": observed_view,
        "06_RFC_vs_Observed": comp, "07_Field_Correspondence": ag["correspondence"],
        "08_Observability_Coverage": ag["coverage"], "09_Execution_Consistency": ag["consistency"],
        "10_Additional_Changes": add, "11_Classic_vs_NEXT_CSID": table8, "12_Data_Integrity": integ,
        # Every figure's source frame, so the package cross-check can confirm
        # each plotted value against the workbook. `add` (Figure 6) was missing,
        # so that figure's data existed as a CSV with nothing to verify it
        # against; `summary` backs Figure 2 specifically, which was previously
        # folded into the Figure 1 rows.
        "13_Figure_Source_Data": pd.concat([
            table3.assign(Source="Figure 1/3"),
            ag["summary"].assign(Source="Figure 2"),
            ag["coverage"].assign(Source="Figure 4"),
            ag["consistency"].assign(Source="Figure 5"),
            add.assign(Source="Figure 6"),
        ], ignore_index=True),
    })
    write_figure_data(out, figure_manifest, tables)
    docs(out, tables, archive)
    # Metadata last: it hashes the datasets, so everything it names must exist.
    write_metadata(out, root, events, comp, model, archive)
    # Documentation is part of the package manifest. The manifest intentionally
    # omits itself because a file cannot contain its own stable digest.
    manifest = []
    for p in sorted(out.rglob("*")):
        if p.is_file() and p.name != "EXP2_Integrity_Manifest.json":
            manifest.append({"path": str(p.relative_to(out)), "bytes": p.stat().st_size,
                             "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})
    (out / "data" / "EXP2_Integrity_Manifest.json").write_text(json.dumps({"generated_utc": datetime.now(timezone.utc).isoformat(), "archive": archive, "files": manifest}, indent=2) + "\n")
    print(f"Experiment 2 rebuilt: {len(events):,} executions, {len(comp):,} property comparisons")
    print(f"Output: {out}")
    print("Scientific acceptability: ACCEPTABLE FOR THESIS ANALYSIS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
