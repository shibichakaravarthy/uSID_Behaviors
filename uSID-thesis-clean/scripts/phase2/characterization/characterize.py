"""characterization/characterize.py — expectation-blind evidence -> model.

Reads ONLY evidence from the run directory (pcaps, state snapshots, the
injection record). It must never read expected.json or the experiment
definition — enforced here by construction: no such path is ever opened.
It answers "what happened", never "was that correct".

For every ingress/egress packet pair (matched on ICMPv6 echo id+seq) it
computes a fixed transformation vocabulary — the same facts for every
behavior, so no per-behavior code path exists here:

    sa_unchanged, da_unchanged, da_shift16_after_block32,
    da_equals_ingress_srh_segment (index or None), srh presence in/out,
    srh_added, srh_removed, sl_before/after/delta,
    segment_list_unchanged, hl_delta, payload_identical

Outputs characterized.json (machine-readable, input to verification) and
behavior_trace.md (human-readable execution reconstruction; reporting
artifact only — verification never parses it).
"""

import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import read_json, utc_now, write_json
from characterization.pcap_parser import parse_pcap


def _pair_facts(ing: dict, egr: dict) -> dict:
    """The fixed transformation vocabulary for one packet pair."""
    di = bytes.fromhex(ing["outer"]["dst_bytes"])
    de = bytes.fromhex(egr["outer"]["dst_bytes"])
    srh_i, srh_e = ing["srh"], egr["srh"]

    seg_match = None
    if srh_i:
        for idx, seg in enumerate(srh_i["segments"]):
            if egr["outer"]["dst"] == seg:
                seg_match = idx
                break

    return {
        "da_before": ing["outer"]["dst"],
        "da_after": egr["outer"]["dst"],
        "sa_unchanged": ing["outer"]["src"] == egr["outer"]["src"],
        "da_unchanged": di == de,
        # 16-bit left shift after a 32-bit block, zero-filled tail —
        # a fact about the two byte strings, not a judgment.
        "da_shift16_after_block32": (
            de[:4] == di[:4] and de[4:14] == di[6:16]
            and de[14:16] == b"\x00\x00"),
        "da_equals_ingress_srh_segment": seg_match,
        "srh_ingress": "present" if srh_i else "absent",
        "srh_egress": "present" if srh_e else "absent",
        "srh_added": srh_i is None and srh_e is not None,
        "srh_removed": srh_i is not None and srh_e is None,
        "sl_before": srh_i["segments_left"] if srh_i else None,
        "sl_after": srh_e["segments_left"] if srh_e else None,
        "sl_delta": (srh_e["segments_left"] - srh_i["segments_left"])
                    if (srh_i and srh_e) else None,
        "segment_list_unchanged": (
            srh_i["segments"] == srh_e["segments"]
            if (srh_i and srh_e) else None),
        "hl_delta": egr["outer"]["hop_limit"] - ing["outer"]["hop_limit"],
        "payload_identical": (
            ing["inner_sha256"] is not None
            and ing["inner_sha256"] == egr["inner_sha256"]),
    }


def _aggregate(pairs: list[dict]) -> dict:
    """Collapse per-pair facts: single value if consistent across all
    pairs, else the sorted list of distinct values (a finding in itself)."""
    if not pairs:
        return {}
    agg = {}
    for key in pairs[0]:
        distinct = []
        for p in pairs:
            if p[key] not in distinct:
                distinct.append(p[key])
        agg[key] = distinct[0] if len(distinct) == 1 else \
            {"inconsistent": distinct}
    return agg


def _index_by_key(packets: list[dict]) -> dict:
    """(icmp_id, icmp_seq) -> packet. Only ICMPv6 echo REQUESTS (type
    128) participate: probes are requests by construction, and capture
    points see both directions of a link, so the destination's echo
    replies carry the same id/seq ~µs later and would otherwise
    overwrite the true egress packet in this index (observed live:
    end_of_container vector, run 20260707T135705Z). Unkeyed IPv6 frames
    (NDP, RA, replies) are background traffic."""
    keyed = {}
    for p in packets:
        inner = p.get("inner") or {}
        if "icmp_id" in inner and inner.get("icmpv6_type") == 128:
            keyed[(inner["icmp_id"], inner["icmp_seq"])] = p
    return keyed


def _counter_deltas(run_dir: Path) -> dict:
    pre_f = run_dir / "state" / "interfaces_pre.json"
    post_f = run_dir / "state" / "interfaces_post.json"
    if not (pre_f.exists() and post_f.exists()):
        return {}
    pre, post = read_json(pre_f)["data"], read_json(post_f)["data"]
    deltas = {}
    for node in pre:
        for iface in pre.get(node, {}):
            a, b = pre[node].get(iface, {}), post.get(node, {}).get(iface, {})
            if isinstance(a, dict) and a.get("rx_packets") is not None \
                    and b.get("rx_packets") is not None:
                deltas[f"{node}:{iface}"] = {
                    "rx_delta": b["rx_packets"] - a["rx_packets"],
                    "tx_delta": b["tx_packets"] - a["tx_packets"],
                }
    return deltas


def characterize(run_dir: Path, ingress_point: str,
                 egress_point: str) -> Path:
    """ingress/egress points are rig topology facts (where evidence was
    collected), not behavioral expectations."""
    run_dir = Path(run_dir)
    injection = read_json(run_dir / "injection.json")

    def pcap_for(point):
        node, iface = point.split(":")
        return run_dir / "pcaps" / f"{node}_{iface}.pcap"

    ingress_pkts = parse_pcap(pcap_for(ingress_point))
    egress_pkts = parse_pcap(pcap_for(egress_point))
    ingress_by_key = _index_by_key(ingress_pkts)
    egress_by_key = _index_by_key(egress_pkts)

    id_to_vector = {v["icmp_id"]: name
                    for name, v in injection["vectors"].items()}

    vectors = {}
    by_vec_keys = defaultdict(list)
    for key in set(ingress_by_key) | set(egress_by_key):
        vec = id_to_vector.get(key[0])
        if vec:
            by_vec_keys[vec].append(key)

    for name, vec_inj in injection["vectors"].items():
        keys = sorted(by_vec_keys.get(name, []))
        pairs, unmatched_ingress, egress_only = [], [], []
        for key in keys:
            ing, egr = ingress_by_key.get(key), egress_by_key.get(key)
            if ing and egr:
                pairs.append(_pair_facts(ing, egr))
            elif ing:
                unmatched_ingress.append(list(key))
            else:
                egress_only.append(list(key))
        vectors[name] = {
            "icmp_id": vec_inj["icmp_id"],
            "injected": vec_inj["count"],
            "ingress_frames": sum(1 for k in keys if k in ingress_by_key),
            "egress_frames": sum(1 for k in keys if k in egress_by_key),
            "matched_pairs": len(pairs),
            "unmatched_ingress": unmatched_ingress,
            "egress_only": egress_only,
            "facts": _aggregate(pairs),
            "sample_pair": pairs[0] if pairs else None,
        }

    model = {
        "meta": {
            "characterized_at": utc_now(),
            "expectation_blind": True,
            "inputs": ["pcaps/", "state/interfaces_*.json",
                       "injection.json"],
            "ingress_point": ingress_point,
            "egress_point": egress_point,
        },
        "ingress_ipv6_frames_total": len(ingress_pkts),
        "egress_ipv6_frames_total": len(egress_pkts),
        "counters": _counter_deltas(run_dir),
        "vectors": vectors,
    }
    out = write_json(run_dir / "characterized.json", model)
    _write_trace(run_dir, model)
    return out


def _write_trace(run_dir: Path, model: dict):
    """behavior_trace.md — the readable execution reconstruction.
    Descriptive only: states what was observed, draws no verdicts."""
    lines = ["# Behavior Execution Trace", "",
             f"Characterized (expectation-blind): "
             f"{model['meta']['characterized_at']}",
             f"Ingress observation point: {model['meta']['ingress_point']}"
             f" — egress observation point: {model['meta']['egress_point']}",
             ""]
    for name, v in model["vectors"].items():
        f = v["facts"]
        lines += [f"## Vector `{name}`", "",
                  f"- offered {v['injected']} packets "
                  f"(ICMPv6 id 0x{v['icmp_id']:04x}); "
                  f"{v['ingress_frames']} seen at ingress, "
                  f"{v['egress_frames']} at egress, "
                  f"{v['matched_pairs']} ingress/egress pairs matched"]
        if v["matched_pairs"] and f:
            lines += [
                f"- destination address: `{f.get('da_before')}` -> "
                f"`{f.get('da_after')}`"
                + (" (16-bit shift after 32-bit block, zero-filled tail)"
                   if f.get("da_shift16_after_block32") is True else ""),
                f"- source address unchanged: {f.get('sa_unchanged')}",
                f"- SRH: {f.get('srh_ingress')} at ingress, "
                f"{f.get('srh_egress')} at egress"
                + (f"; segments left {f.get('sl_before')} -> "
                   f"{f.get('sl_after')}"
                   if f.get("sl_before") is not None else ""),
                f"- hop limit delta: {f.get('hl_delta')}",
                f"- inner packet byte-identical: "
                f"{f.get('payload_identical')}",
            ]
        if v["unmatched_ingress"]:
            lines.append(f"- {len(v['unmatched_ingress'])} packets entered "
                         "and never appeared at the egress point")
        lines.append("")
    if model["counters"]:
        lines.append("## Interface counter deltas (injection window)")
        lines.append("")
        for point, d in model["counters"].items():
            lines.append(f"- `{point}`: rx {d['rx_delta']:+d}, "
                         f"tx {d['tx_delta']:+d}")
        lines.append("")
    (run_dir / "behavior_trace.md").write_text("\n".join(lines))


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir", type=Path)
    ap.add_argument("--ingress", default="dut:eth1")
    ap.add_argument("--egress", default="dut:eth2")
    a = ap.parse_args()
    print(f"wrote {characterize(a.run_dir, a.ingress, a.egress)}")
