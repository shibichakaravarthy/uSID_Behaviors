"""observe.py — Observation Engine: raw pcaps → per-probe journey records.

Expectation-blind by design: this module states only *facts* recorded on
the wire (which node saw which packet, when, with which outer destination,
SRH, and length). Comparing those facts against the expected journey is
validate.py's job; turning them into metrics is the analyzers' job.

The journey record — the core data contract of Phase 3
=======================================================
observations.json = {
  "provenance": {...},
  "journeys": {
    "<journey_id>": {
      "traffic": {src_host, src_addr, dst_host, dst_addr},
      "probes": [
        {
          "probe_id": "<icmp_id>:<icmp_seq>",
          "icmp_id": int, "icmp_seq": int,
          "path": [node, ...],              # observation order (by t_in)
          "completed": bool,                # delivered / decapsulated
          "hops": [
            {
              "node": str,
              "iface_in": str,  "iface_out": str,
              "t_in": float,    "t_out": float,     # epoch seconds (host clock)
              "da_in": str,     "da_out": str,      # outer IPv6 destination
              "encap_in": bool, "encap_out": bool,  # outer IPv6-in-IPv6 present
              "srh_in": {segments, segments_left} | None,  "srh_out": ...,
              "len_in": int,    "len_out": int,     # IPv6 packet bytes
              "hl_in": int,     "hl_out": int,      # outer hop limit
              "operation": "origin" | "H.Encaps" | "uN" | "transit"
                           | "End.DX6" | "delivery" | "unknown-rewrite"
            }, ...
          ]
        }, ...
      ]
    }
  }
}

Only ICMPv6 echo *requests* of the journey's flow are reconstructed: the
forward direction is the one steered by this journey's policy (the echo
replies exercise the counterpart policy and are reconstructed under that
journey's own capture session). The pairing key that recognizes the same
packet at every hop, inside or outside encapsulation, is the ICMPv6 echo
(id, seq) — dissected by the shared Phase 2 parser.

A node's per-hop view collapses its per-interface sightings: the earliest
sighting is the ingress state, the latest the egress state. A change of
outer destination between the two is the node's behavior speaking:
SRH appears → H.Encaps; DA advances by exactly one 16-bit uSID shift
(byte-checked with usid_math) → uN; encapsulation removed → End.DX6.
"""

from pathlib import Path

import usid_math
from common import load_pcap_parser, log, provenance, write_json

ECHO_REQUEST = 128


def _events_for_flow(pcap_path: Path, node: str, iface: str,
                     src_addr: str, dst_addr: str, parser) -> list[dict]:
    """Wire sightings of this flow's echo requests at one capture point."""
    events = []
    for rec in parser.parse_pcap(pcap_path):
        inner = rec.get("inner") or {}
        if inner.get("icmpv6_type") != ECHO_REQUEST:
            continue
        encapsulated = "src" in inner            # inner IPv6 header present
        if encapsulated:
            if inner["src"] != src_addr or inner["dst"] != dst_addr:
                continue
        else:
            if (rec["outer"]["src"] != src_addr
                    or rec["outer"]["dst"] != dst_addr):
                continue
        events.append({
            "node": node, "iface": iface, "time": rec["time"],
            "da": rec["outer"]["dst"], "encap": encapsulated,
            "srh": rec.get("srh"), "length": rec["length"],
            "hop_limit": rec["outer"]["hop_limit"],
            "icmp_id": inner.get("icmp_id"), "icmp_seq": inner.get("icmp_seq"),
        })
    return events


def _classify(hop: dict, src_host: str, dst_host: str) -> str:
    """Name the operation this node performed, from wire facts alone."""
    if hop["node"] == src_host:
        return "origin"
    if hop["node"] == dst_host:
        return "delivery"
    if not hop["encap_in"] and hop["encap_out"]:
        return "H.Encaps"
    if hop["encap_in"] and not hop["encap_out"]:
        return "End.DX6"
    if hop["encap_in"] and hop["da_in"] != hop["da_out"]:
        if usid_math.is_shift_of(hop["da_in"], hop["da_out"]):
            return "uN"
        return "unknown-rewrite"
    return "transit"


def observe_journey(journey_id: str, journey: dict, raw_dir: Path,
                    parser) -> dict:
    """Reconstruct every probe of one journey from its capture session."""
    traffic = journey["traffic"]
    pcap_dir = raw_dir / journey_id / "pcaps"

    events = []
    for pcap_path in sorted(pcap_dir.glob("*.pcap")):
        node, iface = pcap_path.stem.rsplit("_", 1)
        try:
            events += _events_for_flow(pcap_path, node, iface,
                                       traffic["src_addr"],
                                       traffic["dst_addr"], parser)
        except ValueError as err:            # unreadable capture: skip loud
            log.warning("observe[%s]: %s", journey_id, err)

    # group sightings by probe (the icmp id/seq pairing key), then by node
    by_probe: dict[tuple, list] = {}
    for event in events:
        by_probe.setdefault((event["icmp_id"], event["icmp_seq"]),
                            []).append(event)

    probes = []
    for (icmp_id, icmp_seq), sightings in sorted(by_probe.items()):
        # Order every sighting by time, then segment into *passes*: one hop per
        # contiguous run at the same node. A node the packet crosses more than
        # once — its uSID-endpoint pass, then a later transit pass on a shared
        # leg (e.g. R8 also sits on the R7→R1 path) — yields one hop per pass.
        # Collapsing all of a node's sightings into a single hop instead fuses
        # the endpoint's ingress with an unrelated later egress and fabricates
        # a multi-uSID "unknown-rewrite" that never happened on the wire.
        ordered = sorted(sightings, key=lambda e: e["time"])
        passes: list[list[dict]] = []
        for event in ordered:
            if passes and passes[-1][-1]["node"] == event["node"]:
                passes[-1].append(event)
            else:
                passes.append([event])

        hops = []
        for node_events in passes:
            first, last = node_events[0], node_events[-1]
            # Per-hop record. Fields consumed by Phase 4: node, operation,
            # da_in/da_out, encap_out, srh_out.segments_left, t_in/t_out,
            # len_in/len_out. The rest (iface_in/out, encap_in, srh_in,
            # hl_in/out) are raw wire evidence kept for the thesis appendix
            # and debugging — not analysed downstream.
            hop = {"node": first["node"],
                   "iface_in": first["iface"], "iface_out": last["iface"],
                   "t_in": first["time"], "t_out": last["time"],
                   "da_in": first["da"], "da_out": last["da"],
                   "encap_in": first["encap"], "encap_out": last["encap"],
                   "srh_in": first["srh"], "srh_out": last["srh"],
                   "len_in": first["length"], "len_out": last["length"],
                   "hl_in": first["hop_limit"], "hl_out": last["hop_limit"]}
            hop["operation"] = _classify(hop, traffic["src_host"],
                                         traffic["dst_host"])
            hops.append(hop)
        # passes are already in temporal order, so hops are too

        operations = {hop["operation"] for hop in hops}
        probes.append({
            "probe_id": f"{icmp_id}:{icmp_seq}",
            "icmp_id": icmp_id, "icmp_seq": icmp_seq,
            "path": [hop["node"] for hop in hops],
            "completed": bool({"delivery", "End.DX6"} & operations),
            "hops": hops,
        })

    log.info("observe[%s]: %d probes reconstructed (%d complete) from %d "
             "wire sightings", journey_id, len(probes),
             sum(p["completed"] for p in probes), len(events))
    return {"traffic": traffic, "probes": probes}


def observe(state: dict, raw_dir: Path, journey_ids: list[str],
            out_path: Path) -> dict:
    """Observation entry point: observations.json for all journeys."""
    parser = load_pcap_parser()
    observations = {"provenance": provenance("observe.py"), "journeys": {}}
    for journey_id in journey_ids:
        observations["journeys"][journey_id] = observe_journey(
            journey_id, state["expected_journeys"][journey_id], raw_dir,
            parser)
    write_json(out_path, observations)
    return observations
