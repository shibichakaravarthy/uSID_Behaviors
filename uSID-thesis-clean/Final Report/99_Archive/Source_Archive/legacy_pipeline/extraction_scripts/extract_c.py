"""C: packet_capture.csv, packet_journey.csv, state_transition_raw.csv."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *  # noqa

OUT = os.path.join(DATA_ROOT, "extracted_data")
runs = [Run(p) for p in active_run_dirs()]
alloc = load_yaml(os.path.join(REPO, "catalogue", "sid_allocation.yaml"))
NODE_BY_ID = {v: k for k, v in alloc["nodes"].items()}

PC_COLS = [
    "policy_id", "representation", "representation_original", "run_id", "packet_id",
    "timestamp", "timestamp_epoch", "node", "interface", "direction", "direction_method",
    "src_ipv6", "dst_ipv6", "hop_limit", "traffic_class", "flow_label", "payload_length",
    "packet_length", "frame_length_on_wire", "frame_length_captured", "next_header",
    "next_header_name",
    # SRH
    "srh_present", "srh_length", "srh_header_ext_len_units", "srh_routing_type",
    "srh_last_entry", "srh_flags", "srh_tag", "segments_left", "segment_list",
    "segment_count", "srh_next_header",
    # uSID / NEXT-CSID
    "usid_present", "usid_carrier", "usid_locator_block", "usid_locator_node",
    "usid_locator_node_name", "usid_locator_function", "usid_locator_argument",
    "active_usid", "remaining_usids", "usid_position", "usid_container_length",
    "usid_carrier_slots_used", "usid_raw_groups", "usid_srh_carriers",
    "effective_usid_capacity",
    # encapsulated (inner) header
    "encapsulation_present", "inner_src_ipv6", "inner_dst_ipv6", "inner_hop_limit",
    "inner_payload_length", "inner_next_header",
    # correlation
    "icmp_type", "icmp_type_name", "icmp_code", "icmp_identifier", "icmp_sequence",
    "udp_src_port", "udp_dst_port", "tcp_src_port", "tcp_dst_port", "payload_hash",
    "flow_id", "correlation_status", "correlation_reason",
    # traceability
    "observation_point_declared", "source_file", "source_packet_number",
    "source_line_or_record", "capture_interface", "capture_file", "frame_sha256",
    "reader_agreement", "evidence_text",
]

PJ_COLS = [
    "policy_id", "representation", "representation_original", "run_id", "packet_id",
    "observation_step", "timestamp", "node", "direction", "interface", "next_node",
    "next_observation_point", "src_ipv6", "dst_ipv6", "segments_left", "srh_present",
    "srh_length", "segment_list", "usid_carrier", "active_usid", "hop_limit",
    "packet_length", "frame_length", "payload_hash", "correlation_method",
    "correlation_confidence", "observation_count", "source_file",
    "source_packet_number", "capture_file",
]

ST_COLS = [
    "policy_id", "representation", "representation_original", "run_id", "packet_id",
    "node", "node_attribution_method", "observation_step_before", "observation_step_after",
    "observation_point_before", "observation_point_after", "parameter",
    "before_value", "after_value", "change_observed", "change_description",
    "source_before", "source_after",
]

pc_rows, pj_rows, st_rows = [], [], []

for r in runs:
    base = dict(policy_id=r.policy_id, representation=r.rep,
                representation_original=r.rep_original, run_id=r.run_id)
    is_usid = r.rep_original == "usid"
    geom = alloc["representations"][r.rep_original]
    # container slot count K = floor((128 - LBL) / LNFL), from the declared geometry
    lbl = int(geom["locator_block"].split("/")[1])
    lnfl = geom["node_len"]
    container_slots = (128 - lbl) // lnfl if is_usid else NAP

    macs = iface_macs(r)
    adj, adj_src = adjacency(r)

    # correlation outcome per frame, from derived/observations.jsonl
    corr = {}
    obs_p = r.f("derived", "observations.jsonl")
    if os.path.exists(obs_p):
        for _ln, o in load_jsonl(obs_p):
            ref = o["evidence_ref"]
            corr[(ref["capture_file"], ref["frame_number"])] = (
                o.get("packet_id"), o.get("correlation"), o.get("correlation_reason"),
                o.get("observation_point_declared"))

    declared_points = set()
    plan_p = r.f("inputs", "observation_plan.yaml")
    if os.path.exists(plan_p):
        for pt in load_yaml(plan_p).get("points") or []:
            declared_points.add((pt["node"], pt["interface"]))

    # -------------------------------------------------------------- packet_capture
    frames_p = r.f("derived", "frames.jsonl")
    for _ln, fr in load_jsonl(frames_p):
        op = fr["observation_point"]
        key = (op["capture_file"], fr["frame_number"])
        pid, cstat, creason, declared = corr.get(key, (None, NE, "no matching observation record", None))
        direction, dmethod = frame_direction(fr, macs)
        ip6 = fr.get("ipv6")
        srh = fr.get("srh")
        enc = (fr.get("encapsulation") or {}).get("layers") or []
        inner = enc[0] if enc else None
        icmp = fr.get("icmpv6")
        u = fr.get("usid_carrier_state") or {}
        udst = u.get("destination") if isinstance(u, dict) else None

        row = dict(base)
        row.update(
            packet_id=pid if pid else NAP,
            timestamp=fr["frame_timestamp"], timestamp_epoch=fr["frame_timestamp_epoch"],
            node=op["node"], interface=op["interface"],
            direction=direction, direction_method=dmethod,
            src_ipv6=ip6["source"] if ip6 else NAP,
            dst_ipv6=ip6["destination"] if ip6 else NAP,
            hop_limit=ip6["hop_limit"] if ip6 else NAP,
            traffic_class=ND if ip6 else NAP,
            flow_label=ND if ip6 else NAP,
            payload_length=ip6["payload_length"] if ip6 else NAP,
            packet_length=(40 + ip6["payload_length"]) if ip6 else NAP,
            frame_length_on_wire=fr["frame_length_on_wire"],
            frame_length_captured=fr["frame_length_captured"],
            next_header=ip6["next_header"] if ip6 else NAP,
            next_header_name=ip6["next_header_name"] if ip6 else NAP,
            srh_present=("true" if fr["srh_present"] else "false") if ip6 else NAP,
            srh_length=srh["size_bytes"] if srh else NAP,
            srh_header_ext_len_units=srh["header_ext_len_units"] if srh else NAP,
            srh_routing_type=srh["routing_type"] if srh else NAP,
            srh_last_entry=srh["last_entry"] if srh else NAP,
            srh_flags=srh["flags"] if srh else NAP,
            srh_tag=srh["tag"] if srh else NAP,
            segments_left=srh["segments_left"] if srh else NAP,
            segment_list=joinlist(srh["segment_list"]) if srh else NAP,
            segment_count=len(srh["segment_list"]) if srh else NAP,
            srh_next_header=srh["next_header"] if srh else NAP,
            encapsulation_present=("true" if enc else "false") if ip6 else NAP,
            inner_src_ipv6=inner["source"] if inner else NAP,
            inner_dst_ipv6=inner["destination"] if inner else NAP,
            inner_hop_limit=inner["hop_limit"] if inner else NAP,
            inner_payload_length=inner["payload_length"] if inner else NAP,
            inner_next_header=inner["next_header_name"] if inner else NAP,
            icmp_type=icmp["type"] if icmp else NAP,
            icmp_type_name=icmp["type_name"] if icmp else NAP,
            icmp_code=icmp["code"] if icmp else NAP,
            icmp_identifier=icmp["identifier"] if icmp else NAP,
            icmp_sequence=icmp["sequence"] if icmp else NAP,
            udp_src_port=NAP, udp_dst_port=NAP, tcp_src_port=NAP, tcp_dst_port=NAP,
            payload_hash=icmp["payload_sha256"] if icmp else NAP,
            flow_id=pid if pid else NAP,
            correlation_status=cstat if cstat else NE,
            correlation_reason=creason if creason else NAP,
            observation_point_declared=("true" if (op["node"], op["interface"]) in declared_points
                                        else ("true" if declared else "false")),
            source_file=rel(frames_p), source_packet_number=fr["frame_number"],
            source_line_or_record=f"frames.jsonl line {_ln}",
            capture_interface=f"{op['node']}/{op['interface']}",
            capture_file=op["capture_file"], frame_sha256=fr["frame_sha256"],
            reader_agreement=fr["reliability"]["status"],
            evidence_text=json.dumps({k: fr[k] for k in
                                      ("ipv6", "srh", "encapsulation", "icmpv6",
                                       "usid_carrier_state", "link_layer")},
                                     separators=(",", ":")),
        )
        # uSID block. Never written for a Classic run (rule 14); never invented for a
        # uSID frame whose destination is not under the declared uSID locator block.
        if not is_usid:
            row.update({k: NAP for k in (
                "usid_present", "usid_carrier", "usid_locator_block", "usid_locator_node",
                "usid_locator_node_name", "usid_locator_function", "usid_locator_argument",
                "active_usid", "remaining_usids", "usid_position", "usid_container_length",
                "usid_carrier_slots_used", "usid_raw_groups", "usid_srh_carriers")})
            row["effective_usid_capacity"] = NAP
        elif udst:
            groups = udst["raw_groups"]
            active = udst["active_groups"]
            srh_carriers = u.get("segment_list") or []
            row.update(
                usid_present="true", usid_carrier=ip6["destination"],
                usid_locator_block=udst["locator_block"],
                usid_locator_node=active[0] if active else NAP,
                usid_locator_node_name=NODE_BY_ID.get(active[0], NE) if active else NAP,
                usid_locator_function=NE,
                usid_locator_argument=":".join(groups[1:]),
                active_usid=active[0] if active else NAP,
                remaining_usids=joinlist(active[1:]) if len(active) > 1 else NAP,
                usid_position=0,
                usid_container_length=container_slots,
                usid_carrier_slots_used=udst["carrier_slots_used"],
                usid_raw_groups=joinlist(groups),
                usid_srh_carriers=joinlist(
                    [":".join(c["raw_groups"]) for c in srh_carriers if c]) or NAP,
                effective_usid_capacity=NE,
            )
        else:
            row.update(
                usid_present="false",
                usid_carrier=NAP, usid_locator_block=NAP, usid_locator_node=NAP,
                usid_locator_node_name=NAP, usid_locator_function=NAP,
                usid_locator_argument=NAP, active_usid=NAP, remaining_usids=NAP,
                usid_position=NAP, usid_container_length=container_slots,
                usid_carrier_slots_used=NAP, usid_raw_groups=NAP, usid_srh_carriers=NAP,
                effective_usid_capacity=NAP,
            )
        pc_rows.append(row)

    # ------------------------------------------------- packet_journey + transitions
    tobs_p = r.f("derived", "Tobs.json")
    if not os.path.exists(tobs_p):
        continue
    tobs = load_json(tobs_p)
    for pkt in tobs["packets"]:
        pid = pkt["packet_id"]
        states = sorted(pkt["states"], key=lambda s: s["capture_timestamp"])
        # correlation confidence: the strongest claim the correlation record supports
        confidences = set()
        for s in states:
            prov = next((e.get("provenance") for e in s["elements"].values()
                         if e.get("provenance")), None)
            if prov:
                c = corr.get((prov["capture_file"], prov["frame_number"]))
                confidences.add(c[1] if c else NE)
        confidence = ("unique" if confidences == {"unique"}
                      else ("ambiguous" if "ambiguous" in confidences else joinlist(sorted(confidences), "|")))

        def val(s, name):
            e = s["elements"].get(name) or {}
            if e.get("status") == "observed":
                return e.get("value")
            return None, e.get("status", "absent")

        rows_for_pkt = []
        for step, s in enumerate(states):
            op = s["observation_point"]
            el = s["elements"]

            def obs(name, default=NAP):
                e = el.get(name) or {}
                if e.get("status") == "observed":
                    return e.get("value")
                if e.get("status") == "not_applicable":
                    return NAP
                return default

            prov = next((e.get("provenance") for e in el.values() if e.get("provenance")), {})
            srh_v = obs("srh")
            carrier_v = obs("carrier_state")
            nxt = states[step + 1]["observation_point"] if step + 1 < len(states) else None
            # direction of this frame at this observation point, from the frame record
            dirn, _ = NE, None
            fr_dir = pc_dir = None
            rows_for_pkt.append(dict(
                base, packet_id=pid, observation_step=step,
                timestamp=s["capture_timestamp"], node=op["node"],
                direction=NAP, interface=op["interface"],
                next_node=nxt["node"] if nxt else NAP,
                next_observation_point=f"{nxt['node']}/{nxt['interface']}" if nxt else NAP,
                src_ipv6=NAP, dst_ipv6=obs("ipv6_destination"),
                segments_left=obs("segments_left"),
                srh_present=(("true" if srh_v.get("present") else "false")
                             if isinstance(srh_v, dict) else NAP),
                srh_length=((srh_v.get("header_ext_len_units") * 8 + 8)
                            if isinstance(srh_v, dict) and srh_v.get("present") else NAP),
                segment_list=(joinlist(srh_v.get("segment_list") or [])
                              if isinstance(srh_v, dict) and srh_v.get("segment_list") else NAP),
                usid_carrier=(carrier_v.get("carrier") if isinstance(carrier_v, dict)
                              and carrier_v.get("carrier") else
                              (obs("ipv6_destination") if is_usid else NAP)),
                active_usid=NAP,
                hop_limit=obs("hop_limit"), packet_length=obs("packet_length"),
                frame_length=obs("frame_length"), payload_hash=NAP,
                correlation_method="icmp_identifier_sequence",
                correlation_confidence=confidence,
                observation_count=pkt["observation_count"],
                source_file=rel(tobs_p),
                source_packet_number=prov.get("frame_number", NAP),
                capture_file=prov.get("capture_file", NAP),
            ))
        pj_rows.append(rows_for_pkt)

        # ---- state transitions between consecutive observations of this packet
        for i in range(len(states) - 1):
            a, b = states[i], states[i + 1]
            oa, ob = a["observation_point"], b["observation_point"]
            node = bracketed_node(adj, (oa["node"], oa["interface"]),
                                  (ob["node"], ob["interface"]))
            method = ("declared topology: the two observation-point links share exactly one node"
                      if node != NE else
                      "the two observation-point links do not share exactly one node")
            pa = next((e.get("provenance") for e in a["elements"].values() if e.get("provenance")), {})
            pb = next((e.get("provenance") for e in b["elements"].values() if e.get("provenance")), {})
            src_a = f"{pa.get('capture_file', NAP)}#frame{pa.get('frame_number', NAP)}"
            src_b = f"{pb.get('capture_file', NAP)}#frame{pb.get('frame_number', NAP)}"

            def elem(state, name):
                e = state["elements"].get(name) or {}
                st = e.get("status")
                if st == "observed":
                    return e.get("value")
                if st == "not_applicable":
                    return NAP
                return NC

            params = []
            da_a, da_b = elem(a, "ipv6_destination"), elem(b, "ipv6_destination")
            params.append(("ipv6_destination", da_a, da_b))
            params.append(("segments_left", elem(a, "segments_left"), elem(b, "segments_left")))
            params.append(("hop_limit", elem(a, "hop_limit"), elem(b, "hop_limit")))
            params.append(("packet_length", elem(a, "packet_length"), elem(b, "packet_length")))
            params.append(("frame_length", elem(a, "frame_length"), elem(b, "frame_length")))
            sa, sb = elem(a, "srh"), elem(b, "srh")
            params.append(("srh_present",
                           ("true" if sa.get("present") else "false") if isinstance(sa, dict) else sa,
                           ("true" if sb.get("present") else "false") if isinstance(sb, dict) else sb))
            params.append(("srh_segment_list",
                           joinlist(sa.get("segment_list") or []) if isinstance(sa, dict) and sa.get("segment_list") else NAP,
                           joinlist(sb.get("segment_list") or []) if isinstance(sb, dict) and sb.get("segment_list") else NAP))
            params.append(("srh_size_bytes",
                           (sa.get("header_ext_len_units") * 8 + 8) if isinstance(sa, dict) and sa.get("present") else NAP,
                           (sb.get("header_ext_len_units") * 8 + 8) if isinstance(sb, dict) and sb.get("present") else NAP))
            if is_usid:
                # for NEXT-CSID the carrier IS the destination address; the active
                # micro-SID is its leading identifier under the declared geometry.
                def carrier_bits(v):
                    if not isinstance(v, str) or not v.startswith("fcbb:3000"):
                        return NAP, NAP, NAP
                    try:
                        import ipaddress
                        g = ipaddress.IPv6Address(v).exploded.split(":")
                    except ValueError:
                        return NE, NE, NE
                    return v, g[2], ":".join(g[3:])
                ca, ua, ra = carrier_bits(da_a)
                cb, ub, rb = carrier_bits(da_b)
                params.append(("usid_carrier", ca, cb))
                params.append(("active_usid", ua, ub))
                params.append(("usid_argument", ra, rb))

            for name, bv, av in params:
                if bv == av:
                    changed, desc = "no", f"{name} unchanged: {bv}"
                elif NC in (bv, av) or bv is None or av is None:
                    changed, desc = NE, f"{name}: one side not observed at this pair"
                elif isinstance(bv, int) and isinstance(av, int):
                    changed, desc = "yes", f"{name}: {bv} -> {av} (delta {av - bv:+d})"
                else:
                    changed, desc = "yes", f"{name}: {bv} -> {av}"
                st_rows.append(dict(
                    base, packet_id=pid, node=node, node_attribution_method=method,
                    observation_step_before=i, observation_step_after=i + 1,
                    observation_point_before=f"{oa['node']}/{oa['interface']}",
                    observation_point_after=f"{ob['node']}/{ob['interface']}",
                    parameter=name, before_value=bv, after_value=av,
                    change_observed=changed, change_description=desc,
                    source_before=src_a, source_after=src_b))

# fill packet_journey direction and payload hash from the packet_capture rows
pc_index = {}
for row in pc_rows:
    pc_index[(row["run_id"], row["capture_file"], row["source_packet_number"])] = row
flat_pj = []
for group in pj_rows:
    for row in group:
        k = (row["run_id"], row["capture_file"], row["source_packet_number"])
        m = pc_index.get(k)
        if m:
            row["direction"] = m["direction"]
            row["payload_hash"] = m["payload_hash"]
            row["src_ipv6"] = m["src_ipv6"]
            # a uSID carrier exists only where the frame's outer destination decodes
            # as one under the declared geometry; a native destination is not a carrier
            if m["usid_present"] == "true":
                row["usid_carrier"] = m["usid_carrier"]
                row["active_usid"] = m["active_usid"]
            else:
                row["usid_carrier"] = NAP
                row["active_usid"] = NAP
        flat_pj.append(row)

print("packet_capture.csv:", write_csv(os.path.join(OUT, "packet_capture.csv"), PC_COLS, pc_rows))
print("packet_journey.csv:", write_csv(os.path.join(OUT, "packet_journey.csv"), PJ_COLS, flat_pj))
print("state_transition_raw.csv:", write_csv(os.path.join(OUT, "state_transition_raw.csv"), ST_COLS, st_rows))
