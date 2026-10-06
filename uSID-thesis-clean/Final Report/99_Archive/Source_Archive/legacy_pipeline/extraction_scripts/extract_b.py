"""B: control_plane.csv and data_plane.csv.

control_plane = what was declared, advertised or issued (configuration and
                routing-daemon state).
data_plane    = what the kernel forwarding tables actually held.

Neither is execution evidence; both are recorded so that a later stage can
correlate them with the packet evidence.
"""
from __future__ import annotations

import ipaddress
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *  # noqa

OUT = os.path.join(DATA_ROOT, "extracted_data")
runs = [Run(p) for p in active_run_dirs()]
alloc = load_yaml(os.path.join(REPO, "catalogue", "sid_allocation.yaml"))
NODE_BY_ID = {v: k for k, v in alloc["nodes"].items()}

CP_COLS = [
    "policy_id", "representation", "representation_original", "run_id", "node",
    "node_original", "timestamp", "phase", "sid", "behavior", "behavior_original", "locator",
    "locator_block", "locator_node", "locator_node_name", "locator_function",
    "locator_argument", "carrier_slots_declared", "policy_membership",
    "segment_list_position", "next_hop",
    "route_prefix", "protocol", "administrative_state", "source_file",
    "source_line_or_record", "evidence_text",
]

DP_COLS = [
    "policy_id", "representation", "representation_original", "run_id", "node",
    "node_original", "timestamp", "phase", "ingress_interface", "egress_interface", "next_hop",
    "destination_prefix", "destination_sid", "local_sid", "behavior",
    "behavior_original", "fib_match", "route_match", "seg6local_action",
    "seg6local_flavors", "encap_segments", "counter_packets", "counter_bytes",
    "protocol", "metric", "source_file", "source_line_or_record", "evidence_text",
]


def expand_groups(addr):
    """The eight 16-bit groups of an IPv6 address, zero-padded, as the lab writes them."""
    try:
        full = ipaddress.IPv6Address(addr).exploded
    except ValueError:
        return None
    return full.split(":")


def decompose(addr, rep_original):
    """(block, node, node_name, function, argument) under the declared geometry.

    Classic: LOC:FUNCT:ARG with node_len=function_len=16, so group 3 is the node
    identifier and group 4 the local function; both are fixed by
    catalogue/sid_allocation.yaml.

    NEXT-CSID: LBL=32, LNFL=16. Group 3 is the active uSID's Locator-Node+Function
    field. Whether group 4 is this uSID's local function or the next uSID is not
    carried in the address, so the function is NOT_ESTABLISHABLE from the address
    alone; groups 4..8 are reported as the Argument, which is exactly what
    RFC 9800 defines them to be.
    """
    g = expand_groups(addr)
    if g is None:
        return (NE,) * 5
    geom = alloc["representations"][rep_original]
    block = geom["locator_block"]
    node_id = g[2]
    node_name = NODE_BY_ID.get(node_id, NE)
    if rep_original == "classic":
        return block, node_id, node_name, g[3], ":".join(g[4:])
    return block, node_id, node_name, NE, ":".join(g[3:])


# --------------------------------------------------------------------------
# route-line parsing
# --------------------------------------------------------------------------
RE_SEG6LOCAL = re.compile(
    r"^(?P<prefix>\S+)\s+encap seg6local action (?P<action>\S+)"
    r"(?:\s+flavors (?P<flavors>[\w,-]+))?"
    r"(?:\s+lblen (?P<lblen>\d+))?(?:\s+nflen (?P<nflen>\d+))?"
    r"(?:\s+nh6 (?P<nh6>\S+))?(?:\s+nh4 (?P<nh4>\S+))?(?:\s+table (?P<table>\S+))?"
    r"(?:\s+dev (?P<dev>\S+))?(?:\s+metric (?P<metric>\d+))?")
RE_SEG6ENCAP = re.compile(
    r"^(?P<prefix>\S+)\s+encap seg6 mode (?P<mode>\S+) segs (?P<count>\d+) "
    r"\[ (?P<segs>[^\]]*)\](?:\s+dev (?P<dev>\S+))?(?:\s+metric (?P<metric>\d+))?")
RE_PLAIN = re.compile(
    r"^(?P<prefix>\S+)\s+(?:nhid \d+\s+)?(?:via (?P<via>\S+)\s+)?dev (?P<dev>\S+)"
    r"(?:\s+proto (?P<proto>\S+))?(?:\s+metric (?P<metric>\d+))?")
RE_LOCATOR = re.compile(r"^(?P<name>\S+)\s+(?P<id>\d+)\s+(?P<prefix>\S+)\s+(?P<status>\S+)\s*$")
RE_DEPLOY_LOCAL = re.compile(
    r"^\s*ip -6 route (?:add|replace) (?P<prefix>\S+) encap seg6local action (?P<action>\S+)"
    r"(?P<rest>.*)$")
RE_DEPLOY_ENCAP = re.compile(
    r"^\s*ip -6 route (?:add|replace) (?P<prefix>\S+) encap seg6 mode (?P<mode>\S+) "
    r"segs (?P<segs>\S+)(?P<rest>.*)$")

TOPO_NODES = set(load_yaml(os.path.join(REPO, "catalogue",
                                        "observation_points.yaml"))["points"].keys())
TOPO_NODES |= set(alloc["nodes"].keys())


def canonical_node(filename_stem, sid_prefix=None):
    """The topology's name for a node, with the source's own spelling preserved.

    Most deployment scripts are named for the node. `FW1.sh` is not: the topology
    and catalogue call that node `firewall`. The script's own locator prefix
    decides, since sid_allocation.yaml maps the node identifier to a name.
    """
    if filename_stem in TOPO_NODES:
        return filename_stem, filename_stem
    if sid_prefix:
        g = expand_groups(sid_prefix.split("/")[0])
        if g and g[2] in NODE_BY_ID:
            return NODE_BY_ID[g[2]], filename_stem
    return filename_stem, filename_stem


cp_rows, dp_rows = [], []

for r in runs:
    base = dict(policy_id=r.policy_id, representation=r.rep,
                representation_original=r.rep_original, run_id=r.run_id)
    window = f"{r.meta.get('started_at', NA)}/{r.meta.get('finished_at', NA)}"

    # ---------------------------------------------------------------- control plane
    # 1. declared locator in each node's FRR configuration
    cfg_dir = r.f("inputs", "configs", CONFIG_DIRS.get(r.rep_original, "SRv6"))
    if os.path.isdir(cfg_dir):
        for fn in sorted(os.listdir(cfg_dir)):
            if not fn.endswith(".conf"):
                continue
            node = fn[:-5]
            lines = open(os.path.join(cfg_dir, fn)).read().splitlines()
            for i, line in enumerate(lines, 1):
                m = re.match(r"\s*prefix (\S+)", line)
                if m and "locator" in "\n".join(lines[max(0, i - 4):i]):
                    prefix = m.group(1)
                    locname = NA
                    for back in range(i - 2, max(-1, i - 6), -1):
                        mm = re.match(r"\s*locator (\S+)", lines[back])
                        if mm:
                            locname = mm.group(1)
                            break
                    blk, nid, nname, fn_, arg = decompose(prefix.split("/")[0], r.rep_original)
                    cp_rows.append(dict(
                        base, node=node, node_original=node, timestamp=NA, phase="declared_configuration",
                        sid=NAP, behavior=NAP, behavior_original=NAP, locator=locname,
                        locator_block=blk, locator_node=nid, locator_node_name=nname,
                        locator_function=NAP, locator_argument=NAP, carrier_slots_declared=NAP,
                        policy_membership=NAP, segment_list_position=NAP, next_hop=NAP,
                        route_prefix=prefix, protocol="FRR segment-routing srv6 locator",
                        administrative_state=NA,
                        source_file=rel(os.path.join(cfg_dir, fn)),
                        source_line_or_record=f"line {i}", evidence_text=line.strip()))

    # 2. declared local-SID installation commands in the deployment scripts
    dep_dir = r.f("inputs", "deployment", DEPLOY_DIRS.get(r.rep_original, "srv6_bash"))
    if os.path.isdir(dep_dir):
        for fn in sorted(os.listdir(dep_dir)):
            stem = fn[:-3]
            for i, line in enumerate(open(os.path.join(dep_dir, fn)), 1):
                if line.lstrip().startswith("#"):
                    continue
                m = RE_DEPLOY_LOCAL.match(line)
                if m:
                    prefix = m.group("prefix")
                    rest = m.group("rest")
                    nh = re.search(r"nh6 (\S+)", rest)
                    flav = re.search(r"flavors ([\w,-]+)", rest)
                    blk, nid, nname, f_, arg = decompose(prefix.split("/")[0], r.rep_original)
                    act = m.group("action")
                    node, node_o = canonical_node(stem, prefix)
                    cp_rows.append(dict(
                        base, node=node, node_original=node_o, timestamp=NA,
                        phase="declared_deployment_script",
                        sid=prefix, behavior=act, behavior_original=act,
                        locator=prefix.split("/")[0], locator_block=blk, locator_node=nid,
                        locator_node_name=nname, locator_function=f_, locator_argument=arg, carrier_slots_declared=NAP,
                        policy_membership=NAP, segment_list_position=NAP,
                        next_hop=nh.group(1) if nh else NAP, route_prefix=prefix,
                        protocol=f"iproute2 seg6local{(' flavors ' + flav.group(1)) if flav else ''}",
                        administrative_state=NA,
                        source_file=rel(os.path.join(dep_dir, fn)),
                        source_line_or_record=f"line {i}", evidence_text=line.strip()))
                m = RE_DEPLOY_ENCAP.match(line)
                if m:
                    segs = m.group("segs").split(",")
                    node, node_o = canonical_node(stem, m.group("prefix"))
                    for pos, sid in enumerate(segs):
                        blk, nid, nname, f_, arg = decompose(sid, r.rep_original)
                        cp_rows.append(dict(
                            base, node=node, node_original=node_o, timestamp=NA,
                            phase="declared_deployment_script",
                            sid=sid, behavior="H.Encaps", behavior_original=f"encap seg6 mode {m.group('mode')}",
                            locator=sid, locator_block=blk, locator_node=nid,
                            locator_node_name=nname, locator_function=f_, locator_argument=arg,
                            carrier_slots_declared=NAP, policy_membership=NA, segment_list_position=pos,
                            next_hop=NAP, route_prefix=m.group("prefix"),
                            protocol="iproute2 seg6 encapsulation policy",
                            administrative_state=NA,
                            source_file=rel(os.path.join(dep_dir, fn)),
                            source_line_or_record=f"line {i}", evidence_text=line.strip()))

    # 3. the headend policy the harness actually issued for THIS run
    apply_p = r.f("installed", "apply.log")
    if os.path.exists(apply_p):
        ap = load_json(apply_p)
        reprj = load_json(r.f("expected", "representation.json"))[r.rep_original]
        slots = None
        if r.rep_original == "usid":
            slots = [c["slots"] for c in reprj["carriers"]]
        for pos, sid in enumerate(ap.get("installed_segments") or []):
            blk, nid, nname, f_, arg = decompose(sid, r.rep_original)
            slot_map = NAP
            if slots is not None and pos < len(slots):
                slot_map = joinlist([f"{s['node']}:{s['behaviour']}" for s in slots[pos]], ",")
                # the active uSID's local function is declared by rep(P,E), so it is
                # known here even though the address alone does not carry it
                f_ = slots[pos][0]["behaviour"]
            cp_rows.append(dict(
                base, node=ap.get("node", NA), node_original=ap.get("node", NA), timestamp=window, phase="installed",
                sid=sid, behavior="H.Encaps",
                behavior_original=f"encap seg6 mode {ap.get('installed_mode', NA)}",
                locator=sid, locator_block=blk, locator_node=nid, locator_node_name=nname,
                locator_function=f_, locator_argument=arg, carrier_slots_declared=slot_map,
                policy_membership=r.policy_id, segment_list_position=pos, next_hop=NAP,
                route_prefix=NA, protocol="iproute2 seg6 encapsulation policy",
                administrative_state="installed and read back",
                source_file=rel(apply_p),
                source_line_or_record=f"installed_segments[{pos}]",
                evidence_text=ap.get("raw_output", "").strip()))
        cp_rows.append(dict(
            base, node=ap.get("node", NA), node_original=ap.get("node", NA), timestamp=window, phase="installed",
            sid=joinlist(ap.get("declared_segments") or []), behavior="H.Encaps",
            behavior_original=f"encap seg6 mode {ap.get('installed_mode', NA)}",
            locator=NAP, locator_block=alloc["representations"][r.rep_original]["locator_block"],
            locator_node=NAP, locator_node_name=NAP, locator_function=NAP,
            locator_argument=NAP, carrier_slots_declared=NAP, policy_membership=r.policy_id,
            segment_list_position="whole_policy", next_hop=NAP, route_prefix=NA,
            protocol="iproute2 seg6 encapsulation policy",
            administrative_state=(f"declared_vs_installed_match={ap.get('match')}; "
                                  f"fault_mutation={ap.get('fault_mutation')}"),
            source_file=rel(apply_p), source_line_or_record="apply.log",
            evidence_text=ap.get("install_command", "")))

    # 4. locators the routing daemon advertises, per node, pre and post
    for phase in ("pre", "post"):
        nsdir = r.f("raw", "node_state", phase)
        if not os.path.isdir(nsdir):
            continue
        for node in sorted(os.listdir(nsdir)):
            locp = os.path.join(nsdir, node, "vtysh_show_segment-routing_srv6_locator.txt")
            if os.path.exists(locp):
                for i, line in enumerate(open(locp), 1):
                    m = RE_LOCATOR.match(line.strip())
                    if m and m.group("prefix") != "Prefix":
                        blk, nid, nname, f_, arg = decompose(m.group("prefix").split("/")[0],
                                                             r.rep_original)
                        cp_rows.append(dict(
                            base, node=node, node_original=node, timestamp=window, phase=f"{phase}_run_node_state",
                            sid=NAP, behavior=NAP, behavior_original=NAP,
                            locator=m.group("name"), locator_block=blk, locator_node=nid,
                            locator_node_name=nname, locator_function=NAP,
                            locator_argument=NAP, carrier_slots_declared=NAP, policy_membership=NAP,
                            segment_list_position=NAP, next_hop=NAP,
                            route_prefix=m.group("prefix"),
                            protocol="FRR / IS-IS advertised SRv6 locator",
                            administrative_state=m.group("status"),
                            source_file=rel(locp), source_line_or_record=f"line {i}",
                            evidence_text=line.strip()))
            isisp = os.path.join(nsdir, node, "vtysh_show_isis_neighbor.txt")
            if os.path.exists(isisp):
                for i, line in enumerate(open(isisp), 1):
                    m = re.match(r"^\s(\S+)\s+(\S+)\s+(\d)\s+(\S+)\s+(\d+)\s+(\S+)\s*$", line.rstrip("\n"))
                    if m and m.group(1) != "System":
                        cp_rows.append(dict(
                            base, node=node, node_original=node, timestamp=window, phase=f"{phase}_run_node_state",
                            sid=NAP, behavior=NAP, behavior_original=NAP, locator=NAP,
                            locator_block=NAP, locator_node=NAP, locator_node_name=NAP,
                            locator_function=NAP, locator_argument=NAP,
                            carrier_slots_declared=NAP, policy_membership=NAP, segment_list_position=NAP,
                            next_hop=m.group(1), route_prefix=NAP,
                            protocol=f"IS-IS L{m.group(3)} adjacency on {m.group(2)}",
                            administrative_state=m.group(4),
                            source_file=rel(isisp), source_line_or_record=f"line {i}",
                            evidence_text=line.strip()))

    # ---------------------------------------------------------------- data plane
    prog = load_yaml(r.f("inputs", "experiments", "programs", f"{r.policy_id}.yaml"))
    declared_dst = prog["endpoints"]["destination"]
    for phase in ("pre", "post"):
        nsdir = r.f("raw", "node_state", phase)
        if not os.path.isdir(nsdir):
            continue
        for node in sorted(os.listdir(nsdir)):
            ndir = os.path.join(nsdir, node)
            if not os.path.isdir(ndir):
                continue
            rt = os.path.join(ndir, "ip_route_show_table_all.txt")
            if os.path.exists(rt):
                for i, raw in enumerate(open(rt), 1):
                    line = raw.strip()
                    if not line or line.startswith("$") or line.startswith("#"):
                        continue
                    m = RE_SEG6LOCAL.match(line)
                    if m:
                        prefix = m.group("prefix")
                        act = m.group("action")
                        flav = m.group("flavors") or NAP
                        dp_rows.append(dict(
                            base, node=node, node_original=node, timestamp=window, phase=f"{phase}_run_node_state",
                            ingress_interface=NAP, egress_interface=m.group("dev") or NA,
                            next_hop=m.group("nh6") or m.group("nh4") or NAP,
                            destination_prefix=prefix, destination_sid=NAP,
                            local_sid=prefix, behavior=act, behavior_original=act,
                            fib_match="present_in_fib", route_match=prefix,
                            seg6local_action=act, seg6local_flavors=flav,
                            encap_segments=NAP, counter_packets=NA, counter_bytes=NA,
                            protocol="kernel seg6local route",
                            metric=m.group("metric") or NA,
                            source_file=rel(rt), source_line_or_record=f"line {i}",
                            evidence_text=line))
                        continue
                    m = RE_SEG6ENCAP.match(line)
                    if m:
                        segs = m.group("segs").split()
                        dp_rows.append(dict(
                            base, node=node, node_original=node, timestamp=window, phase=f"{phase}_run_node_state",
                            ingress_interface=NAP, egress_interface=m.group("dev") or NA,
                            next_hop=NAP, destination_prefix=m.group("prefix"),
                            destination_sid=segs[0] if segs else NAP, local_sid=NAP,
                            behavior="H.Encaps",
                            behavior_original=f"encap seg6 mode {m.group('mode')}",
                            fib_match="present_in_fib", route_match=m.group("prefix"),
                            seg6local_action=NAP, seg6local_flavors=NAP,
                            encap_segments=joinlist(segs), counter_packets=NA,
                            counter_bytes=NA, protocol="kernel seg6 encapsulation route",
                            metric=m.group("metric") or NA,
                            source_file=rel(rt), source_line_or_record=f"line {i}",
                            evidence_text=line))
                        continue
                    # plain routes: keep only those toward a locator block or the
                    # program's declared destination prefix
                    if line.startswith(("fcbb:", declared_dst.split("::")[0])):
                        m = RE_PLAIN.match(line)
                        if m:
                            dp_rows.append(dict(
                                base, node=node, timestamp=window,
                                phase=f"{phase}_run_node_state",
                                ingress_interface=NAP, egress_interface=m.group("dev"),
                                next_hop=m.group("via") or NAP,
                                destination_prefix=m.group("prefix"),
                                destination_sid=(m.group("prefix")
                                                 if m.group("prefix").startswith("fcbb:") else NAP),
                                local_sid=NAP, behavior=NAP, behavior_original=NAP,
                                fib_match="present_in_fib", route_match=m.group("prefix"),
                                seg6local_action=NAP, seg6local_flavors=NAP,
                                encap_segments=NAP, counter_packets=NA, counter_bytes=NA,
                                protocol=m.group("proto") or "kernel",
                                metric=m.group("metric") or NA,
                                source_file=rel(rt), source_line_or_record=f"line {i}",
                                evidence_text=line))
            # the FIB lookup the node performs for the program's declared destination
            for fn in sorted(os.listdir(ndir)):
                if not fn.startswith("ip_route_get_"):
                    continue
                gp = os.path.join(ndir, fn)
                for i, raw in enumerate(open(gp), 1):
                    line = raw.strip()
                    if not line or line.startswith("$") or line.startswith("#"):
                        continue
                    dev = re.search(r"\bdev (\S+)", line)
                    via = re.search(r"\bvia (\S+)", line)
                    segs = re.search(r"segs \d+ \[ ([^\]]*)\]", line)
                    proto = re.search(r"\bproto (\S+)", line)
                    dp_rows.append(dict(
                        base, node=node, node_original=node, timestamp=window, phase=f"{phase}_run_node_state",
                        ingress_interface=NAP, egress_interface=dev.group(1) if dev else NA,
                        next_hop=via.group(1) if via else NAP,
                        destination_prefix=fn[len("ip_route_get_"):-4],
                        destination_sid=(segs.group(1).split()[0] if segs else NAP),
                        local_sid=NAP,
                        behavior="H.Encaps" if segs else NAP,
                        behavior_original=("encap seg6" if segs else NAP),
                        fib_match="route_get_resolved", route_match=line.split()[0],
                        seg6local_action=NAP, seg6local_flavors=NAP,
                        encap_segments=joinlist(segs.group(1).split()) if segs else NAP,
                        counter_packets=NA, counter_bytes=NA,
                        protocol=proto.group(1) if proto else "kernel",
                        metric=(re.search(r"metric (\d+)", line).group(1)
                                if re.search(r"metric (\d+)", line) else NA),
                        source_file=rel(gp), source_line_or_record=f"line {i}",
                        evidence_text=line))

print("control_plane.csv:", write_csv(os.path.join(OUT, "control_plane.csv"), CP_COLS, cp_rows))
print("data_plane.csv:", write_csv(os.path.join(OUT, "data_plane.csv"), DP_COLS, dp_rows))
