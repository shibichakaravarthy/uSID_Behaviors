"""A: experiment_inventory, policy_definition, policy_expected,
run_metadata, performance_support."""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *  # noqa

OUT = os.path.join(DATA_ROOT, "extracted_data")

runs = [Run(p) for p in active_run_dirs()]

# ===========================================================================
# A. experiment_inventory.csv
# ===========================================================================
INV_COLS = [
    "file_name", "file_type", "policy_id", "representation", "representation_original",
    "run_id", "node", "evidence_source", "timestamp_start", "timestamp_end",
    "description", "usable_for_analysis", "missing_information",
]


def classify(relpath):
    """(file_type, evidence_source, description) from the run-relative path."""
    p = relpath
    if p == "run.yaml":
        return "run_metadata", "run_metadata", "run parameters, stage list and completion status recorded by the harness"
    if p.startswith("manifest"):
        return "integrity_manifest", "run_metadata", "sha256 manifest of the run's files"
    if p.startswith("inputs/experiments/programs/"):
        return "policy_definition", "policy_configuration", "logical SRv6 program: endpoints, headend and the ordered instruction list"
    if p.startswith("inputs/experiments/faults.yaml"):
        return "fault_definition", "policy_configuration", "catalogue of controlled fault conditions and their predicted verdicts"
    if p.startswith("inputs/experiments/"):
        return "experiment_definition", "policy_configuration", "qualification unit: which program, representation, observation and fault condition"
    if p.startswith("inputs/catalogue/behaviours"):
        return "behaviour_catalogue", "policy_configuration", "SRv6 behaviour reference data including the per-behaviour field transition rules"
    if p.startswith("inputs/catalogue/sid_allocation"):
        return "sid_allocation", "policy_configuration", "locator block, node identifier and local function allocation for both representations"
    if p.startswith("inputs/catalogue/observation_points"):
        return "topology", "topology", "declared node/interface adjacency of the laboratory"
    if p.startswith("inputs/topology/"):
        return "topology", "topology", "Containerlab topology definition of the emulated laboratory"
    if p.startswith("inputs/configs/"):
        return "control_plane_config", "control_plane", "FRR configuration of one node, including its IS-IS and SRv6 locator declaration"
    if p.startswith("inputs/deployment/"):
        return "deployment_script", "control_plane", "declared local-SID / headend installation commands for one node"
    if p == "inputs/observation_plan.yaml":
        return "observation_plan", "topology", "expected path, its legs and the declared observation points for this run"
    if p == "installed/commands.txt":
        return "installed_state", "control_plane", "headend encapsulation policy actually issued to the node"
    if p == "installed/apply.log":
        return "installed_state", "control_plane", "declared vs intended vs installed segments, read back from the node"
    if p.startswith("expected/Texp"):
        return "expected_trace", "expected_execution", "expected execution trace T_exp derived from the declared program and the behaviour transition rules"
    if p.startswith("expected/representation"):
        return "representation", "expected_execution", "rep(P,E): the segment list / uSID carriers the program encodes to"
    if p.startswith("expected/equivalence"):
        return "representation", "expected_execution", "check that both representations decode back to the same logical program"
    if p.startswith("raw/captures/index.json"):
        return "capture_index", "packet_capture", "per-capture node, interface, window, size and tcpdump statistics"
    if p.startswith("raw/captures/") and p.endswith(".pcap"):
        return "packet_capture", "packet_capture", "passive capture at one declared observation point"
    if p.startswith("raw/node_state/") and "ip_route_show_table_all" in p:
        return "node_state_route", "data_plane", "full kernel IPv6 routing table including seg6 / seg6local entries"
    if p.startswith("raw/node_state/") and "ip_route_get" in p:
        return "node_state_route", "data_plane", "kernel route lookup for the program's declared destination"
    if p.startswith("raw/node_state/") and "vtysh_show_segment-routing" in p:
        return "node_state_control", "control_plane", "SRv6 locators the routing daemon advertises"
    if p.startswith("raw/node_state/") and "vtysh_show_isis" in p:
        return "node_state_control", "control_plane", "IS-IS adjacency state"
    if p.startswith("raw/node_state/") and "ip_sr_" in p:
        return "node_state_control", "control_plane", "kernel SRv6 tunnel-source / HMAC settings"
    if p.startswith("raw/node_state/") and ("ip_addr_show" in p or "ip_link_show" in p or "ip_rule_show" in p):
        return "node_state_interface", "data_plane", "interface addressing, link state and routing rules"
    if p.startswith("raw/node_state/") and p.endswith("summary.json"):
        return "node_state_summary", "data_plane", "every node-state command of this phase with its return code and output"
    if p.startswith("raw/traffic/"):
        return "traffic_generation", "traffic", "declared probe traffic: command issued, window and ping result"
    if p == "raw/environment.json":
        return "environment", "run_metadata", "host kernel, container images, FRR and iproute2 versions"
    if p == "raw/preflight.json":
        return "preflight", "run_metadata", "pre-run condition checks (containers, adjacencies, locators)"
    if p == "derived/frames.jsonl":
        return "decoded_frames", "packet_capture", "every captured frame decoded field by field by two independent readers"
    if p == "derived/observations.jsonl":
        return "decoded_frames", "packet_capture", "one decoded frame per record with its correlation key and outcome"
    if p == "derived/Tobs.json":
        return "observed_trace", "packet_capture", "observed trace T_obs: per correlated packet, its state at each observation point"
    if p == "derived/correlation_summary.json":
        return "correlation_summary", "packet_capture", "counts of unique / ambiguous / uncorrelatable frames"
    if p == "derived/extraction_check.json":
        return "extraction_check", "packet_capture", "per-field agreement between the two independent packet readers"
    if p == "derived/size_control.json":
        return "size_control", "packet_capture", "observed SRH and packet lengths against the size predictions"
    if p == "derived/coverage.json":
        return "coverage", "analysis_output", "trace and observability coverage figures for this run"
    if p == "derived/observability.json":
        return "observability", "analysis_output", "per-parameter D/I/U evidence classification for this run"
    if p == "derived/verification.json":
        return "verification", "analysis_output", "per-transition verdicts produced by the thesis pipeline"
    return "other", "other", "file present in the run tree"


# Both representations' layouts: classic stores its FRR configuration under
# inputs/configs/SRv6/ and its installation commands under
# inputs/deployment/srv6_bash/, while NEXT-CSID uses inputs/configs/uSID/ and
# inputs/deployment/usid/. Matching only the classic paths left every NEXT-CSID
# configuration file with no node attached.
NODE_RE = re.compile(
    r"^(?:raw/node_state/(?:pre|post)/([^/]+)/"
    r"|inputs/configs/(?:SRv6|uSID|Ipv6)/([^/]+)\.conf$"
    r"|inputs/deployment/(?:srv6_bash|usid)/([^/]+)\.sh$)"
)

inv = []

# repository-level shared evidence (the run trees each carry their own copy)
for relp, ftype, esrc, desc in [
    ("catalogue/behaviours.yaml", "behaviour_catalogue", "policy_configuration",
     "repository master behaviour catalogue; each run carries a copy under inputs/catalogue/"),
    ("catalogue/sid_allocation.yaml", "sid_allocation", "policy_configuration",
     "repository master SID allocation; each run carries a copy under inputs/catalogue/"),
    ("catalogue/observation_points.yaml", "topology", "topology",
     "repository master topology adjacency; each run carries a copy under inputs/catalogue/"),
]:
    ap = os.path.join(REPO, relp)
    if os.path.exists(ap):
        inv.append(dict(
            file_name=rel(ap), file_type=ftype, policy_id=NAP, representation=NAP,
            representation_original=NAP, run_id=NAP, node=NAP, evidence_source=esrc,
            timestamp_start=NAP, timestamp_end=NAP, description=desc,
            usable_for_analysis="yes", missing_information=NAP))

for r in runs:
    started = r.meta.get("started_at", NA)
    finished = r.meta.get("finished_at", NA)
    cap_index = {}
    ci = r.f("raw", "captures", "index.json")
    if os.path.exists(ci):
        for c in load_json(ci)["captures"]:
            cap_index[c["file"]] = c
    for root, _dirs, files in os.walk(r.path):
        for fn in sorted(files):
            ap = os.path.join(root, fn)
            rp = os.path.relpath(ap, r.path)
            ftype, esrc, desc = classify(rp)
            m = NODE_RE.match(rp)
            node = next((g for g in (m.groups() if m else ()) if g), NAP)
            ts_s, ts_e, missing = NAP, NAP, NAP
            if rp in cap_index:
                c = cap_index[rp]
                ts_s, ts_e = c["start_time"], c["stop_time"]
                node = c["node"]
                desc = f"passive capture at {c['node']}/{c['interface']} ({c['size_bytes']} bytes)"
            elif ftype in ("run_metadata", "environment", "preflight", "decoded_frames",
                           "observed_trace", "traffic_generation"):
                ts_s, ts_e = started, finished
            if ftype in ("node_state_route", "node_state_control", "node_state_interface",
                         "node_state_summary"):
                phase = "pre" if "/pre/" in rp else ("post" if "/post/" in rp else NAP)
                desc = f"{desc} ({phase}-run snapshot)"
                missing = "no timestamp is recorded per node-state file; only the run window is known"
            inv.append(dict(
                file_name=rel(ap), file_type=ftype, policy_id=r.policy_id,
                representation=r.rep, representation_original=r.rep_original,
                run_id=r.run_id, node=node, evidence_source=esrc,
                timestamp_start=ts_s, timestamp_end=ts_e, description=desc,
                usable_for_analysis="yes" if ftype != "other" else "no",
                missing_information=missing))

# retained-but-excluded run trees, one row each
for group, why, usable in [
    ("_findings",
     "retained instrument finding, not a qualification result unit; no derived/ decode was produced for it, so no packet rows are extracted here",
     "no"),
    ("_superseded",
     "produced before a documented correction (runs/_superseded/README.md); retained as evidence, cited by no result",
     "no"),
]:
    gp = os.path.join(RUNS, group)
    if not os.path.isdir(gp):
        continue
    for name in sorted(os.listdir(gp)):
        d = os.path.join(gp, name)
        if not os.path.isdir(d):
            continue
        meta = load_yaml(os.path.join(d, "run.yaml")) if os.path.exists(os.path.join(d, "run.yaml")) else {}
        rep_o = meta.get("representation", NA)
        nfiles = sum(len(f) for _, _, f in os.walk(d))
        inv.append(dict(
            file_name=rel(d) + "/", file_type="excluded_run_tree",
            policy_id=meta.get("program", NA),
            representation=REP_MAP.get(rep_o, NA), representation_original=rep_o,
            run_id=meta.get("run_id", name), node=NAP, evidence_source="run_metadata",
            timestamp_start=meta.get("started_at", NA), timestamp_end=meta.get("finished_at", NA),
            description=f"{nfiles} files; {why}",
            usable_for_analysis=usable,
            missing_information="derived/ decode absent" if group == "_findings" else NAP))

n_inv = write_csv(os.path.join(OUT, "experiment_inventory.csv"), INV_COLS, inv)
print("experiment_inventory.csv:", n_inv)

# ===========================================================================
# B. policy_definition.csv   (one row per logical policy / representation)
# ===========================================================================
PD_COLS = [
    "policy_id", "representation", "representation_original", "policy_name",
    "program_length", "instruction_count", "expected_node_sequence",
    "expected_sid_sequence", "expected_behavior_sequence", "expected_egress_sequence",
    "expected_carrier_sequence", "locator_block", "locator_node", "locator_function",
    "locator_argument", "notes", "source_file",
]

# one baseline (fault_condition == none) run per policy/representation carries the
# declaration; the fault runs carry the same declaration by construction.
baseline = {}
for r in runs:
    if r.fault == "none":
        baseline.setdefault((r.policy_id, r.rep_original), r)

alloc = load_yaml(os.path.join(REPO, "catalogue", "sid_allocation.yaml"))
pd_rows = []
for (pid, rep_o), r in sorted(baseline.items()):
    prog_p = r.f("inputs", "experiments", "programs", f"{pid}.yaml")
    prog = load_yaml(prog_p)
    repr_p = r.f("expected", "representation.json")
    rp = load_json(repr_p)[rep_o]
    instrs = prog["instructions"]
    nodes = [i["node"] for i in instrs]
    behs = [i["behaviour"] for i in instrs]
    egress = [(i.get("arguments") or {}).get("nexthop", NAP) for i in instrs]
    geom = alloc["representations"][rep_o]
    if rep_o == "classic":
        sids = rp["segment_list"]
        carriers = NAP
        carrier_note = "classic representation carries no uSID carrier"
    else:
        sids = [c["destination_address"] for c in rp["carriers"]]
        carriers = joinlist([c["destination_address"] for c in rp["carriers"]])
        carrier_note = ("carrier slots, in order: " +
                        " | ".join(",".join(f"{s['node']}:{s['behaviour']}" for s in c["slots"])
                                   for c in rp["carriers"]))
    pd_rows.append(dict(
        policy_id=pid, representation=REP_MAP[rep_o], representation_original=rep_o,
        policy_name=prog.get("name", pid),
        program_length=r.meta.get("program_length_n", NA),
        instruction_count=len(instrs),
        expected_node_sequence=joinlist(nodes),
        expected_sid_sequence=joinlist(sids),
        expected_behavior_sequence=joinlist(behs),
        expected_egress_sequence=joinlist(egress),
        expected_carrier_sequence=carriers,
        locator_block=geom["locator_block"],
        locator_node=NAP, locator_function=NAP, locator_argument=NAP,
        notes=(f"encoding={geom['encoding']}; node_len={geom['node_len']} "
               f"function_len={geom['function_len']}; headend={prog['headend']}; "
               f"endpoints {prog['endpoints']['source']} -> {prog['endpoints']['destination']}; "
               f"{carrier_note}. locator_node/function/argument vary per instruction and are "
               f"carried per record in control_plane.csv and policy_expected.csv, not at policy level. "
               f"description: {str(prog.get('description', '')).strip()}"),
        source_file=f"{rel(prog_p)}; {rel(repr_p)}; {rel(os.path.join(REPO, 'catalogue', 'sid_allocation.yaml'))}",
    ))
print("policy_definition.csv:", write_csv(os.path.join(OUT, "policy_definition.csv"), PD_COLS, pd_rows))

# ===========================================================================
# F. policy_expected.csv   (from expected/Texp.json only)
# ===========================================================================
PE_COLS = [
    "policy_id", "representation", "representation_original", "step", "expected_node",
    "expected_sid", "expected_behavior", "expected_da", "expected_sl", "expected_egress",
    "expected_next_hop", "expected_carrier", "expected_active_usid", "expected_transition",
    "expected_srh_present", "expected_segment_list_packet_order",
    "expected_hop_limit_rule", "expected_packet_length_rule",
    "source_file", "source_line_or_record", "evidence_text",
]


def status_token(field, numeric_key="value"):
    """A declared value, or the source's own status token, never an invented one."""
    st = field.get("status")
    if st == "declared" and numeric_key in field:
        return field[numeric_key]
    if st == "not_applicable":
        return NAP
    if st == "unconstrained":
        return "UNCONSTRAINED"          # the model declines to predict; source token kept
    if st == "predicted":
        return field.get("rule", "PREDICTED")
    return NAP if st is None else str(st).upper()

behcat = load_yaml(os.path.join(REPO, "catalogue", "behaviours.yaml"))["catalogue"]
pe_rows = []
for (pid, rep_o), r in sorted(baseline.items()):
    texp_p = r.f("expected", "Texp.json")
    texp = load_json(texp_p)
    prog = load_yaml(r.f("inputs", "experiments", "programs", f"{pid}.yaml"))
    args_by_node = {i["node"]: (i.get("arguments") or {}) for i in prog["instructions"]}
    reprj = load_json(r.f("expected", "representation.json"))[rep_o]
    if rep_o == "classic":
        sid_by_node = {i["node"]: s for i, s in zip(prog["instructions"], reprj["segment_list"])}
    else:
        sid_by_node = {}
    entry_map = alloc["catalogue_entry"][rep_o]
    prev_da = {}
    for st in texp["states"]:
        prev_da[st["step"]] = st["ipv6_destination"].get("value")
    for st in texp["states"]:
        instr = st.get("instruction") or {}
        node = instr.get("node")
        beh = instr.get("behaviour")
        cat_name = entry_map.get(beh, beh) if beh else None
        rules = NAP
        if beh == "H.Encaps" and "H.Encaps" in behcat:
            rules = joinlist([f"{k}={v}" for k, v in
                              behcat["H.Encaps"]["transition"]["rules"].items()], "; ")
        elif cat_name and cat_name in behcat:
            tr = (behcat[cat_name].get("transition") or {}).get("rules") or {}
            rules = joinlist([f"{k}={v}" for k, v in tr.items()], "; ")
        da = st["ipv6_destination"]
        srh = st["srh"]
        car = st["carrier_state"]
        # the SID this step executes is the destination address that reached the
        # executing node, i.e. the previous state's destination. H.Encaps executes
        # no SID at all.
        step = st["step"]
        if step <= 1:
            exec_sid = NAP
        else:
            exec_sid = prev_da.get(step - 1) or NAP
        if rep_o == "classic" and node in sid_by_node and step > 1:
            # cross-check against rep(P,E); keep the declared segment-list form
            exec_sid = sid_by_node[node]
        if car.get("status") == "declared":
            cval = car["value"]
            carrier_txt = (f"active_carrier={cval['active_carrier']} "
                           f"lblen={cval['lblen']} nflen={cval['nflen']}")
            active_usid = exec_sid.split(":")[2] if exec_sid not in (NAP,) and exec_sid.count(":") >= 2 else NAP
        else:
            carrier_txt = NAP
            active_usid = NAP
        beyond = srh.get("carriers_beyond_active")
        if beyond is not None:
            carrier_txt += f"; carriers_beyond_active={joinlist(beyond) or '(none)'}"
        fwd = st.get("forwarding_state") or {}
        pe_rows.append(dict(
            policy_id=pid, representation=REP_MAP[rep_o], representation_original=rep_o,
            step=step,
            expected_node=node if node else NAP,
            expected_sid=exec_sid,
            expected_behavior=beh if beh else NAP,
            expected_da=status_token(da),
            expected_sl=status_token(st["segments_left"]),
            expected_egress=(fwd.get("description") or NAP) if fwd.get("status") == "predicted" else NAP,
            expected_next_hop=args_by_node.get(node, {}).get("nexthop", NAP),
            expected_carrier=carrier_txt,
            expected_active_usid=active_usid,
            expected_transition=rules,
            expected_srh_present=(srh.get("present") if srh.get("status") == "declared" else NAP),
            expected_segment_list_packet_order=joinlist(srh.get("segment_list_packet_order") or []) or NAP,
            expected_hop_limit_rule=status_token(st["hop_limit"]),
            expected_packet_length_rule=status_token(st["packet_length"]),
            source_file=rel(texp_p),
            source_line_or_record=f"states[{step}]",
            evidence_text=json.dumps(st, separators=(",", ":")),
        ))
print("policy_expected.csv:", write_csv(os.path.join(OUT, "policy_expected.csv"), PE_COLS, pe_rows))

# ===========================================================================
# H. run_metadata.csv
# ===========================================================================
RM_COLS = [
    "policy_id", "representation", "representation_original", "run_id", "start_time",
    "end_time", "source_host", "destination_host", "packet_count_sent",
    "packet_count_received", "traffic_type", "packet_size", "duration", "topology",
    "software_version", "kernel_version", "container_version", "configuration_version",
    "observation_condition", "fault_condition", "notes", "source_file",
]

PING_STATS = re.compile(r"(\d+) packets transmitted, (\d+) received, ([\d.]+)% packet loss, time (\d+)ms")
rm_rows = []
perf_rows = []
PS_COLS = ["policy_id", "representation", "representation_original", "run_id", "metric",
           "value", "unit", "measurement_method", "observation_interval", "source_file", "notes"]

for r in runs:
    env_p = r.f("raw", "environment.json")
    env = load_json(env_p) if os.path.exists(env_p) else {}
    nodes_env = env.get("nodes", {})
    first = next(iter(nodes_env.values()), {})
    prog = load_yaml(r.f("inputs", "experiments", "programs", f"{r.policy_id}.yaml"))
    traffic_files = []
    tdir = r.f("raw", "traffic")
    if os.path.isdir(tdir):
        traffic_files = [os.path.join(tdir, f) for f in sorted(os.listdir(tdir))]
    sent = recv = NC
    dur = NC
    src_host = NA
    for tf in traffic_files:
        t = load_json(tf)
        src_host = t.get("source_node", NA)
        m = PING_STATS.search(t.get("stdout", ""))
        if m:
            sent, recv = int(m.group(1)), int(m.group(2))
            dur = f"{int(m.group(4)) / 1000.0}"
            loss = float(m.group(3))
            iv = f"{t.get('start_time', NA)}/{t.get('stop_time', NA)}"
            for metric, val, unit, note in [
                ("packets_sent", sent, "packets", "ping summary line"),
                ("packets_received", recv, "packets", "ping summary line"),
                ("packet_loss", loss, "percent", "ping summary line"),
                ("duration", float(m.group(4)) / 1000.0, "seconds", "ping summary line"),
            ]:
                perf_rows.append(dict(
                    policy_id=r.policy_id, representation=r.rep,
                    representation_original=r.rep_original, run_id=r.run_id,
                    metric=metric, value=val, unit=unit,
                    measurement_method="ping(8) inside the declared source container",
                    observation_interval=iv, source_file=rel(tf),
                    notes=("delivery outcome only; §4.1 of the thesis states this is not "
                           "evidence that any particular SRv6 instruction executed. " + note)))
            rtt = re.search(r"rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms", t.get("stdout", ""))
            if rtt:
                for metric, val in [("rtt_min", rtt.group(1)), ("rtt_avg", rtt.group(2)),
                                    ("rtt_max", rtt.group(3)), ("rtt_mdev", rtt.group(4))]:
                    perf_rows.append(dict(
                        policy_id=r.policy_id, representation=r.rep,
                        representation_original=r.rep_original, run_id=r.run_id,
                        metric=metric, value=val, unit="milliseconds",
                        measurement_method="ping(8) round-trip summary inside the declared source container",
                        observation_interval=iv, source_file=rel(tf),
                        notes="end-to-end round trip of the probe; not attributable to any single node or instruction"))
    # capture-level packet counts, from tcpdump's own statistics
    ci = r.f("raw", "captures", "index.json")
    if os.path.exists(ci):
        for c in load_json(ci)["captures"]:
            m = re.search(r"(\d+) packets captured", c.get("tcpdump_stderr") or "")
            drop = re.search(r"(\d+) packets dropped by kernel", c.get("tcpdump_stderr") or "")
            if m:
                perf_rows.append(dict(
                    policy_id=r.policy_id, representation=r.rep,
                    representation_original=r.rep_original, run_id=r.run_id,
                    metric="frames_captured", value=int(m.group(1)), unit="frames",
                    measurement_method=f"tcpdump statistics at {c['node']}/{c['interface']}",
                    observation_interval=f"{c['start_time']}/{c['stop_time']}",
                    source_file=rel(ci),
                    notes=f"capture file {c['file']}; kernel drops="
                          f"{drop.group(1) if drop else ND}; counts all traffic on the link, "
                          f"not only the declared probe"))
    rm_rows.append(dict(
        policy_id=r.policy_id, representation=r.rep, representation_original=r.rep_original,
        run_id=r.run_id, start_time=r.meta.get("started_at", NA),
        end_time=r.meta.get("finished_at", NA), source_host=src_host,
        destination_host=prog["endpoints"]["destination"],
        packet_count_sent=sent, packet_count_received=recv,
        traffic_type=prog["traffic"]["protocol"], packet_size=prog["traffic"]["payload_bytes"],
        duration=dur,
        topology=rel(r.f("inputs", "topology", "SRv6_lab.yml")) if r.has("inputs", "topology", "SRv6_lab.yml") else NA,
        software_version=first.get("frr_version", NA).strip(),
        kernel_version=env.get("kernel_release", NA),
        container_version=f"{first.get('image', NA)} ({first.get('image_digest', NA)})",
        configuration_version=r.meta.get("texp_sha256", NA),
        observation_condition=r.meta.get("observation_condition", NA),
        fault_condition=r.fault,
        notes=(f"stages_completed={r.meta.get('stages_completed')}; status={r.meta.get('status')}; "
               f"program_length_n={r.meta.get('program_length_n')}; path_length_h={r.meta.get('path_length_h')}; "
               f"observation_point_count={r.meta.get('observation_point_count')}; "
               f"expected_path_unique={r.meta.get('expected_path_unique')}; "
               f"predicted_verdict recorded in the run is {r.meta.get('predicted_verdict')} "
               f"(a pre-registered prediction about the procedure, not an extracted result)"),
        source_file=f"{rel(r.f('run.yaml'))}; {rel(env_p)}",
    ))
print("run_metadata.csv:", write_csv(os.path.join(OUT, "run_metadata.csv"), RM_COLS, rm_rows))
print("performance_support.csv:", write_csv(os.path.join(OUT, "performance_support.csv"), PS_COLS, perf_rows))
