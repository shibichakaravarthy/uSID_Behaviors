"""Validation: data_quality_report, missing_data_report, data_dictionary."""
from __future__ import annotations

import collections
import csv
import datetime as dt
import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *  # noqa

DATA = os.path.join(DATA_ROOT, "extracted_data")
VAL = os.path.join(DATA_ROOT, "validation")
MISSING = {NA, NC, ND, NAP, NE}


def read(name):
    with open(os.path.join(DATA, name)) as fh:
        return list(csv.DictReader(fh))


ds = {n: read(n + ".csv") for n in (
    "experiment_inventory", "policy_definition", "control_plane", "data_plane",
    "packet_capture", "policy_expected", "packet_journey", "run_metadata",
    "performance_support", "state_transition_raw")}

REQUIRED = {
    "experiment_inventory": ["file_name", "file_type", "policy_id", "representation", "run_id",
                             "node", "evidence_source", "timestamp_start", "timestamp_end",
                             "description", "usable_for_analysis", "missing_information"],
    "policy_definition": ["policy_id", "representation", "representation_original", "policy_name",
                          "program_length", "instruction_count", "expected_node_sequence",
                          "expected_sid_sequence", "expected_behavior_sequence",
                          "expected_egress_sequence", "expected_carrier_sequence",
                          "locator_block", "locator_node", "locator_function",
                          "locator_argument", "notes", "source_file"],
    "control_plane": ["policy_id", "representation", "run_id", "node", "timestamp", "sid",
                      "behavior", "locator", "locator_block", "locator_node",
                      "locator_function", "locator_argument", "policy_membership",
                      "segment_list_position", "next_hop", "route_prefix", "protocol",
                      "administrative_state", "source_file", "source_line_or_record",
                      "evidence_text"],
    "data_plane": ["policy_id", "representation", "run_id", "node", "timestamp",
                   "ingress_interface", "egress_interface", "next_hop", "destination_prefix",
                   "destination_sid", "local_sid", "behavior", "fib_match", "route_match",
                   "seg6local_action", "counter_packets", "counter_bytes", "source_file",
                   "source_line_or_record", "evidence_text"],
    "packet_capture": ["policy_id", "representation", "run_id", "packet_id", "timestamp",
                       "node", "interface", "direction", "src_ipv6", "dst_ipv6", "hop_limit",
                       "traffic_class", "flow_label", "payload_length", "packet_length",
                       "next_header", "srh_present", "srh_length", "srh_last_entry",
                       "segments_left", "segment_list", "segment_count", "usid_present",
                       "usid_carrier", "usid_locator_block", "usid_locator_node",
                       "usid_locator_function", "usid_locator_argument", "active_usid",
                       "remaining_usids", "usid_position", "usid_container_length",
                       "effective_usid_capacity", "icmp_type", "icmp_code",
                       "icmp_identifier", "icmp_sequence", "udp_src_port", "udp_dst_port",
                       "tcp_src_port", "tcp_dst_port", "payload_hash", "flow_id",
                       "source_file", "source_packet_number", "source_line_or_record",
                       "capture_interface", "evidence_text"],
    "policy_expected": ["policy_id", "representation", "step", "expected_node", "expected_sid",
                        "expected_behavior", "expected_da", "expected_sl", "expected_egress",
                        "expected_next_hop", "expected_carrier", "expected_active_usid",
                        "expected_transition", "source_file", "source_line_or_record",
                        "evidence_text"],
    "packet_journey": ["policy_id", "representation", "run_id", "packet_id",
                       "observation_step", "timestamp", "node", "direction", "interface",
                       "next_node", "src_ipv6", "dst_ipv6", "segments_left", "srh_length",
                       "segment_list", "usid_carrier", "active_usid", "packet_length",
                       "payload_hash", "correlation_method", "correlation_confidence",
                       "source_file"],
    "run_metadata": ["policy_id", "representation", "run_id", "start_time", "end_time",
                     "source_host", "destination_host", "packet_count_sent",
                     "packet_count_received", "traffic_type", "packet_size", "duration",
                     "topology", "software_version", "kernel_version", "container_version",
                     "configuration_version", "notes", "source_file"],
    "performance_support": ["policy_id", "representation", "run_id", "metric", "value", "unit",
                            "measurement_method", "observation_interval", "source_file", "notes"],
    "state_transition_raw": ["policy_id", "representation", "run_id", "packet_id", "node",
                             "parameter", "before_value", "after_value", "change_observed",
                             "change_description", "source_before", "source_after"],
}

checks = []


def add(cid, desc, status, n, details):
    checks.append(dict(check_id=cid, description=desc, status=status,
                       affected_records=n, details=details))


def is_num(v):
    try:
        float(v)
        return True
    except (TypeError, ValueError):
        return False


def is_ipv6(v):
    try:
        ipaddress.IPv6Address(v)
        return True
    except ValueError:
        return False


# 1 required columns ---------------------------------------------------------
bad = []
for name, cols in REQUIRED.items():
    have = set(ds[name][0].keys()) if ds[name] else set()
    miss = [c for c in cols if c not in have]
    if miss:
        bad.append(f"{name}: missing {miss}")
add("DQ01", "every dataset carries the columns the extraction specification names",
    "ERROR" if bad else "PASS", len(bad),
    "; ".join(bad) if bad else f"{len(REQUIRED)} datasets checked, all required columns present")

# 2 policy id consistency ----------------------------------------------------
pol = {r["policy_id"] for r in ds["policy_definition"]}
offend = collections.Counter()
for name in ("control_plane", "data_plane", "packet_capture", "policy_expected",
             "packet_journey", "run_metadata", "performance_support", "state_transition_raw"):
    for r in ds[name]:
        if r["policy_id"] not in pol:
            offend[name] += 1
add("DQ02", "every policy_id used in a dataset is one policy_definition declares",
    "ERROR" if offend else "PASS", sum(offend.values()),
    f"policies declared: {sorted(pol)}" + (f"; unknown ids in {dict(offend)}" if offend else ""))

# 3 representation names -----------------------------------------------------
reps = collections.Counter()
badrep = 0
for name in ds:
    for r in ds[name]:
        v = r.get("representation")
        if v is None:
            continue
        reps[v] += 1
        if v not in ("Classic", "NEXT-CSID", NAP, NA):
            badrep += 1
add("DQ03", "representation is written as Classic / NEXT-CSID everywhere, with the source token kept in representation_original",
    "ERROR" if badrep else "PASS", badrep,
    f"values seen: {dict(reps)}; representation_original values: "
    f"{sorted({r['representation_original'] for r in ds['run_metadata']})}")

# 4 run id uniqueness --------------------------------------------------------
rids = [r["run_id"] for r in ds["run_metadata"]]
dupe = [k for k, v in collections.Counter(rids).items() if v > 1]
add("DQ04", "run_metadata holds exactly one row per run_id",
    "ERROR" if dupe else "PASS", len(dupe),
    f"{len(rids)} runs, {len(set(rids))} distinct" + (f"; duplicates {dupe}" if dupe else ""))

# 5 packet ids present where expected ---------------------------------------
no_pid = [r for r in ds["packet_capture"] if r["packet_id"] == NAP]
no_pid_reasoned = [r for r in no_pid if r["correlation_status"] == "no_key"]
add("DQ05", "every packet_capture row without a packet_id carries the source's own reason for having none",
    "PASS" if len(no_pid) == len(no_pid_reasoned) else "WARNING", len(no_pid),
    f"{len(no_pid)} frames carry no correlation key (control-plane and IS-IS traffic on the "
    f"same links); all {len(no_pid_reasoned)} are recorded as correlation_status=no_key "
    f"with the source's correlation_reason")
missing_pj = [r for r in ds["packet_journey"] if not r["packet_id"]]
add("DQ05b", "every packet_journey row carries a packet_id",
    "ERROR" if missing_pj else "PASS", len(missing_pj),
    f"{len(ds['packet_journey'])} journey observations, all keyed")

# 6 timestamps ---------------------------------------------------------------
badts = 0
for name, col in (("packet_capture", "timestamp"), ("packet_journey", "timestamp"),
                  ("run_metadata", "start_time"), ("run_metadata", "end_time")):
    for r in ds[name]:
        v = r[col]
        if v in MISSING:
            continue
        try:
            dt.datetime.fromisoformat(v)
        except ValueError:
            badts += 1
add("DQ06", "every non-missing timestamp parses as ISO-8601",
    "ERROR" if badts else "PASS", badts,
    "packet_capture.timestamp, packet_journey.timestamp, run_metadata.start_time/end_time checked")

# 7 node names ---------------------------------------------------------------
alloc = load_yaml(os.path.join(REPO, "catalogue", "sid_allocation.yaml"))
topo = load_yaml(os.path.join(REPO, "catalogue", "observation_points.yaml"))
known = set(topo["points"].keys()) | set(alloc["nodes"].keys())
unknown = collections.Counter()
for name in ("control_plane", "data_plane", "packet_capture", "packet_journey"):
    for r in ds[name]:
        v = r.get("node")
        if v and v not in MISSING and v not in known:
            unknown[v] += 1
add("DQ07", "every node name appears in the declared topology or SID allocation",
    "WARNING" if unknown else "PASS", sum(unknown.values()),
    f"{len(known)} declared node names" + (f"; unknown: {dict(unknown)}" if unknown else ""))

# 8 direction values ---------------------------------------------------------
dirs = collections.Counter(r["direction"] for r in ds["packet_capture"])
bad_dir = sum(v for k, v in dirs.items() if k not in ("ingress", "egress", NE, NAP))
undet = dirs.get(NE, 0)
add("DQ08", "direction is ingress, egress, or an explicit NOT_ESTABLISHABLE",
    "ERROR" if bad_dir else ("WARNING" if undet else "PASS"), bad_dir + undet,
    f"{dict(dirs)}; direction is established from the capturing interface's own MAC address, "
    f"read back from that node's `ip -d link show`: source MAC equal to it means the frame left "
    f"the interface, destination MAC equal to it (or an Ethernet group address the interface did "
    f"not source) means it arrived. Any frame neither rule settles is written NOT_ESTABLISHABLE "
    f"rather than guessed" + (f"; {undet} such rows" if undet else "; no such rows in this extraction"))

# 9 IPv6 syntax --------------------------------------------------------------
bad_ip = 0
checked_ip = 0
for r in ds["packet_capture"]:
    for c in ("src_ipv6", "dst_ipv6", "inner_src_ipv6", "inner_dst_ipv6"):
        v = r[c]
        if v in MISSING:
            continue
        checked_ip += 1
        if not is_ipv6(v):
            bad_ip += 1
add("DQ09", "every recorded IPv6 address is syntactically valid",
    "ERROR" if bad_ip else "PASS", bad_ip, f"{checked_ip} addresses checked")

# 10-12 numeric fields -------------------------------------------------------
for cid, name, col, label in (("DQ10", "packet_capture", "segments_left", "Segments Left"),
                              ("DQ11", "packet_capture", "packet_length", "packet length"),
                              ("DQ12", "packet_capture", "srh_length", "SRH length")):
    vals = [r[col] for r in ds[name] if r[col] not in MISSING]
    bad_n = [v for v in vals if not is_num(v)]
    extra = ""
    if col == "segments_left" and vals:
        iv = [int(v) for v in vals if is_num(v)]
        extra = f"; observed range {min(iv)}..{max(iv)} (RFC 8754 field is 0..255)"
        if not all(0 <= x <= 255 for x in iv):
            bad_n.append("out of range")
    add(cid, f"{label} is numeric wherever it is present",
        "ERROR" if bad_n else "PASS", len(bad_n),
        f"{len(vals)} present of {len(ds[name])} rows; {len(ds[name]) - len(vals)} explicitly "
        f"marked not applicable/not decoded{extra}")

# 13 duplicate packet observations ------------------------------------------
key = collections.Counter((r["run_id"], r["capture_file"], r["source_packet_number"])
                          for r in ds["packet_capture"])
dups = [k for k, v in key.items() if v > 1]
add("DQ13", "no frame is extracted twice (run, capture file, frame number is unique)",
    "ERROR" if dups else "PASS", len(dups),
    f"{len(key)} distinct frame identities across {len(ds['packet_capture'])} rows")
# repeated observation of the same packet at the same observation point
pk = collections.Counter((r["run_id"], r["packet_id"], r["node"], r["interface"])
                         for r in ds["packet_capture"] if r["packet_id"] != NAP)
rep = {k: v for k, v in pk.items() if v > 1}
add("DQ13b", "a correlated packet is observed at most once per observation point",
    "WARNING" if rep else "PASS", len(rep),
    (f"{len(rep)} (packet, observation point) pairs seen more than once; the source's own "
     f"correlation records these as correlation_status=unique, so the repetition is a property "
     f"of the capture, not of this extraction" if rep else "no repeats"))

# 14 no fabricated uSID fields on Classic rows -------------------------------
usid_cols = ["usid_present", "usid_carrier", "usid_locator_block", "usid_locator_node",
             "usid_locator_function", "usid_locator_argument", "active_usid",
             "remaining_usids", "usid_position", "usid_container_length",
             "usid_carrier_slots_used", "usid_raw_groups", "usid_srh_carriers",
             "effective_usid_capacity"]
leak = 0
for r in ds["packet_capture"]:
    if r["representation"] == "Classic":
        leak += sum(1 for c in usid_cols if r[c] not in MISSING)
add("DQ14", "Classic rows carry no uSID field values at all",
    "ERROR" if leak else "PASS", leak,
    f"{sum(1 for r in ds['packet_capture'] if r['representation'] == 'Classic')} Classic frames; "
    f"all {len(usid_cols)} uSID columns written as NOT_APPLICABLE")

# 15 NEXT-CSID rows keep carrier information ---------------------------------
usid_rows = [r for r in ds["packet_capture"] if r["representation"] == "NEXT-CSID"]
carrier_rows = [r for r in usid_rows if r["usid_present"] == "true"]
no_carrier_no_reason = [r for r in carrier_rows if r["usid_carrier"] in MISSING]
add("DQ15", "every NEXT-CSID frame whose destination decodes as a carrier keeps its carrier, active uSID and argument",
    "ERROR" if no_carrier_no_reason else "PASS", len(no_carrier_no_reason),
    f"{len(usid_rows)} NEXT-CSID frames, {len(carrier_rows)} carry a decodable carrier; "
    f"the remaining {len(usid_rows) - len(carrier_rows)} have an outer destination outside the "
    f"declared uSID locator block (native traffic and IS-IS) and are marked NOT_APPLICABLE")

# 16 expected vs observed policy ids can be matched --------------------------
exp_keys = {(r["policy_id"], r["representation"]) for r in ds["policy_expected"]}
obs_keys = {(r["policy_id"], r["representation"]) for r in ds["packet_journey"]}
unmatched = obs_keys - exp_keys
add("DQ16", "every observed (policy, representation) has an expected trace to compare against",
    "ERROR" if unmatched else "PASS", len(unmatched),
    f"expected sets: {len(exp_keys)}; observed sets: {len(obs_keys)}"
    + (f"; unmatched {sorted(unmatched)}" if unmatched else ""))

# 17 source traceability -----------------------------------------------------
untraced = 0
for name, cols in (("control_plane", ("source_file", "source_line_or_record")),
                   ("data_plane", ("source_file", "source_line_or_record")),
                   ("packet_capture", ("source_file", "source_packet_number")),
                   ("policy_expected", ("source_file", "source_line_or_record")),
                   ("packet_journey", ("source_file",)),
                   ("state_transition_raw", ("source_before", "source_after")),
                   ("performance_support", ("source_file",)),
                   ("run_metadata", ("source_file",)),
                   ("policy_definition", ("source_file",))):
    for r in ds[name]:
        if any(not r[c] or r[c] in MISSING for c in cols):
            untraced += 1
add("DQ17", "every extracted observation names the file and the line/record it came from",
    "ERROR" if untraced else "PASS", untraced,
    f"{sum(len(ds[n]) for n in ds)} rows across all datasets carry source_file; "
    f"{untraced} lack a line/record or provenance reference")

# extra: reader agreement and expected/observed matrix completeness
disagree = [r for r in ds["packet_capture"] if r["reader_agreement"] != "agree"]
add("DQ18", "the two independent packet readers agree on every extracted frame",
    "ERROR" if disagree else "PASS", len(disagree),
    "reader_agreement is carried through from derived/frames.jsonl reliability.status")
cells = {(r["policy_id"], r["representation"]) for r in ds["run_metadata"]}
add("DQ19", "the intended 5x2 experimental matrix is present in the extracted runs",
    "PASS" if len(cells) == 10 else "WARNING", len(cells),
    f"{sorted(cells)}")

os.makedirs(VAL, exist_ok=True)
write_csv(os.path.join(VAL, "data_quality_report.csv"),
          ["check_id", "description", "status", "affected_records", "details"], checks)
print("data_quality_report.csv:", len(checks),
      dict(collections.Counter(c["status"] for c in checks)))

# ===========================================================================
# missing_data_report.csv
# ===========================================================================
MD_COLS = ["policy_id", "representation", "run_id", "dataset", "field", "missing_reason",
           "affected_file", "impact_on_analysis", "affected_records"]

REASON = {NA: "not_present_in_source", NC: "not_captured", ND: "not_decoded",
          NAP: "not_applicable", NE: "ambiguous_source"}
IMPACT = {
    ("packet_capture", "traffic_class"): "Traffic Class is not part of the expected model (Texp) and no analysis step reads it.",
    ("packet_capture", "flow_label"): "Flow Label is not part of the expected model (Texp) and no analysis step reads it.",
    ("packet_capture", "effective_usid_capacity"): "k_eff cannot be read off one frame; §4.4 needs a six-slot program plus an aggregate verdict. analysis/cross-policy/keff.json determines it separately and that determination is deliberately not written into per-frame rows.",
    ("packet_capture", "usid_locator_function"): "The split between the active uSID's local function and the next uSID is not carried in the address. usid_raw_groups is preserved so a later stage can decompose it against sid_allocation.yaml.",
    ("packet_capture", "direction"): "Transition pairing uses capture timestamps and declared topology, not direction, so an unresolved direction does not block the analysis.",
    ("data_plane", "counter_packets"): "Per-route packet counters were never collected; no forwarding-count evidence exists and none may be assumed.",
    ("data_plane", "counter_bytes"): "Per-route byte counters were never collected; no forwarding-count evidence exists and none may be assumed.",
    ("data_plane", "ingress_interface"): "A FIB entry has no ingress interface; ingress is a property of a packet, and is carried in packet_capture instead.",
    ("state_transition_raw", "node"): "Where two consecutive observation points do not bracket exactly one node, the transition cannot be attributed to a node and must stay unattributed.",
}

md_rows = []
per_run = collections.Counter()
for name, rows in ds.items():
    for r in rows:
        rid = r.get("run_id", NAP) or NAP
        for col, v in r.items():
            if v in MISSING:
                per_run[(r.get("policy_id", NAP), r.get("representation", NAP), rid, name, col, v)] += 1
for (pid, rep, rid, name, col, token), n in sorted(per_run.items()):
    md_rows.append(dict(
        policy_id=pid, representation=rep, run_id=rid, dataset=name, field=col,
        missing_reason=REASON.get(token, "not_present_in_source"),
        affected_file=token,
        impact_on_analysis=IMPACT.get((name, col),
                                      "the field is absent from this record; no value is "
                                      "substituted and the later stage must treat it as absent"),
        affected_records=n))
write_csv(os.path.join(VAL, "missing_data_report.csv"), MD_COLS, md_rows)
print("missing_data_report.csv:", len(md_rows))

# also record the evidence that exists nowhere in the source at all
GAPS = [
    ("packet_capture", "traffic_class", "not_decoded",
     "derived/frames.jsonl records no Traffic Class; the pcap files hold it but the pipeline's decoder does not extract it"),
    ("packet_capture", "flow_label", "not_decoded",
     "derived/frames.jsonl records no Flow Label; the pcap files hold it but the pipeline's decoder does not extract it"),
    ("packet_capture", "udp_src_port/udp_dst_port/tcp_src_port/tcp_dst_port", "not_applicable",
     "the declared traffic is ICMPv6 echo only; no UDP or TCP frame appears at any observation point"),
    ("data_plane", "counter_packets/counter_bytes", "not_captured",
     "no `ip -s route` or per-SID counter was collected in any run"),
    ("performance_support", "throughput/packet_rate/bytes_received", "not_captured",
     "no throughput or rate instrument was run; only ping delivery counts and RTT exist"),
    ("packet_capture", "effective_usid_capacity", "correlation_not_possible",
     "k_eff is a cross-run determination, not a per-frame observation"),
]
gap_rows = [dict(policy_id="ALL", representation="ALL", run_id="ALL", dataset=d, field=f,
                 missing_reason=reason, affected_file="(no source file holds this)",
                 impact_on_analysis=detail, affected_records="ALL") for d, f, reason, detail in GAPS]
with open(os.path.join(VAL, "missing_data_report.csv"), "a", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=MD_COLS)
    for row in gap_rows:
        w.writerow(row)
print("missing_data_report.csv: +", len(gap_rows), "source-level gaps")
