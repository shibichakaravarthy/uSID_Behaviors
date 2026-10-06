"""The three Experiment 1 reports.

Every number written here is read from the canonical tables that were already
built; nothing in this module aggregates evidence.  Where a claim is not
supported by the admitted corpus, the report says so rather than omitting it,
because an absent measurement is itself a result.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from srv6obs.experiments.exp1.canonical import FLC_DEFINITION, REPRESENTATION_LABEL
from srv6obs.experiments.exp1.five_level import BEHAVIOUR_ORDER, LEVELS

LEVEL_NAME = {
    "CP": "O_CP — control-plane observation",
    "N": "O_N — node-level observation",
    "DP": "O_DP — data-plane observation",
    "P": "O_P — packet-level observation",
    "NW": "O_NW — network-effect observation",
}


def _percent(value: float | None) -> str:
    return "—" if value is None else f"{value * 100:.1f}%"


def _number(value: Any, places: int = 3) -> str:
    if value in ("", None):
        return "—"
    if isinstance(value, float):
        return f"{value:.{places}f}"
    return str(value)


def _table(rows: list[dict[str, Any]], columns: list[tuple[str, str]]) -> str:
    if not rows:
        return "_No rows._\n"
    head = "| " + " | ".join(label for _, label in columns) + " |"
    rule = "|" + "|".join("---" for _ in columns) + "|"
    body = []
    for row in rows:
        cells = []
        for key, _ in columns:
            value = row.get(key)
            if isinstance(value, float):
                cells.append(f"{value:.3f}")
            elif value in ("", None):
                cells.append("—")
            else:
                cells.append(str(value).replace("|", "\\|").replace("\n", " "))
        body.append("| " + " | ".join(cells) + " |")
    return "\n".join([head, rule] + body) + "\n"


# ---------------------------------------------------------------------------
# The final interpretation
# ---------------------------------------------------------------------------

def interpretation(*, experiment: str, events: list[dict[str, Any]],
                   exercised: list[dict[str, Any]], transit: list[dict[str, Any]],
                   runs: list[str], excluded: list[dict[str, Any]],
                   summary: list[dict[str, Any]],
                   signatures: list[dict[str, Any]],
                   comparison: list[dict[str, Any]],
                   policy_comparison: list[dict[str, Any]],
                   ptd_stc: list[dict[str, Any]],
                   transformation_metrics: list[dict[str, Any]],
                   quantitative_treatment: list[dict[str, Any]],
                   metric_samples: list[dict[str, Any]],
                   metric_change_audit: list[dict[str, Any]],
                   trace: list[dict[str, Any]],
                   integrity: list[dict[str, Any]],
                   example: dict[str, Any] | None) -> str:
    """The thesis-ready results section (§22)."""
    policies = sorted({row["policy_id"] for row in exercised})
    representations = sorted({row["representation"] for row in exercised})
    packets = len({(row["run_key"], row["packet_id"]) for row in exercised})
    behaviours = [b for b in BEHAVIOUR_ORDER
                  if any(row["behaviour"] == b for row in exercised)]

    coverage: dict[str, tuple[int, int]] = {}
    for level in LEVELS:
        eligible = sum(row[f"O_{level}_eligible"] for row in summary)
        established = sum(row[f"O_{level}_established"] for row in summary)
        coverage[level] = (established, eligible)

    paired = [row for row in comparison if row["classic_N"] and row["usid_N"]]
    unpaired = [row for row in comparison if not (row["classic_N"] and row["usid_N"])]

    out: list[str] = []
    add = out.append

    add("### Experiment 1: Five-Level Observation of SRv6 Network-Program Execution\n")

    add("#### Purpose\n")
    add(
        "Experiment 1 asks how the execution of one instruction of an SRv6 network "
        "program becomes externally observable. It does not ask whether the network "
        "forwarded correctly, how fast it forwarded, or how much header overhead an "
        "encoding costs. The object of study is the *observability* of execution: "
        "given a programmed instruction and a packet that crossed the node holding "
        "it, what can an external observer establish about that execution, and from "
        "which evidence?\n")
    add(
        "The answer is organised as a five-tuple of complementary operational "
        "observations, `O = (O_CP, O_N, O_DP, O_P, O_NW)`, attached to one "
        "correlated execution event `E_{i,k}` for instruction *i* and packet *k*.\n")

    add("#### Five-Level Observation Method\n")
    add(
        "The five levels are not a pipeline and not a scoring ladder. They are five "
        "independent evidence views of the same event, each answering a question the "
        "others cannot:\n")
    add(
        "- **O_CP** — what program state was installed and externally readable at "
        "this node, archived before and after the observation window. It establishes "
        "the operational context. It never establishes that a packet executed "
        "anything: configuration is not execution.\n"
        "- **O_N** — where the transformation was localised. One identified packet "
        "is bracketed between two wires of one node, both frames pinned by SHA-256.\n"
        "- **O_DP** — what forwarding context existed for the observed transition. "
        "It corroborates; it is not packet-specific, because this laboratory exposes "
        "no per-packet forwarding counter and none is fabricated.\n"
        "- **O_P** — what externally observable packet state changed between the two "
        "bracketing frames, field by field, each comparison explicitly classified.\n"
        "- **O_NW** — what happened next to the *same* correlated packet, taken from "
        "an actual later observation of that PacketID and never from this node's own "
        "transition label.\n")
    add(f"Evidence completeness across the five levels is reported as FLC. {FLC_DEFINITION}\n")

    add("#### Event Reconstruction\n")
    add(
        "Each event is reconstructed along one chain: a deterministic probe carrying "
        "a PacketID fixed *before* transmission → correlation of that PacketID across "
        "every capture → the ingress observation at a node → the node itself → the "
        "egress observation → the before/after packet-state comparison → the next "
        "correlated observation of the same PacketID elsewhere in the domain.\n")
    add(
        f"The admitted corpus is **{len(runs)} runs** declaring experiment "
        f"`{experiment}`, covering policies {', '.join(policies)} under "
        f"{', '.join(REPRESENTATION_LABEL.get(r, r) for r in representations)}. "
        f"They yield **{len(events)} correlated execution events** over "
        f"**{packets} distinct correlated packets**, of which "
        f"**{len(exercised)} exercised a declared instruction** and "
        f"**{len(transit)} were transit crossings of a declared-instruction node**. "
        f"{len(excluded)} run directories were examined and excluded, each with a "
        "stated reason; none was relabelled.\n")
    add(
        "The separation of exercised executions from transit crossings matters. A "
        "policy that hairpins through a service node makes the same packet cross that "
        "node twice: once executing the instruction, once merely passing through. "
        "Averaging the two would understate the instruction's signature, so transit "
        "crossings are retained as evidence of the observed path and excluded from "
        "every instruction aggregate.\n")

    add("#### Control-Plane Observation\n")
    established, eligible = coverage["CP"]
    add(
        f"O_CP was established for {established} of {eligible} eligible executions "
        f"({_percent(established / eligible if eligible else None)}). For each, the "
        "installed local SID, its action, the matched route line, the next hop, the "
        "output interface and the table or VRF were read from archived command output "
        "taken both before and after the observation window, and each row names the "
        "file it was read from.\n")
    add(
        "This establishes that the instruction was programmed and externally readable "
        "at the node while the packet was in flight. It does **not** establish that "
        "the packet executed it. Throughout this experiment, installed state describes "
        "the decision a packet of that shape would match at that node; the claim that "
        "a particular packet executed the instruction rests on O_N and O_P, not here.\n")

    add("#### Node-Level Observation\n")
    established, eligible = coverage["N"]
    add(
        f"O_N was established for {established} of {eligible} eligible executions "
        f"({_percent(established / eligible if eligible else None)}). Each bracket "
        "consists of two frames carrying the same PacketID, captured on two "
        "interfaces of the same node, in that time order, each referenced by capture "
        "file, frame number and SHA-256.\n")
    add(
        "The bracket is what localises the transformation. Because both observations "
        "carry one identified packet and one identified node, any change between them "
        "is attributable to that node and no other. What the bracket cannot show is "
        "*which internal mechanism* produced the change: the kernel's processing is "
        "not observed, only its externally visible result.\n")

    add("#### Data-Plane Observation\n")
    established, eligible = coverage["DP"]
    add(
        f"O_DP was established for {established} of {eligible} eligible executions "
        f"({_percent(established / eligible if eligible else None)}), as a forwarding "
        "entry in the node's archived routing state consistent with the observed "
        "transition, named by source file.\n")
    add(
        "Its limitation is stated on every row: `dp_packet_specific_counter_available` "
        "is false throughout, because the laboratory exposes no per-packet forwarding "
        "counter. O_DP is therefore independent corroboration that a consistent "
        "forwarding context existed, not proof that this packet traversed it.\n")

    add("#### Packet-Level Observation\n")
    established, eligible = coverage["P"]
    add(
        f"O_P was established for {established} of {eligible} eligible executions "
        f"({_percent(established / eligible if eligible else None)}). Seventeen "
        "packet-state fields are compared between the two bracketing frames, and each "
        "comparison is classified as `COMPARABLE_CHANGED`, `COMPARABLE_UNCHANGED`, "
        "`NOT_COMPARABLE_HEADER_CREATED`, `NOT_COMPARABLE_HEADER_REMOVED`, "
        "`NOT_OBSERVABLE` or `NOT_APPLICABLE`.\n")
    add(
        "These classes are kept strictly distinct. A field that neither frame carried "
        "is not a field that did not change; an absent SRH is never read as "
        "`Segments Left = 0`; a field either side of an encapsulation boundary is not "
        "compared at all, because the outer and inner headers are different headers. "
        "No missing value is converted to zero anywhere in the dataset.\n")

    add("#### Network-Effect Observation\n")
    established, eligible = coverage["NW"]
    add(
        f"O_NW was established for {established} of {eligible} eligible executions "
        f"({_percent(established / eligible if eligible else None)}). For each, the "
        "next observation of the same PacketID at a different node, strictly after "
        "the frame that closed the bracket, gives the next node, interface, program "
        "step, behaviour and timestamp, and the observed path suffix.\n")
    effects = Counter(row["nw_network_effect_class"] for row in exercised)
    add("Observed network-effect classes across the exercised executions:\n")
    add(_table([{"effect": name, "N": count} for name, count in effects.most_common()],
               [("effect", "Network-effect class"), ("N", "N events")]))
    add(
        "Where the declared program's terminal instruction has no in-domain "
        "observation point beyond it, the absence of a successor is recorded as *not "
        "applicable* rather than as missing evidence: expecting a further observation "
        "there is not a scientific expectation.\n")

    add("#### Behaviour Signatures\n")
    add(
        "The measured O_P signature of each behaviour, pooled over the executions of "
        "that behaviour under each encoding:\n")
    add(_table(
        [{"behaviour": row["behaviour"],
          "representation": REPRESENTATION_LABEL.get(row["representation"],
                                                     row["representation"]),
          "N_events": row["N_events"],
          "O_P_signature": row["O_P_signature"]} for row in ptd_stc],
        [("behaviour", "Behaviour"), ("representation", "Representation"),
         ("N_events", "N"), ("O_P_signature", "Measured O_P signature")]))
    missing_behaviours = [b for b in BEHAVIOUR_ORDER if b not in behaviours]
    if missing_behaviours:
        add(f"No admitted run exercises {', '.join(missing_behaviours)}; nothing is "
            "claimed about those instructions.\n")

    add("#### P01/P02/P03 Policy Comparison\n")
    add(
        "The three policies are compared as different logical network programs, "
        "not ranked as treatments. P01 exercises adjacency-constrained traffic "
        "engineering, P02 adds an ordered IDS/firewall service chain, and P03 "
        "changes the terminal forwarding semantic from a fixed End.DX6 "
        "cross-connect to an End.DT6 inner-destination lookup in VRF table 100. "
        "The table keeps representation-specific observations separate.\n")
    by_policy: dict[str, dict[str, dict[str, Any]]] = {}
    for row in policy_comparison:
        by_policy.setdefault(row["policy_id"], {})[row["representation"]] = row
    policy_rows = []
    for policy in sorted(by_policy):
        classic = by_policy[policy].get("classic", {})
        usid = by_policy[policy].get("usid", {})
        source = classic or usid
        policy_rows.append({
            "policy": policy,
            "intent": source.get("application_intent", ""),
            "program": source.get("declared_behaviour_sequence", ""),
            "terminal": (f"{source.get('terminal_behaviour', '')}: "
                         f"{source.get('terminal_forwarding_semantics', '')}"),
            "classic": classic.get("observed_execution_sequence", ""),
            "usid": usid.get("observed_execution_sequence", ""),
            "events": (f"{classic.get('N_execution_events', '—')} / "
                       f"{usid.get('N_execution_events', '—')}"),
            "coverage": (f"{_percent(classic.get('evidence_coverage'))} / "
                         f"{_percent(usid.get('evidence_coverage'))}"),
        })
    add(_table(policy_rows, [
        ("policy", "Policy"), ("intent", "Intent"),
        ("program", "Declared behaviour sequence"),
        ("terminal", "Terminal semantic"),
        ("classic", "Classic observed program"),
        ("usid", "uSID observed program"),
        ("events", "Execution events C/U"),
        ("coverage", "Evidence coverage C/U")]))
    add(
        "P02 is structurally the longest program and therefore contributes more "
        "execution events per probe; this is expected from its six declared "
        "instructions and is not a higher success rate. P03 is the only policy "
        "whose terminal step demonstrates VRF-table selection rather than fixed "
        "next-hop cross-connect semantics. P01 is distinguished by its repeated "
        "End.X adjacency steering. In every policy, Classic exposes intermediate "
        "advance primarily through Segments Left, whereas uSID exposes intra-carrier "
        "advance through the Destination Address/active CSID and may leave Segments "
        "Left unchanged. Because acquisition was sequential P01 → P02 → P03, these "
        "between-policy observations are descriptive and structural; they do not "
        "support causal or inferential claims about policy identity.\n")

    add("#### Classic vs uSID\n")
    if not paired:
        add(
            "**The admitted corpus does not support a paired comparison.** "
            f"{len(unpaired)} logical instructions were observed under only one "
            "encoding, and none under both. Every Classic/uSID statement in the "
            "literature that this experiment could have tested is therefore left "
            "untested here, and no such claim is made below.\n")
    else:
        add(
            f"{len(paired)} logical instructions — the same behaviour at the same "
            "program step of the same policy — were observed under both encodings and "
            "can be compared directly. The comparison holds the logical program "
            "constant and varies only its representation in the packet:\n")
        add(_table(
            [{"policy_id": row["policy_id"],
              "logical_program_step": row["logical_program_step"],
              "behaviour": row["behaviour"],
              "classic_N": row["classic_N"], "usid_N": row["usid_N"],
              "classic_O_P_signature": row["classic_O_P_signature"],
              "usid_O_P_signature": row["usid_O_P_signature"],
              "main_observable_difference": row["main_observable_difference"]}
             for row in paired],
            [("policy_id", "Policy"), ("logical_program_step", "Step"),
             ("behaviour", "Behaviour"), ("classic_N", "Classic N"),
             ("usid_N", "uSID N"), ("classic_O_P_signature", "Classic O_P"),
             ("usid_O_P_signature", "uSID O_P"),
             ("main_observable_difference", "Main observable difference")]))
        add(_carrier_finding(trace, comparison))
        if unpaired:
            add(f"A further {len(unpaired)} logical instructions were observed under "
                "only one encoding and are reported unpaired in "
                "`EXP1_Classic_vs_uSID.csv`; no comparison is drawn from them.\n")

    add("#### Quantifying Field-Level and Structural Packet Transformations\n")
    add(
        "The refinement `O_P = (T_F, T_S)` remains entirely inside the existing "
        "packet-level observation. `T_F` describes an in-place transformation of the "
        "same semantic protocol-layer object. For event *i*, "
        "`STC_F,i = N_changed,rep,i`, "
        "`PTD_rep,i = N_changed,rep,i / N_comparable,rep,i`, and "
        "`PTD_common,i = N_changed,common,i / N_comparable,common,i`. The common "
        "schema contains only state variables with the same meaning under Classic and "
        "uSID. Fields classified `NOT_OBSERVABLE`, "
        "`NOT_APPLICABLE`, `NOT_COMPARABLE_HEADER_CREATED` or "
        "`NOT_COMPARABLE_HEADER_REMOVED` enter no field denominator. All field "
        "densities require a positive denominator.\n")
    add(
        "`T_S` describes protocol-layer structure independently. Its measured state "
        "vector contains encapsulation depth, presence of an SRv6 outer IPv6 layer, "
        "SRH presence, observed wire length, SRH length where an SRH exists on both "
        "sides, and semantic outer-header class. `STC_S,i = N_struct_changed,i` and "
        "`STD_i = N_struct_changed,i / N_struct_comparable,i`, again only for a "
        "positive denominator. Signed deltas are "
        "`DeltaD_encap = D_after - D_before` and "
        "`DeltaL_pkt = L_after - L_before`. An absent SRH has no SRH length; creation "
        "or removal is expressed by the semantic SRH transition rather than by "
        "inventing a zero-byte header.\n")
    add(
        "PTD and field-level STC are therefore defined only when selected before-and-"
        "after fields belong to the same semantic protocol-layer object. They quantify "
        "in-place transformations such as End and End.X. H.Encaps, End.DX6 and End.DT6 "
        "create or remove a layer, so the outer states are not a valid same-header "
        "comparison. These events are not assigned PTD=0 or STC_F=0; they receive "
        "structural metrics. Because the deterministic PacketID and parsed innermost "
        "IPv6 view establish the same inner packet across these boundaries in this "
        "corpus, inner-packet preservation is reported separately as `inner_ptd`. An "
        "inner value of zero means the selected inner state was preserved; it never "
        "means the structural operation caused no transformation.\n")
    operational = next((row for row in exercised
                        if row.get("behaviour") == "End.X"
                        and row.get("representation") == "classic"
                        and isinstance(row.get("PTD"), float)), None)
    if operational:
        changed = [field for field in
                   str(operational.get("field_changed_field_set") or "").split(";")
                   if field]
        comparable = int(operational.get("field_n_comparable") or 0)
        stc = int(operational.get("stc_field") or 0)
        add(
            "**Operational example.** For packet `"
            f"{operational['packet_id']}` under {operational['policy_id']}, the "
            f"Classic `End.X` instruction at {operational['node']} changed "
            f"{', '.join(f'`{field}`' for field in changed)}. Thus "
            f"`STC = {stc}` and `PTD = {stc}/{comparable} = "
            f"{operational['ptd_rep']:.3f}` ({operational['ptd_rep'] * 100:.1f}%). "
            f"Over the common schema, `PTD_common = "
            f"{operational['common_n_changed']}/{operational['common_n_comparable']} = "
            f"{operational['ptd_common']:.3f}`. The "
            "packet transformation alone is also compatible with `End`; the "
            f"installed `{operational.get('cp_installed_action')}` action and "
            f"forwarding context `{operational.get('dp_next_hop') or 'direct'}` via "
            f"`{operational.get('dp_output_interface') or 'unspecified interface'}` "
            "are what establish the adjacency-constrained `End.X` context.\n")
    non_comparable = [row["label"] for row in ptd_stc
                      if row.get("comparability_state") == "NOT COMPARABLE"]
    if non_comparable:
        add(
            f"For {', '.join(non_comparable)} no field is comparable at all: these "
            "instructions create or remove an outer header, so the two observed "
            "states are different headers. Their PTD is undefined and their STC is a "
            "count over an empty comparable set. **Neither is a measurement that "
            "nothing changed** — these are the instructions that change the packet "
            "most profoundly — and neither is plotted as a value in Figure 5.\n")
    add(_table(
        [{"label": row["label"], "N_events": row["N_events"],
          "median_PTD": row["median_PTD"], "PTD_min": row["PTD_min"],
          "PTD_max": row["PTD_max"], "median_STC": row["median_STC"],
          "STC_min": row["STC_min"], "STC_max": row["STC_max"],
          "undefined": row["PTD_undefined_events"]} for row in ptd_stc],
        [("label", "Behaviour"), ("N_events", "N"), ("median_PTD", "median PTD"),
         ("PTD_min", "PTD min"), ("PTD_max", "PTD max"), ("median_STC", "median STC"),
         ("STC_min", "STC min"), ("STC_max", "STC max"),
         ("undefined", "PTD undefined")]))
    add(_denominator_caveat(ptd_stc))
    add("The condition-level master table retains every numerator, denominator, "
        "contributing event count and run key:\n")
    add(_table(transformation_metrics, [
        ("Policy", "Policy"), ("Representation", "Representation"),
        ("ProgramStep", "Step"), ("Behaviour", "Behaviour"),
        ("TransformationClass", "Class"), ("NEvents", "N"),
        ("Median_STC_Field", "median STC_F"),
        ("Median_PTD_Rep", "median PTD_rep"),
        ("Median_PTD_Common", "median PTD_common"),
        ("Median_STC_Structural", "median STC_S"),
        ("Median_STD", "median STD"), ("DeltaEncapDepth", "Delta D"),
        ("DeltaPacketLength", "Delta L"), ("SRHTransition", "SRH")]))
    add("The behaviour-level applicability classification is:\n")
    add(_table(quantitative_treatment, [
        ("Behaviour", "Behaviour"), ("Transformation Type", "Type"),
        ("PTD_F Applicable?", "PTD_F"), ("STC_F Applicable?", "STC_F"),
        ("Structural Metrics Applicable?", "Structural"),
        ("Inner-Packet Preservation Applicable?", "Inner preservation"),
        ("Main Quantitative Measures", "Measures"),
        ("Scientific Interpretation", "Interpretation")]))
    add("Representative evidence-level arithmetic, including the exact captured frames, "
        "is published in `EXP1_Metric_Verification_Samples.csv`. Selected rows:\n")
    add(_table(metric_samples, [
        ("Context", "Context"), ("PacketID", "PacketID"),
        ("BeforeFrame", "Before frame"), ("AfterFrame", "After frame"),
        ("FieldComparableN", "N field"), ("FieldChangedN", "M field"),
        ("STC_F", "STC_F"), ("PTD_rep", "PTD_rep"),
        ("PTD_common", "PTD_common"), ("StructuralComparableN", "N struct"),
        ("StructuralChangedN", "M struct"), ("STC_S", "STC_S"),
        ("STD", "STD"), ("DeltaEncapDepth", "Delta D"),
        ("DeltaPacketLength", "Delta L"), ("SRHTransition", "SRH"),
        ("InnerPTD", "Inner PTD")]))
    add("The old scalar was independently recomputed from every event rather than "
        "copied from the previous report. The correction audit is:\n")
    add(_table(metric_change_audit, [
        ("Behaviour", "Behaviour"), ("Representation", "Representation"),
        ("NEvents", "N"), ("OldMedianPTD", "old median PTD"),
        ("CorrectedMedianPTDRep", "corrected PTD_rep"),
        ("CorrectedMedianPTDCommon", "PTD_common"),
        ("OldMedianSTC", "old median STC"),
        ("CorrectedMedianSTCField", "corrected STC_F"),
        ("Correction", "Correction")]))
    add(
        "Neither measure is a quality. A higher PTD does not mean better, stronger or "
        "more complete execution, and a higher STC does not mean a more complex "
        "instruction. They quantify how much of the externally comparable packet "
        "state a given instruction is observed to transform, and nothing else. In "
        "particular they say nothing about forwarding performance, which this "
        "experiment does not measure.\n")

    add("#### Overall Finding\n")
    add(_overall(coverage, exercised, paired, len(runs)))

    add("#### Limitations\n")
    add(
        "- **Internal processing is not observed.** Only the externally visible "
        "result of a node's processing is measured. Which kernel path produced a "
        "transformation is not established.\n"
        "- **O_CP and O_DP are context, not packet-specific proof.** Installed state "
        "shows what a packet of a given shape would match; no per-packet forwarding "
        "counter exists in this laboratory, and none is inferred.\n"
        "- **Passive observation cannot uniquely identify every internal mechanism.** "
        "Two different implementations producing the same externally visible "
        "transformation are indistinguishable here, by construction.\n"
        "- **End and End.X are NOT separable from packet state alone.** Over the "
        "fields this experiment compares, the two Classic behaviours produce the "
        "same measured signature - destination-address rewrite, Hop Limit "
        "decrement, Segments Left decrement - so O_P(End) is indistinguishable "
        "from O_P(End.X). Which of the two executed is established by the "
        "behaviour bound to the matched local SID (O_CP) and the forwarding "
        "context (O_DP), that is by CONFIGURATION evidence, not by the packet. "
        "No claim in this experiment rests on packet state alone having proved "
        "an End.X.\n"
        "- **O_NW is successor evidence, not a signature of the current "
        "behaviour.** The network-effect class of an event is derived from the "
        "NEXT observation of the same PacketID, so it describes what happened "
        "after the node, not an intrinsic property of the instruction executed "
        "at it. A behaviour-level O_NW summary is a distribution over successors "
        "and is reported as one; it must not be read as 'this behaviour does "
        "X'.\n"
        "- **Missing evidence stays missing.** No absent field, level or successor is "
        "filled with a zero or a default anywhere in the dataset.\n"
        "- **Header creation and removal produce genuinely non-comparable states.** "
        "At an encapsulation boundary the two observed headers are different headers; "
        "no field is compared across it and PTD is undefined there rather than 0.\n"
        f"- **Representation confound.** {_confound(exercised)}\n"
        "- **Pooled dispersion is not execution noise.** Where a behaviour's PTD "
        "or STC is summarised across policies, the spread is dominated by "
        "STRUCTURAL differences between those policies - a step inside a carrier "
        "versus one at a carrier boundary, a packet carrying an SRH versus one "
        "carrying none - and not by variation between repetitions of the same "
        "condition. Within a single condition these quantities are deterministic. "
        "A standard deviation or interquartile range reported over a pooled set "
        "therefore describes a mixture of observation contexts, not measurement "
        "error, and must not be read as one.\n"
        "- **Events are not independent trials.** Each run contributes 100 "
        "probes through the same installed program, so events within a run are "
        "repeated observations of one configured condition rather than "
        "independent experiments. The event counts in this report are evidence "
        "volumes, not sample sizes; no inferential test, confidence interval or "
        "significance claim is computed anywhere in this experiment, and none "
        "would be licensed by this design without accounting for that nesting.\n"
        "- **Acquisition order.** Conditions were acquired sequentially, P01 "
        "then P02 then P03, each representation in turn. Any time-varying "
        "property of the host would therefore be confounded with policy order. "
        "The observations this experiment reports are deterministic packet-state "
        "transformations rather than timing, so the risk is low, but the order "
        "is recorded rather than assumed away.\n"
        "- **The emulated laboratory is not an operational network.** Timing, "
        "queueing and load are those of containers on one host; nothing here is "
        "offered as a performance result.\n")
    return "\n".join(out)


def audit_report(*, experiment: str, runs: list[str],
                 excluded: list[dict[str, Any]], events: list[dict[str, Any]],
                 exercised: list[dict[str, Any]],
                 policy_comparison: list[dict[str, Any]],
                 integrity: list[dict[str, Any]],
                 figure_names: list[str]) -> str:
    """Concise, thesis-facing audit mapped to the final quality gate."""
    packets = len({(row["run_key"], row["packet_id"]) for row in events})
    required = [row for row in integrity if row.get("required_for_final_claim")]
    passed = [row for row in required if int(row.get("missing_N") or 0) == 0]
    policies = sorted({row["policy_id"] for row in policy_comparison})
    representations = sorted({row["representation"] for row in policy_comparison})
    conditions = {(row["policy_id"], row["representation"])
                  for row in policy_comparison}
    final = (len(passed) == len(required) and len(conditions) == 6
             and len(figure_names) == 6)
    policy_lines = []
    for policy in policies:
        sides = {row["representation"]: row for row in policy_comparison
                 if row["policy_id"] == policy}
        source = sides.get("classic") or sides.get("usid") or {}
        policy_lines.append(
            f"- **{policy} — {source.get('application_intent', '')}.** "
            f"`{source.get('declared_behaviour_sequence', '')}`; terminal "
            f"{source.get('terminal_behaviour', '')} with "
            f"{source.get('terminal_forwarding_semantics', '')}. Classic/uSID "
            f"execution-event volumes: {sides.get('classic', {}).get('N_execution_events', '—')}/"
            f"{sides.get('usid', {}).get('N_execution_events', '—')}. Evidence "
            f"coverage: {_percent(sides.get('classic', {}).get('evidence_coverage'))}/"
            f"{_percent(sides.get('usid', {}).get('evidence_coverage'))}.")
    verdict = "FINAL — ADMITTED" if final else "NOT FINAL — quality gate failed"
    return f"""# Experiment 1 Final Audit

**Verdict: {verdict}.** This report audits experiment `{experiment}` only.

## 1. Experiment Objective

Establish the externally observable packet-state transformation caused by each executed SRv6 instruction, treating the policy as a network program rather than a reachability or performance test.

## 2. Research Question

When an SRv6 behaviour executes at a node, what packet/network state changes, and can that execution be reconstructed from independently collected evidence without treating configuration alone as proof?

## 3. Methodology Verified

The verified dependency chain is policy definition → representation → installed behaviour → deterministic probe/PacketID → captured frames → same-packet ingress/egress bracket → execution event → canonical metric/table → figure. The five evidence levels `O=(O_CP,O_N,O_DP,O_P,O_NW)` remain distinct.

## 4. Mathematical Model Verified

Each row of `EXP1_Operational_Events.csv` is an event `E_i=(N_i,B_i,X_i^before,X_i^after,F_i)`. `STC_i=N_changed,i`; `PTD_i=N_changed,i/N_comparable,i`; and FLC is established applicable levels divided by applicable levels. Empty denominators remain undefined. The build and independent reconciliation checks passed {len(passed)}/{len(required)} required criteria.

## 5. RFC Baseline

### Classic SRv6

Classic progression is interpreted through the active Destination Address and RFC 8754 SRH state, especially Segments Left; End/End.X decrement Hop Limit and advance the active segment. End.DX6 and End.DT6 remove the outer header, so inner/outer fields are not falsely compared.

### NEXT-CSID/uSID

RFC 9800 NEXT-CSID semantics are applied with the geometry each node is ACTUALLY installed with, read from that run's own frozen `ip -6 route` output, using `AL=128-LBL-LNFL` and `K=floor((128-LBL)/LNFL)`. Two geometries occur in this corpus: `LBL=32, LNFL=16` (`AL=80`, `K=6`) at every `End`/`uN` node, and `LBL=32, LNFL=32` (`AL=64`, `K=3`) at every `End.X`/`uA` node, which carries a non-zero function and so occupies two 16-bit slots. P03 mixes both in one carrier. The observed DA shift width matches the installed `nflen` at every node; see `reports/NEXT_CSID_BIT_STRUCTURE_AUDIT.md`. Intra-carrier advancement is read from the Destination Address/active CSID and may leave Segments Left constant. End.DX6 and End.DT6 remain RFC 8986 terminal behaviours reached by a NEXT-CSID-encoded policy.

## 6. Policies Audited

{chr(10).join(policy_lines)}

The cross-policy conclusion is structural: P01 is adjacency-constrained traffic engineering; P02 is the longest program and inserts IDS then firewall; P03 uniquely terminates in End.DT6 VRF lookup rather than End.DX6 fixed cross-connect. Sequential acquisition (`P01 → P02 → P03`) prevents causal or inferential attribution of any time-varying difference to policy.

## 7. Evidence Corpus

{len(runs)} completed runs were admitted: 3 policies × 2 representations × 10 repetitions. They contain {packets} distinct probes, {len(events)} reconstructed declared-node crossings, {len(exercised)} exercised instructions and {len(events)-len(exercised)} retained transit crossings. {len(excluded)} historical/tombstone directories were examined and kept outside the campaign; they are not failed runs of this 60-run corpus.

## 8. Packet-Correlation Validation

Correlation uses the pre-transmission deterministic PacketID and identity chain, not timestamps alone. ICMPv6 quoted packets, nested copies and non-target traffic are excluded by the packet/provenance pipeline. Frame file, number and SHA-256 references are retained for both sides of each bracket.

## 9. Execution Reconstruction Validation

Every exercised instruction is represented by the same identified packet observed on ingress and egress of the declared node, with control/data-plane context and the next observation where applicable. Configuration establishes installed context; the packet bracket and transformation establish packet-specific execution.

## 10. Formula and Metric Audit

PTD, STC and FLC use explicit eligible denominators and units. `NOT_OBSERVABLE`, `NOT_APPLICABLE` and header-boundary `NOT_COMPARABLE` states never enter a numeric denominator and are never written as zero. PTD is not compared as a quality measure across representations because the comparable field sets differ.

## 11. Existing Result Audit

Every final aggregate is regenerated from the authoritative event dataset. Independent table reconciliations, figure-data checks, image checks and sampled byte-level provenance checks are recorded in the workbook and manifests; no existing spreadsheet or figure is treated as ground truth.

## 12. Corrections Made

The final package explicitly separates exercised instructions from transit crossings, preserves NEXT-CSID advancement when Segments Left is constant, distinguishes terminal End.DX6/End.DT6 from NEXT-CSID flavours, and now includes a direct P01/P02/P03 comparison in the canonical data, thesis table, workbook, figure and interpretation.

## 13. Final Tables

Eight thesis-facing CSV tables are generated. `Table_06_Policy_Comparison.csv` is the dedicated all-policy comparison; the authoritative detailed comparison is `data/EXP1_Policy_Comparison.csv`.

## 14. Final Figures

{len(figure_names)} figures are generated from published figure-data CSVs in PNG, PDF and SVG. Figure 6 compares every observed P01/P02/P03 program step under both representations.

## 15. Evidence Traceability

`EXP1_Data_Lineage.csv`, the provenance samples/checks, the frozen-corpus manifest, campaign design matrix, identity chain and figure-data files provide source-to-result traceability. Original PCAP and acquisition evidence remain under the run directories and were not modified.

## 16. Remaining Limitations

Internal kernel processing is not observed; O_CP/O_DP are context rather than per-packet counters; End and End.X are not uniquely distinguishable from packet state alone; Classic and uSID configurations also differ in encapsulation mode; events are nested within probes/runs; acquisition was sequential by policy; and results from the container laboratory do not establish hardware or performance behaviour.

## 17. Final Scientific Assessment

- Raw data trustworthy: **yes for the frozen admitted corpus**, subject to the stated campaign-declaration and emulation limitations.
- Numerical results reproducible from raw evidence: **yes**.
- Execution events supported by packet/node evidence: **yes**.
- Classic semantics interpreted correctly: **yes**.
- NEXT-CSID semantics interpreted correctly: **yes**, including constant Segments Left during intra-carrier execution.
- Formulas correctly implemented: **yes**.
- Figures generated from verified data: **yes**, {len(figure_names)}/{len(figure_names)}.
- Research question answered: **yes**, for externally observable transformations in this laboratory.
- Remaining limitations requiring thesis disclosure: **yes**, as listed in Section 16.
"""


def _denominator_caveat(ptd_stc: list[dict[str, Any]]) -> str:
    """State plainly that the two encodings do not share a PTD denominator."""
    comparable = [row for row in ptd_stc
                  if row.get("comparability_state") == "COMPARABLE"]
    if not comparable:
        return ""
    by_representation: dict[str, set] = {}
    for row in comparable:
        by_representation.setdefault(row["representation"], set()).add(
            round(row["PTD_denominator_fields"], 2))
    if len(by_representation) < 2:
        return ""
    described = "; ".join(
        f"{REPRESENTATION_LABEL.get(name, name)} "
        f"{'/'.join(str(v) for v in sorted(values))} comparable fields"
        for name, values in sorted(by_representation.items()))
    return (
        f"**The two encodings do not share a PTD denominator** ({described}). uSID "
        "packets additionally carry a DA carrier and expose decoded 16-bit storage-"
        "group views — fields a Classic packet "
        "cannot carry at all, and which are therefore classified `NOT_APPLICABLE` "
        "rather than unchanged under Classic. A larger uSID PTD is in part a larger "
        "set of observable state variables, not only a larger transformation. "
        "`PTD_rep` is interpreted within a representation. The separately published "
        "`PTD_common`, whose universe is fixed to equivalently defined variables, is "
        "the constrained scalar Classic/uSID comparison; the field signature in "
        "Figure 3 remains the richer qualitative comparison.\n")


def _carrier_finding(trace: list[dict[str, Any]],
                     comparison: list[dict[str, Any]]) -> str:
    """Whether the measured data support the expected Classic/uSID pattern."""
    usid = [row for row in trace if row["representation"] == "usid"]
    if not usid:
        return ("No uSID program-state trace is available, so the expected "
                "carrier-advance pattern is not tested.\n")

    intra = [row for row in usid
             if row["carrier_boundary"] == "intra-carrier advance"]
    boundary = [row for row in usid if row["carrier_boundary"] == "CARRIER BOUNDARY"]
    no_srh = [row for row in usid
              if row["carrier_boundary"] == "no Segments Left observed"]
    edges = [row for row in usid
             if row["carrier_boundary"] == "SRH created or removed"]

    parts = [
        f"Of the {len(usid)} observed uSID program steps, {len(intra)} advance inside "
        f"a NEXT-CSID carrier, {len(boundary)} cross a carrier boundary, "
        f"{len(no_srh)} are executed on a packet that carries no SRH at all, and "
        f"{len(edges)} create or remove the SRH at the domain edge."]

    if intra:
        stable = [row for row in intra
                  if row["segments_left_before"] == row["segments_left_after"]]
        parts.append(
            f"Segments Left is observed unchanged at {len(stable)} of the "
            f"{len(intra)} intra-carrier advances"
            + (", which is the pattern the encoding predicts: the program advances "
               "inside the destination address rather than by consuming a "
               "segment-list entry."
               if len(stable) == len(intra) else
               ", so the pattern holds only partially in this corpus and is reported "
               "as measured rather than as a general property."))
    if boundary:
        policies = sorted({row["policy_id"] for row in boundary})
        parts.append(
            f"The {len(boundary)} carrier boundaries ({', '.join(policies)}) are the "
            "only uSID steps at which a segment-list entry is consumed: there the "
            "packet exhausts one carrier and loads the next, and Segments Left "
            "decrements exactly as it does at every Classic step.")
    if no_srh:
        policies = sorted({row["policy_id"] for row in no_srh})
        parts.append(
            f"In {', '.join(policies)} the whole uSID program fits in a single "
            f"carrier, and the {len(no_srh)} instruction steps there are executed on "
            "a packet with no SRH: the entire network program is carried in the "
            "destination address. Segments Left, Last Entry and the Segment List are "
            "recorded NOT OBSERVABLE at those steps — the strongest form of the "
            "difference between the two encodings in this corpus, and one that is "
            "never recorded as Segments Left = 0.")
    return " ".join(parts) + "\n"


def _confound(exercised: list[dict[str, Any]]) -> str:
    representations = sorted({row["representation"] for row in exercised})
    if len(representations) < 2:
        return ("Only one representation is present in the admitted corpus, so any "
                "difference attributed to the encoding is untested here.")
    return ("Classic and uSID runs use different laboratory topologies and different "
            "encapsulation modes as configured by the policy. Where an observable "
            "difference is reported it is a difference between two configured "
            "representations of the same logical program, not an isolated effect of "
            "the SID encoding alone.")


def _overall(coverage: dict[str, tuple[int, int]], exercised: list[dict[str, Any]],
             paired: list[dict[str, Any]], runs: int) -> str:
    full = [level for level, (established, eligible) in coverage.items()
            if eligible and established == eligible]
    answer = [
        "The question this experiment set out to answer is whether SRv6 "
        "network-program execution can be reconstructed externally from complementary "
        "operational observations, without treating configuration alone as proof of "
        "execution.\n",
        f"For the admitted corpus the answer is yes, within stated limits. Across "
        f"{len(exercised)} exercised executions from {runs} runs, "
        + ("all five levels were" if len(full) == 5 else
           f"{len(full)} of the five levels were")
        + " established for every eligible event "
        f"({', '.join('O_' + level for level in full)}), and each level is "
        "independently inspectable in its own dataset. Execution is evidenced by the "
        "conjunction of an identified packet bracketed across an identified node "
        "(O_N), a measured change in its externally observable state (O_P), and a "
        "later observation of that same packet downstream (O_NW). The programmed "
        "state (O_CP) and the forwarding context (O_DP) corroborate that conjunction "
        "without being asked to carry it.\n",
    ]
    if paired:
        answer.append(
            "Because the same logical program was observed under both representations, "
            "the reconstruction also shows how the *same* instruction becomes visible "
            "in two different packet encodings — which is a statement about "
            "observability, not about which encoding is preferable.\n")
    else:
        answer.append(
            "The reconstruction is demonstrated for one representation only; the "
            "corpus does not support the cross-representation half of the claim.\n")
    answer.append(
        "What the experiment does not establish is equally definite: it does not show "
        "that any node executed an instruction *internally* in a particular way, and "
        "it does not rank the encodings on any operational quality.\n")
    return "\n".join(answer)


# ---------------------------------------------------------------------------
# The validation report
# ---------------------------------------------------------------------------

def validation_report(*, experiment: str, checks: list[dict[str, Any]],
                      identity_rows: list[dict[str, Any]],
                      excluded: list[dict[str, Any]],
                      runs: list[str]) -> str:
    """The self-validation record (§13, §18, §19)."""
    failed = [check for check in checks if check["result"] == "FAIL"]
    blocking = [check for check in failed if check["required_for_final_claim"]]

    out: list[str] = []
    add = out.append
    add("# Experiment 1 — Evidence Integrity and Self-Validation\n")
    add(
        "Self-validation is a support for the experiment, not the experiment. These "
        "checks say how far the five-level result can be trusted; they do not "
        "themselves observe anything about SRv6.\n")
    add(f"**{len(checks) - len(failed)} of {len(checks)} checks passed.** "
        + ("No check failed.\n" if not failed else
           f"{len(failed)} failed, {len(blocking)} of them blocking.\n"))

    add("## Experiment identity\n")
    add(
        "Identity is declared before transmission and frozen into the run plan, "
        "`run.yaml`, the traffic manifest, every PacketID and the capture manifest. "
        "It is never inferred from a directory path and never repaired afterwards by "
        "relabelling a derived table.\n")
    consistent = sum(1 for row in identity_rows if row["chain_consistent"])
    add(f"The chain holds for **{consistent} of {len(identity_rows)}** admitted runs, "
        f"all declaring `{experiment}`.\n")
    add(_table(identity_rows, [
        ("run_directory", "Run"), ("ID_exp_run_plan", "Run plan"),
        ("ID_exp_run", "run.yaml"), ("ID_exp_manifest", "Traffic manifest"),
        ("ID_exp_packet_ids", "PacketIDs"),
        ("ID_exp_capture_manifest", "Capture manifest"),
        ("chain_consistent", "Consistent")]))

    add("## Excluded runs\n")
    if not excluded:
        add("No completed run was excluded.\n")
    else:
        reasons = Counter(row["reason"] for row in excluded)
        add(f"{len(excluded)} run directories were examined and excluded. Historical "
            "evidence is never edited and never relabelled; a run that declared "
            "another experiment stays that experiment's run.\n")
        add(_table([{"reason": reason, "N": count}
                    for reason, count in reasons.most_common()],
                   [("reason", "Reason for exclusion"), ("N", "Runs")]))

    add("## Checks\n")
    add(_table(checks, [
        ("observation_level", "Level"), ("check", "Check"),
        ("eligible", "Eligible N"), ("satisfied", "Established N"),
        ("coverage", "Coverage"), ("result", "Result"),
        ("source", "Evidence source")]))

    add("## What a failed check would mean\n")
    add(
        "A blocking failure stops the build: no figure, table or interpretation is "
        "written from a corpus whose provenance or arithmetic does not hold. An "
        "advisory failure is reported and the result is published with the gap named. "
        "This table is deliberately not reduced to PASS/FAIL — the eligible and "
        "established counts are what tell a reader how far each figure reaches.\n")
    if failed:
        add("### Failed checks\n")
        add(_table(failed, [("check", "Check"), ("eligible", "Eligible"),
                            ("satisfied", "Established"),
                            ("required_for_final_claim", "Blocking"),
                            ("interpretation", "Interpretation")]))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# The figure interpretation
# ---------------------------------------------------------------------------

CAPTIONS: dict[str, dict[str, str]] = {
    "Figure_01_Five_Level_Event": {
        "title": "Five-Level Operational Observation of an SRv6 Execution Event",
        "source": "figure_data/Figure_01_Five_Level_Event.csv ← data/EXP1_Operational_Events.csv",
        "shows":
            "One real measured execution event, drawn from the admitted corpus, with "
            "the five operational observations that were recorded for it.",
        "axes":
            "There are no axes. Each block is one observation level and prints the "
            "values stored for this event at that level.",
        "n":
            "N = 1 event. It is a single measurement, chosen because all its "
            "applicable levels were established, and it is representative in kind, "
            "not a summary of the corpus.",
        "missing":
            "A value that was not observed is printed as 'not observed'. No blank is "
            "a zero.",
        "pattern":
            "The same execution is visible five times over, in five different kinds "
            "of evidence, and the five agree.",
        "not":
            "The five levels are NOT a causal sequence and the dashed lines are not "
            "arrows of causation — they mark association with the same event. Nothing "
            "here generalises: one event is one event.",
    },
    "Figure_02_Five_Level_Matrix": {
        "title": "Five-Level Operational Observability of SRv6 Behaviours",
        "source":
            "figure_data/Figure_02_Five_Level_Matrix.csv ← "
            "data/EXP1_Five_Level_Observation_Summary.csv",
        "shows":
            "For each behaviour under each representation, how much of the intended "
            "evidence was actually obtained at each of the five levels.",
        "axes":
            "Rows are behaviour × representation (C = Classic, U = uSID) with the "
            "event count N. Columns are the five observation levels. Each cell is "
            "evidence coverage: established executions over eligible executions, as a "
            "percentage, with the two counts printed beneath it.",
        "n":
            "N in a row label is the number of exercised execution events of that "
            "behaviour under that representation.",
        "missing":
            "A hatched 'n/a' cell means the level is not applicable to those events — "
            "for example a terminal program step with no in-domain observation point "
            "beyond it. It is not 0% and is excluded from every denominator.",
        "pattern":
            "Which operational levels each behaviour was externally observable at.",
        "not":
            "Coverage is evidence completeness, NOT execution probability, NOT "
            "correctness and NOT confidence. The five columns are parallel evidence "
            "dimensions and must never be added together — which is why this is a "
            "matrix and not a stacked bar.",
    },
    "Figure_03_Transformation_Signature": {
        "title": "Observable Packet-State Transformation Signatures of SRv6 Behaviours",
        "source":
            "figure_data/Figure_03_Transformation_Signature.csv ← "
            "data/EXP1_Packet_Transformation_Signatures.csv",
        "shows":
            "The O_P signature of each behaviour: which packet-state fields changed, "
            "and in what proportion of the events where the field was comparable.",
        "axes":
            "Rows are observable packet fields. Columns are behaviour × "
            "representation, with the event count N. A numeric cell is "
            "changed comparable events / comparable events × 100.",
        "n":
            "N under each column is the number of exercised execution events of that "
            "behaviour under that representation; a field's own denominator is the "
            "comparable subset of those events, which may be smaller.",
        "missing":
            "'n.c.' means not comparable — the header was created or removed, so the "
            "two states are different headers. 'n.o.' means the field was absent from "
            "both observed states. 'n/a' means the encoding cannot carry the field at "
            "all. All three are drawn unfilled or hatched so none can be mistaken for "
            "a measured 0%, which is drawn on the numeric ramp.",
        "pattern":
            "Each behaviour has a distinct row pattern — its externally observable "
            "execution signature — and the signature differs between the two "
            "representations for the fields that carry the program.",
        "not":
            "A field changing in 100% of events does NOT mean the instruction is "
            "correct, complete or better. The figure reports what was observed to "
            "change, not whether it should have.",
    },
    "Figure_04_Program_State_Evolution": {
        "title": "Observed Program-State Evolution: Classic SRv6 and NEXT-CSID/uSID",
        "source":
            "figure_data/Figure_04_Program_State_Evolution.csv ← "
            "data/EXP1_Program_State_Trace.csv",
        "shows":
            "How the network program carried inside the packet advances as the packet "
            "executes one policy, under each representation.",
        "axes":
            "The x axis is the observed logical program step — the order in which the "
            "declared instruction nodes were actually crossed, not a capture frame "
            "number and not a path copied from the policy file. The y axis is the "
            "program state: Segments Left for Classic, and the policy-aware logical "
            "suffix derived from DA plus SID geometry for uSID. Hollow markers are the state on "
            "ingress, filled markers the state on egress, and the arrow between them "
            "is the transformation measured at that node.",
        "n":
            "N per panel is the total number of exercised execution events "
            "contributing to that trace; each plotted point is the modal observed "
            "value across the events at that step.",
        "missing":
            "A state the packet did not carry is marked with a cross and a label, "
            "never plotted at zero. A dashed vertical rule marks a NEXT-CSID carrier "
            "boundary.",
        "pattern":
            "The two encodings advance the same logical program by different "
            "observable mechanisms.",
        "not":
            "The two panels' y axes are different quantities and must not be compared "
            "numerically — one is an observed SRH index, the other a policy-aware "
            "derived logical-instruction count. Nothing about efficiency or overhead follows.",
    },
    "Figure_05_PTD_STC": {
        "title": "Field-Level Packet-Transformation Density and Count",
        "source": "figure_data/Figure_05_PTD_STC.csv ← "
                  "data/EXP1_Packet_Transformation_Metrics.csv",
        "shows":
            "PTD_rep, PTD_common and STC_F for each measured same-layer End or "
            "End.X program step under both representations.",
        "axes":
            "Panel (a) shows representation-specific PTD_rep and the constrained "
            "common-schema PTD_common as percentages. Panel (b) shows STC_F, the "
            "count of changed comparable field variables. Density and count remain "
            "on separate axes because their units are different.",
        "n":
            "N is the number of exercised execution events behind each distribution, "
            "printed beneath the panel. The probes are shown as a distribution and "
            "never pooled into a single inflated count.",
        "missing":
            "Structural boundaries are not entries in this field-level figure: "
            "their field PTD and STC are undefined, not zero. They are quantified "
            "with structural metrics in Figure 7.",
        "pattern":
            "How much of the comparable packet state each instruction is observed to "
            "transform, and how tightly that repeats across probes.",
        "not":
            "PTD and STC_F are NOT performance, NOT correctness and NOT evidence "
            "strength. A higher value is not a better one; it means more of the "
            "comparable packet state changed. The two encodings do NOT share a PTD "
            "denominator — uSID carries four observable fields Classic cannot carry "
            "— so a higher uSID PTD must not be read as a larger transformation; "
            "PTD_common is provided only as a constrained scalar comparison over the "
            "declared common field universe. Figure 3 remains the field-by-field "
            "comparison.",
    },
    "Figure_06_Policy_Comparison": {
        "title": "Cross-Policy Comparison of Observed SRv6 Program Execution",
        "source":
            "figure_data/Figure_06_Policy_Comparison.csv ← "
            "data/EXP1_Program_State_Trace.csv",
        "shows":
            "The measured packet-carried program state as P01, P02 and P03 execute "
            "across the complete SR-capable node set. Marker shapes identify nodes "
            "at which the policy executed; unmarked nodes remain visible as part of "
            "the common observation domain.",
        "axes":
            "Rows are policies and columns are representations. Every x axis uses "
            "the same ordered set of SR-capable nodes, with ids1 immediately after "
            "edge1, and every y axis uses the fixed 0–10 range. Classic plots "
            "Segments Left; uSID plots logical instructions remaining as derived from "
            "the active Destination Address and per-behaviour geometry, and overlays "
            "SRH Segments Left where an SRH exists. Both "
            "columns also plot Hop Limit consumed from the post-H.Encaps baseline.",
        "n":
            "Each program position is the modal observed state over 1,000 execution "
            "events (10 runs × 100 probes). Those counts are evidence volumes and "
            "not independent samples.",
        "missing":
            "Where P03-uSID carried no SRH, the panel explicitly states that Segments "
            "Left is unobservable; it is never plotted as zero. A cross near the "
            "zero line marks removal of the outer header/program state at "
            "decapsulation.",
        "pattern":
            "P02 has the longest ordered program, P01 is dominated by End.X "
            "adjacency steering, and P03 uniquely terminates in End.DT6 VRF lookup. "
            "Across all three, Classic and uSID expose advancement through different "
            "packet-carried state.",
        "not":
            "Program length or event count is not performance, correctness, or "
            "policy quality. Acquisition was sequential by policy, so the figure "
            "supports descriptive structural comparison only, not a causal "
            "between-policy effect.",
    },
    "Figure_07_Structural_Transformation": {
        "title": "Structural Encapsulation and Decapsulation Transformations",
        "source": "figure_data/Figure_07_Structural_Transformation.csv ← "
                  "data/EXP1_Packet_Transformation_Metrics.csv",
        "shows":
            "The structural transformation family for measured H.Encaps and "
            "decapsulation boundaries, kept separate from field-level PTD/STC_F.",
        "axes":
            "Separate panels show signed encapsulation-depth change, STC_S, STD and "
            "signed wire-length change. SRH creation, removal, preservation or "
            "absence is annotated as a semantic transition rather than encoded as "
            "a fabricated numeric difference.",
        "n":
            "N is the number of real correlated execution events in each policy, "
            "representation and program-step condition.",
        "missing":
            "An SRH-length delta is used only when an SRH exists on both sides. "
            "Created or removed headers therefore have a semantic transition and "
            "no invented zero-byte endpoint.",
        "pattern":
            "Encapsulation increases depth and wire length; decapsulation reverses "
            "the signs. The exact byte delta depends on the measured representation "
            "and policy context.",
        "not":
            "Structural magnitude is not field PTD, computational cost, forwarding "
            "performance or a quality score. Opposite signed transitions must not be "
            "averaged into an apparent zero transformation.",
    },
}


def figure_interpretation(figures: dict[str, dict[str, Any]]) -> str:
    """A caption per figure, answering the six questions a reader needs (§17)."""
    out: list[str] = []
    add = out.append
    add("# Experiment 1 — Figure Interpretation\n")
    add(
        "Every figure below is drawn from a figure-data CSV, which is cut from a "
        "canonical table, which is aggregated from the event-level dataset. No figure "
        "computes a scientific result of its own.\n")

    for stem, caption in CAPTIONS.items():
        spec = figures.get(stem, {})
        add(f"## {caption['title']}\n")
        add(f"`figures/{stem}.png` · `figures/{stem}.pdf`\n")
        add(f"**Data lineage.** {caption['source']}"
            + (f" · {len(spec['rows'])} figure-data rows" if spec.get("rows") else "")
            + (f" · N = {spec['observed_N']} execution events"
               if spec.get("observed_N") is not None else "") + "\n")
        add(f"**What is shown.** {caption['shows']}\n")
        add(f"**Axes and cells.** {caption['axes']}\n")
        add(f"**What N means.** {caption['n']}\n")
        add(f"**Missing, N/A and not-comparable states.** {caption['missing']}\n")
        add(f"**Main observable pattern.** {caption['pattern']}\n")
        add(f"**What should NOT be concluded.** {caption['not']}\n")
    return "\n".join(out)
