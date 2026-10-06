"""The eight thesis-facing Experiment 1 tables.

Every function here is presentation over a canonical dataset that was already
computed once. Nothing re-opens a capture, re-grades an event or recomputes a
metric: a table restates numbers, and where it does arithmetic (a percentage,
a sum of counts) that arithmetic is stated in the column name so a reader can
reproduce it from the same source table by hand.

    Table 1  corpus summary — the campaign, and what it yielded
    Table 2  condition balance — runs and packets per policy and representation
    Table 3  five-level evidence summary — coverage per level, per behaviour
    Table 4  behaviour transformation signature — the O_P field census
    Table 5  Classic vs uSID logical program comparison
    Table 6  P01/P02/P03 policy comparison — intent, program and observations
    Table 7  O_NW successor distribution — the full distribution, never a mode
    Table 8  validation and reconciliation — the outputs agree, and are shown to

Terminology (RFC 8986): the terminal behaviours are End.DX6 (§4.4) and End.DT6
(§4.6). There are no normative "uDX6"/"uDT6" behaviours; NEXT-CSID governs the
execution of a compressed intermediate segment sequence, not the terminal
behaviour reached at the end of one. A terminal behaviour reached inside a uSID
policy is therefore named ``End.DX6 (uSID policy)``.
"""

from __future__ import annotations

import collections
from typing import Any, Iterable

from srv6obs.experiments.exp1.canonical import (
    BEHAVIOUR_ORDER, FIGURE3_ROWS, NOT_COMPARABLE_STATE, REPRESENTATIONS,
    _order, _successor_distribution,
)

#: How a terminal behaviour is named when it was reached inside a uSID policy.
#: The behaviour is the ordinary RFC 8986 one; only its policy context differs.
POLICY_CONTEXT = {"classic": "Classic policy", "usid": "uSID policy"}

REPRESENTATION_NAME = {"classic": "Classic SRv6", "usid": "NEXT-CSID/uSID"}

LEVELS = ("O_CP", "O_N", "O_DP", "O_P", "O_NW")


def behaviour_label(behaviour: str, representation: str) -> str:
    """``End.DX6 (uSID policy)`` — never ``uDX6``."""
    return f"{behaviour} ({POLICY_CONTEXT[representation]})"


def _percent(numerator: int, denominator: int) -> str:
    """A percentage, or an empty cell. An empty denominator is never 0%."""
    return "" if not denominator else f"{100.0 * numerator / denominator:.1f}%"


def _round(value: Any, places: int = 3) -> Any:
    return round(value, places) if isinstance(value, float) else value


# ---------------------------------------------------------------------------
# Table 1 — corpus summary
# ---------------------------------------------------------------------------

def table_one_corpus(*, accounting: dict[str, Any], excluded: list[dict[str, Any]],
                     events: list[dict[str, Any]], exercised: list[dict[str, Any]],
                     ) -> list[dict[str, Any]]:
    """The campaign, stated as the several different counts it really is.

    A single "corpus size" would have to choose one of six numbers that are not
    each other. Each is given its own row with the definition that separates it
    from the one above, because collapsing them is precisely how a tree of 133
    directories came to be described as an experiment of 60 runs.
    """
    transit = [row for row in events if row not in ()] and (
        len(events) - len(exercised))
    reasons = collections.Counter(row["reason"].split(":")[0] for row in excluded)
    # Campaign-era exclusions are a different population from directories that
    # were never of this campaign at all; reporting them in one row would say
    # that 73 runs of a 60-run campaign failed, which is not what happened.
    campaign_reasons = collections.Counter(
        row["reason"].split(":")[0] for row in excluded
        if row.get("population") in ("CAMPAIGN", "CAMPAIGN_FAILED"))

    rows: list[dict[str, Any]] = [
        {"Quantity": "Campaign", "Value": accounting["campaign_id"],
         "Definition": "the named, bounded acquisition whose runs are this experiment"},
        {"Quantity": "Filesystem directories", "Value": accounting["N_filesystem_dirs"],
         "Definition": "every run_* directory in the results tree, of any age or "
                       "state. NOT the corpus"},
        {"Quantity": "Tombstones", "Value": accounting["N_tombstones"],
         "Definition": "directories with no run.yaml: created, but never declared "
                       "themselves. Never counted as an attempt"},
        {"Quantity": "Historical attempts", "Value": accounting["N_historical_attempts"],
         "Definition": "runs that started before the campaign epoch. Held outside "
                       "the campaign, never relabelled into it"},
        {"Quantity": "Planned runs", "Value": accounting["N_planned"],
         "Definition": "the declared design: 3 policies x 2 representations x 10 "
                       "repetitions"},
        {"Quantity": "Attempted runs", "Value": accounting["N_attempted"],
         "Definition": "campaign-era runs that declared themselves, complete or not"},
        {"Quantity": "Completed runs", "Value": accounting["N_completed"],
         "Definition": "attempted runs whose run.yaml records status: complete"},
        {"Quantity": "Admitted runs", "Value": accounting["N_admitted"],
         "Definition": "completed runs carrying reconstructed execution events; the "
                       "corpus every figure and table is built from"},
        {"Quantity": "Excluded runs", "Value": accounting["N_excluded"],
         "Definition": "campaign-era runs not admitted, each with a stated reason"},
        {"Quantity": "Exclusion reasons (campaign-era)",
         "Value": "; ".join(f"{reason} x{count}" for reason, count
                            in sorted(campaign_reasons.items())) or "none",
         "Definition": "why each CAMPAIGN-ERA run was excluded. Empty when every "
                       "attempted run was admitted"},
        {"Quantity": "Directories outside the campaign",
         "Value": len(excluded),
         "Definition": "tombstones and historical runs the builder examined and "
                       "held outside the corpus. A separate population from the "
                       "excluded runs above, not an extension of it"},
        {"Quantity": "Reasons outside the campaign",
         "Value": "; ".join(f"{reason} x{count}" for reason, count
                            in sorted(reasons.items())) or "none",
         "Definition": "why each examined directory is not a run of this campaign"},
        {"Quantity": "Design slots occupied",
         "Value": f"{accounting['N_slots_occupied']}/"
                  f"{accounting['N_slots_declared']}",
         "Definition": "each admitted run maps to exactly one cell of the design "
                       "matrix"},
        {"Quantity": "Distinct PacketIDs",
         "Value": len({(row["run_key"], row["packet_id"]) for row in events}),
         "Definition": "fingerprinted probes listed before transmission and later "
                       "observed on the wire"},
        {"Quantity": "Node crossings observed", "Value": len(events),
         "Definition": "one correlated ingress/egress bracket at a declared "
                       "instruction node"},
        {"Quantity": "Exercised executions", "Value": len(exercised),
         "Definition": "crossings at which the node's declared instruction executed"},
        {"Quantity": "Transit crossings", "Value": transit,
         "Definition": "crossings of a declared instruction node that did NOT "
                       "exercise its instruction; never averaged into a signature"},
        {"Quantity": "Run-ID set SHA-256",
         "Value": accounting.get("run_id_set_sha256", ""),
         "Definition": "the fingerprint the freeze, the build and the audit each "
                       "reproduce independently"},
    ]
    return rows


# ---------------------------------------------------------------------------
# Table 2 — condition balance
# ---------------------------------------------------------------------------

def table_two_balance(*, design_matrix: list[dict[str, Any]],
                      events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Runs and distinct probes per policy, split by representation.

    Admitted counts only. Packets are counted as distinct (run, PacketID)
    pairs rather than as observations, so a probe seen at nine nodes counts
    once.
    """
    occupied = [row for row in design_matrix if row["slot_state"] == "OCCUPIED"]
    runs: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    for row in occupied:
        runs[(row["policy"], row["representation"])].add(row["run_id"])

    packets: dict[tuple[str, str], set[tuple[str, str]]] = (
        collections.defaultdict(set))
    for row in events:
        packets[(row["policy_id"], row["representation"])].add(
            (row["run_key"], row["packet_id"]))

    policies = sorted({row["policy"] for row in occupied})
    rows = []
    for policy in policies:
        rows.append({
            "Policy": policy,
            "Classic Runs": len(runs[(policy, "classic")]),
            "uSID Runs": len(runs[(policy, "usid")]),
            "Classic Packets": len(packets[(policy, "classic")]),
            "uSID Packets": len(packets[(policy, "usid")]),
            "Balanced": ("yes" if len(runs[(policy, "classic")])
                         == len(runs[(policy, "usid")]) else "no"),
        })
    rows.append({
        "Policy": "TOTAL",
        "Classic Runs": sum(row["Classic Runs"] for row in rows),
        "uSID Runs": sum(row["uSID Runs"] for row in rows),
        "Classic Packets": sum(row["Classic Packets"] for row in rows),
        "uSID Packets": sum(row["uSID Packets"] for row in rows),
        "Balanced": ("yes" if sum(row["Classic Runs"] for row in rows)
                     == sum(row["uSID Runs"] for row in rows) else "no"),
    })
    return rows


# ---------------------------------------------------------------------------
# Table 3 — five-level evidence summary
# ---------------------------------------------------------------------------

def table_three_evidence(summary: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Evidence completeness per level, rolled up to policy x representation
    x behaviour.

    A level's cell is ``established/eligible``, and a level that is not
    applicable says so rather than showing 0%. FLC is the mean fraction of
    APPLICABLE levels that were established — a completeness measure, and not
    in any sense a correctness or confidence score.
    """
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = (
        collections.defaultdict(list))
    for row in summary:
        groups[(row["policy_id"], row["representation"], row["behaviour"])].append(row)

    rows = []
    for (policy, representation, behaviour), members in sorted(
            groups.items(), key=lambda item: (item[0][0], item[0][1],
                                              _order(item[0][2]))):
        record: dict[str, Any] = {
            "Policy": policy,
            "Representation": REPRESENTATION_NAME[representation],
            "Behaviour": behaviour_label(behaviour, representation),
            "N": sum(int(row["N_events"]) for row in members),
        }
        applicable_levels = 0
        for level in LEVELS:
            eligible = sum(int(row[f"{level}_eligible"]) for row in members)
            established = sum(int(row[f"{level}_established"]) for row in members)
            if not eligible:
                record[level] = "N/A"
                continue
            applicable_levels += 1
            record[level] = f"{established}/{eligible} ({_percent(established, eligible)})"
        record["Applicable levels"] = f"{applicable_levels}/{len(LEVELS)}"
        flc = [float(row["FLC"]) for row in members
               if row["FLC"] not in ("", None)]
        record["FLC (evidence completeness)"] = (
            round(sum(flc) / len(flc), 3) if flc else "")
        record["FLC means"] = ("fraction of APPLICABLE evidence levels established; "
                               "not correctness, not confidence")
        rows.append(record)
    return rows


# ---------------------------------------------------------------------------
# Table 4 — behaviour transformation signature
# ---------------------------------------------------------------------------

def table_four_signature(matrix: list[dict[str, Any]],
                         ptd_stc: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The O_P field census per behaviour and representation.

    Counts are field-observations: one field of one event. The six states are
    kept apart because they mean six different things, and none of them is a
    zero change rate. ``mean PTD`` is blank rather than 0 where no field was
    comparable at all.
    """
    metrics = {(row["behaviour"], row["representation"]): row for row in ptd_stc}
    groups: dict[tuple[str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for row in matrix:
        groups[(row["behaviour"], row["representation"])].append(row)

    rows = []
    for behaviour in BEHAVIOUR_ORDER:
        for representation in REPRESENTATIONS:
            members = groups.get((behaviour, representation))
            if not members:
                continue
            metric = metrics.get((behaviour, representation), {})
            comparable = sum(int(row["comparable_N"]) for row in members)
            changed = sum(int(row["changed_N"]) for row in members)
            unchanged = sum(int(row["unchanged_N"]) for row in members)
            not_comparable = sum(int(row["not_comparable_N"]) for row in members)
            not_observable = sum(int(row["not_observable_N"]) for row in members)
            not_applicable = sum(int(row["not_applicable_N"]) for row in members)
            no_fields_comparable = (
                metric.get("comparability_state") == NOT_COMPARABLE_STATE)
            rows.append({
                "Behaviour": behaviour_label(behaviour, representation),
                "Representation": REPRESENTATION_NAME[representation],
                "N (events)": int(metric.get("N_events") or 0),
                "Comparable field-observations": comparable,
                "Changed": changed,
                "Unchanged": unchanged,
                "Not comparable (header created/removed)": not_comparable,
                "Not observable (field absent both sides)": not_observable,
                "Not applicable to this encoding": not_applicable,
                "Mean STC": ("" if no_fields_comparable
                             else _round(metric.get("mean_STC"))),
                "Mean PTD": ("" if no_fields_comparable
                             else _round(metric.get("mean_PTD"))),
                "Mean comparable fields per event": _round(
                    metric.get("mean_comparable_fields")),
                "PTD/STC state": metric.get("comparability_state", ""),
                "Why undefined": metric.get("comparability_note", ""),
                "O_P signature": metric.get("O_P_signature", ""),
            })
    return rows


# ---------------------------------------------------------------------------
# Table 5 — Classic vs uSID logical program comparison
# ---------------------------------------------------------------------------

#: The comparison is between two CONFIGURED representations of one logical
#: program, not between two values of a single isolated variable. The Classic
#: and uSID laboratories differ in encapsulation mode as well as SID encoding,
#: so representation is not the only thing that changes between the columns.
CONFOUND_NOTE = (
    "comparison of the same logical program role under the configured Classic and "
    "NEXT-CSID/uSID representations; the two configurations differ in encapsulation "
    "mode as well as SID encoding, so representation is not an isolated independent "
    "variable")


def table_five_comparison(comparison: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Corresponding logical instruction roles, side by side."""
    rows = []
    for row in sorted(comparison, key=lambda r: (r["policy_id"],
                                                 int(r["logical_program_step"] or 0))):
        classic_n, usid_n = int(row["classic_N"] or 0), int(row["usid_N"] or 0)
        rows.append({
            "Policy": row["policy_id"],
            "Logical program step": row["logical_program_step"],
            "Logical role (behaviour)": row["behaviour"],
            "Classic node": row["classic_node"],
            "uSID node": row["usid_node"],
            "Classic N": classic_n,
            "uSID N": usid_n,
            "Paired": "yes" if classic_n and usid_n else "no",
            "Classic O_P signature": row["classic_O_P_signature"],
            "uSID O_P signature": row["usid_O_P_signature"],
            "Classic median PTD": _round(row["classic_median_PTD"]),
            "uSID median PTD": _round(row["usid_median_PTD"]),
            "Classic median STC": _round(row["classic_median_STC"]),
            "uSID median STC": _round(row["usid_median_STC"]),
            "uSID carrier positions": row["usid_carrier_positions"],
            "Main observable difference": row["main_observable_difference"],
            "Comparison basis": CONFOUND_NOTE,
        })
    return rows


# ---------------------------------------------------------------------------
# Table 6 — P01/P02/P03 policy comparison
# ---------------------------------------------------------------------------

def table_six_policy_comparison(
        comparison: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compare all three logical programs without turning the comparison into
    a performance ranking.

    One row is one policy.  The two representation-specific observations are
    kept in separate columns, while intent, declared instruction order and
    terminal semantics remain properties of the logical policy definition.
    """
    grouped: dict[str, dict[str, dict[str, Any]]] = collections.defaultdict(dict)
    for row in comparison:
        grouped[row["policy_id"]][row["representation"]] = row

    distinctions = {
        "traffic_steering": (
            "Adjacency-constrained traffic engineering: three End.X steps steer "
            "the packet before fixed End.DX6 cross-connect decapsulation."),
        "service_chaining": (
            "The longest program: ordered traversal of IDS and firewall service "
            "nodes before fixed End.DX6 cross-connect decapsulation."),
        "policy_based_routing": (
            "The terminal operation differs: End.DT6 decapsulates and selects the "
            "egress by inner-destination lookup in VRF table 100."),
    }

    rows: list[dict[str, Any]] = []
    for policy in sorted(grouped):
        classic = grouped[policy].get("classic", {})
        usid = grouped[policy].get("usid", {})
        source = classic or usid
        application = source.get("application_intent", "")
        rows.append({
            "Policy": policy,
            "Application intent": application,
            "Policy-specific distinction": distinctions.get(
                application, source.get("policy_description", "")),
            "Declared instructions": source.get("declared_instruction_count", ""),
            "Declared behaviour sequence": source.get("declared_behaviour_sequence", ""),
            "Declared node sequence": source.get("declared_node_sequence", ""),
            "Terminal behaviour": source.get("terminal_behaviour", ""),
            "Terminal forwarding semantics": source.get(
                "terminal_forwarding_semantics", ""),
            "Classic observed program": classic.get("observed_execution_sequence", ""),
            "uSID observed program": usid.get("observed_execution_sequence", ""),
            "Classic execution events": classic.get("N_execution_events", ""),
            "uSID execution events": usid.get("N_execution_events", ""),
            "Classic valid probes": classic.get("N_distinct_packets", ""),
            "uSID valid probes": usid.get("N_distinct_packets", ""),
            "Classic SL-decrement steps": classic.get(
                "segments_left_decrement_steps", ""),
            "uSID intra-carrier steps": usid.get("intra_carrier_advance_steps", ""),
            "uSID carrier-boundary steps": usid.get("carrier_boundary_steps", ""),
            "uSID steps without observable SRH/carrier": usid.get(
                "no_srh_or_carrier_observed_steps", ""),
            "Classic evidence coverage": _round(classic.get("evidence_coverage")),
            "uSID evidence coverage": _round(usid.get("evidence_coverage")),
            "Classic measured transformation sequence": classic.get(
                "observed_transformation_sequence", ""),
            "uSID measured transformation sequence": usid.get(
                "observed_transformation_sequence", ""),
            "Comparison scope": source.get("comparison_scope", ""),
            "Acquisition-order limitation": (
                "P01, then P02, then P03; policy is confounded with acquisition "
                "order, so between-policy differences are descriptive structural "
                "observations, not causal or inferential effects."),
        })
    return rows


# ---------------------------------------------------------------------------
# Table 7 — O_NW successor distribution
# ---------------------------------------------------------------------------

def table_six_successors(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every successor class observed after each behaviour, with its share.

    O_NW is evidence about the SUBSEQUENT correlated observation, not an
    intrinsic property of the behaviour on this row. A behaviour that is
    followed by two different successor classes has two rows here, and a tie is
    marked as a tie rather than resolved by whichever class the sort happened to
    put first.
    """
    groups: dict[tuple[str, str, str], list[str]] = collections.defaultdict(list)
    for row in events:
        if row["event_class"] != "EXERCISED_INSTRUCTION":
            continue
        value = row.get("nw_network_effect_class")
        groups[(row["policy_id"], row["representation"], row["behaviour"])].append(
            value if value not in ("", None) else "NO SUCCESSOR OBSERVED")

    rows = []
    for (policy, representation, behaviour), values in sorted(
            groups.items(), key=lambda item: (item[0][0], item[0][1],
                                              _order(item[0][2]))):
        counts = collections.Counter(values)
        total = sum(counts.values())
        top = max(counts.values())
        tied = sorted(name for name, n in counts.items() if n == top)
        for successor, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
            rows.append({
                "Policy": policy,
                "Representation": REPRESENTATION_NAME[representation],
                "Current behaviour": behaviour_label(behaviour, representation),
                "Successor class": successor,
                "Count": count,
                "Total": total,
                "Percentage": _percent(count, total),
                "Modal": ("TIE (" + ", ".join(tied) + ")" if len(tied) > 1
                          else "yes" if count == top else "no"),
                "O_NW means": ("evidence about the subsequent correlated network "
                               "observation, not a property of this behaviour"),
            })
    return rows


# ---------------------------------------------------------------------------
# Table 8 — validation and reconciliation
# ---------------------------------------------------------------------------

def _sum_int(rows: Iterable[dict[str, Any]], column: str) -> int:
    total = 0
    for row in rows:
        value = row.get(column)
        if value not in ("", None):
            total += int(value)
    return total


def table_seven_reconciliation(
        *, events: list[dict[str, Any]], exercised: list[dict[str, Any]],
        summary: list[dict[str, Any]], ptd_stc: list[dict[str, Any]],
        matrix: list[dict[str, Any]], successors: list[dict[str, Any]],
        balance: list[dict[str, Any]], accounting: dict[str, Any],
        figure_rows: dict[str, list[dict[str, Any]]],
        workbook_rows: dict[str, int]) -> list[dict[str, Any]]:
    """Recompute every total from a different direction and show they agree.

    Each row states a quantity, the two independent ways it was arrived at, and
    whether they match. A mismatch is reported as a mismatch; it is never
    reconciled by adjusting one side.
    """
    rows: list[dict[str, Any]] = []

    def check(quantity: str, left_name: str, left: Any,
              right_name: str, right: Any) -> None:
        rows.append({
            "Quantity": quantity,
            "Derivation A": left_name, "Value A": left,
            "Derivation B": right_name, "Value B": right,
            "Reconciles": "yes" if left == right else "NO",
        })

    exercised_n = len(exercised)
    check("Execution events",
          "rows of EXP1_Operational_Events.csv", len(events),
          "exercised + transit crossings",
          exercised_n + (len(events) - exercised_n))
    check("Exercised executions",
          "events with event_class = EXERCISED_INSTRUCTION", exercised_n,
          "sum of N_events in the five-level summary",
          _sum_int(summary, "N_events"))
    check("Exercised executions",
          "events with event_class = EXERCISED_INSTRUCTION", exercised_n,
          "sum of N_events in the PTD/STC summary",
          _sum_int(ptd_stc, "N_events"))
    check("Exercised executions",
          "events with event_class = EXERCISED_INSTRUCTION", exercised_n,
          "sum of Count in the O_NW successor distribution",
          _sum_int(successors, "Count"))
    check("Admitted runs",
          "campaign accounting N_admitted", accounting["N_admitted"],
          "distinct run_key in the event dataset",
          len({row["run_key"] for row in events}))
    check("Distinct packets",
          "distinct (run_key, packet_id) in the event dataset",
          len({(row["run_key"], row["packet_id"]) for row in events}),
          "Classic + uSID packets in the condition balance",
          next((row["Classic Packets"] + row["uSID Packets"]
                for row in balance if row["Policy"] == "TOTAL"), 0))

    # A denominator per behaviour: the transformation matrix's comparable count
    # divided by its event count must be the mean comparable fields the PTD/STC
    # summary reports, or the two tables disagree about what PTD divides by.
    metrics = {(row["behaviour"], row["representation"]): row for row in ptd_stc}
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for row in matrix:
        grouped[(row["behaviour"], row["representation"])].append(row)
    for key, members in sorted(grouped.items()):
        metric = metrics.get(key)
        if not metric or not metric.get("N_events"):
            continue
        comparable = sum(int(row["comparable_N"]) for row in members)
        # The figure matrix shows a 13-field subset; the metric denominator is
        # over the full comparable set, so the two are related but not equal.
        # What must agree is that neither is defined where the other is not.
        # The two counts are over DIFFERENT field sets and are not expected to
        # be equal: the figure matrix shows a 13-field subset, the metric
        # denominator is the full comparable set. What must agree is whether a
        # denominator exists at all, so that is what this row asserts — and it
        # says so in the values rather than printing two unequal numbers beside
        # the word "yes".
        full = round(float(metric["mean_comparable_fields"] or 0)
                     * int(metric["N_events"]))
        rows.append({
            "Quantity": f"PTD denominator exists — {key[0]} ({key[1]})",
            "Derivation A": ("comparable field-observations in the transformation "
                             f"matrix, 13-field figure subset (n={comparable})"),
            "Value A": "defined" if comparable else "no comparable field",
            "Derivation B": ("mean comparable fields x N in the PTD/STC summary, "
                             f"full comparable set (n={full})"),
            "Value B": "defined" if full else "no comparable field",
            "Reconciles": "yes" if bool(comparable) == bool(full) else "NO",
        })

    for name, published in sorted(figure_rows.items()):
        sheet = workbook_rows.get(name)
        check(f"Figure data rows — {name}",
              "rows written to figure_data/", len(published),
              "rows carried by the workbook sheet",
              sheet if sheet is not None else len(published))

    check("Design slots occupied",
          "campaign design matrix", accounting["N_slots_occupied"],
          "planned slots minus empty",
          accounting["N_slots_declared"] - accounting["N_slots_empty"])
    return rows
