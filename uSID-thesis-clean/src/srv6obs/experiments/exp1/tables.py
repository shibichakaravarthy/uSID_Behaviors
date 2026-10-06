"""The three Experiment 1 tables (§11, §12, §13).

Table 1 explains the method: what each observation level asks, from what
evidence, and — importantly — what it does NOT establish.  Table 2 is the
five-level result per behaviour.  Table 3 compares the two encodings inside
the same framework.

Every table is emitted both as CSV (for the workbook) and as GitHub-flavoured
Markdown (for the thesis hand-off), from the same rows.
"""

from __future__ import annotations

from typing import Any

from srv6obs.experiments.exp1.five_level import LEVELS

# ---------------------------------------------------------------------------
# Table 1 — the five-level observation model
# ---------------------------------------------------------------------------

#: Written once, here, because this table IS the method statement. Each row
#: names what the level establishes and, deliberately, what it cannot.
OBSERVATION_MODEL: tuple[dict[str, str], ...] = (
    {
        "observation_level": "O_CP — control plane",
        "operational_question":
            "What programmed state was externally available at this node?",
        "evidence_source":
            "raw/node_state/{pre,post}/<node>/: ip -6 route show table all, ip link, "
            "ip rule, vtysh show segment-routing srv6 locator, vtysh show isis neighbor",
        "measured_fields":
            "SID; installed action; locator; route; table/VRF; next hop; output "
            "interface; pre-state source; post-state source",
        "establishes":
            "That the instruction was programmed and externally readable at this node, "
            "before and after the observation window — the operational context in which "
            "the packet was observed.",
        "does_not_establish":
            "That any individual packet executed the instruction. Installed state "
            "describes the decision a packet of this shape would match here; "
            "configuration is never execution.",
    },
    {
        "observation_level": "O_N — node",
        "operational_question": "Where was the packet transformation localized?",
        "evidence_source":
            "derived/observations.jsonl and derived/frames.jsonl: two captures on two "
            "wires of one node, joined by the PacketID carried in the probe payload",
        "measured_fields":
            "node; ingress interface, capture, frame, frame SHA-256, timestamp; egress "
            "interface, capture, frame, frame SHA-256, timestamp; bracket basis",
        "establishes":
            "That one identified packet entered and left one identified node, so the "
            "externally visible transformation is bracketed across that node and no "
            "other.",
        "does_not_establish":
            "Which internal mechanism produced the transformation, or that the node "
            "performed no other action that left no external trace.",
    },
    {
        "observation_level": "O_DP — data plane",
        "operational_question":
            "What forwarding context existed for the observed packet transition?",
        "evidence_source":
            "the forwarding entry matched against the observed destination in the "
            "node's archived routing state, named by source file",
        "measured_fields":
            "active SID; matched forwarding entry; forwarding action; next hop; egress "
            "interface; table/VRF; evidence type; raw source",
        "establishes":
            "That a forwarding entry consistent with the observed transition was "
            "installed at this node — independent corroboration of the packet-level "
            "observation.",
        "does_not_establish":
            "Packet-specific forwarding. This laboratory exposes no per-packet "
            "forwarding counter, so none is reported and none is inferred.",
    },
    {
        "observation_level": "O_P — packet",
        "operational_question": "What externally observable packet state changed?",
        "evidence_source":
            "X_before and X_after: the layer-aware packet states parsed from the two "
            "bracketing frames",
        "measured_fields":
            "IPv6 source, destination, Hop Limit, Traffic Class, Flow Label, packet "
            "length, payload length, Next Header; SRH presence, size, Segments Left, "
            "Last Entry, Segment List; uSID DA carrier and 16-bit storage-group "
            "views; policy-derived logical instruction state; STC and PTD",
        "establishes":
            "The externally visible transformation the packet underwent at this node, "
            "field by field, each classified as comparable-changed, "
            "comparable-unchanged, not-comparable across a header boundary, or not "
            "observable.",
        "does_not_establish":
            "The whole experiment. Packet transformation is one of five levels. A "
            "field neither side carries is never read as zero, and an absent SRH is "
            "never read as Segments Left = 0.",
    },
    {
        "observation_level": "O_NW — network effect",
        "operational_question":
            "What happened next to the same correlated packet?",
        "evidence_source":
            "the next correlated observation of the SAME PacketID, at a different node, "
            "strictly after the frame that closed this node's bracket",
        "measured_fields":
            "next node; next interface; next program step; next behaviour; timestamp; "
            "observed path suffix; domain exit where observed; effect class",
        "establishes":
            "That the same identified packet was subsequently observed elsewhere in the "
            "domain — an independent consequence of the transformation, measured rather "
            "than assumed.",
        "does_not_establish":
            "Anything derived from this node's transition label. Absence of a successor "
            "at a terminal program step is not missing evidence; it is not applicable.",
    },
)


def table_one() -> list[dict[str, str]]:
    return [dict(row) for row in OBSERVATION_MODEL]


# ---------------------------------------------------------------------------
# Table 2 — the five-level behaviour result
# ---------------------------------------------------------------------------

def table_two(signatures: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per behaviour x representation x relevant node."""
    rows = []
    for record in signatures:
        rows.append({
            "behaviour": record["behaviour"],
            "representation": record["representation"],
            "node": record["node"],
            "N_events": record["N_events"],
            "O_CP_observation": record["O_CP_observation"],
            "O_N_observation": record["O_N_observation"],
            "O_DP_observation": record["O_DP_observation"],
            "O_P_transformation": record["O_P_transformation"],
            "O_NW_effect": record["O_NW_effect"],
            "FLC": record["FLC"],
            "primary_execution_signature": record["primary_execution_signature"],
        })
    return rows


# ---------------------------------------------------------------------------
# Table 3 — Classic vs uSID
# ---------------------------------------------------------------------------

def table_three(comparison: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{
        "behaviour": row["behaviour"],
        "classic_O_P_signature": row["classic_O_P_signature"],
        "classic_O_NW_effect": row["classic_O_NW_effect"],
        "usid_O_P_signature": row["usid_O_P_signature"],
        "usid_O_NW_effect": row["usid_O_NW_effect"],
        "main_observable_difference": row["main_observable_difference"],
    } for row in comparison]


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------

def _cell(value: Any) -> str:
    if value is None or value == "":
        return "—"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value).replace("|", "\\|").replace("\n", " ")


def markdown(rows: list[dict[str, Any]], headings: dict[str, str] | None = None) -> str:
    """A GitHub-flavoured table from uniform rows."""
    if not rows:
        return "_No rows._\n"
    columns = list(rows[0])
    labels = [(headings or {}).get(c, c.replace("_", " ")) for c in columns]
    out = ["| " + " | ".join(labels) + " |",
           "|" + "|".join("---" for _ in columns) + "|"]
    out += ["| " + " | ".join(_cell(row.get(c)) for c in columns) + " |" for row in rows]
    return "\n".join(out) + "\n"


TABLE1_HEADINGS = {
    "observation_level": "Observation Level",
    "operational_question": "Operational Question",
    "evidence_source": "Evidence Source",
    "measured_fields": "Measured Fields",
    "establishes": "Establishes",
    "does_not_establish": "Does Not Establish",
}

TABLE2_HEADINGS = {
    "behaviour": "Behaviour", "representation": "Representation", "node": "Node",
    "N_events": "N events", "O_CP_observation": "O_CP observation",
    "O_N_observation": "O_N observation", "O_DP_observation": "O_DP observation",
    "O_P_transformation": "O_P transformation", "O_NW_effect": "O_NW effect",
    "FLC": "FLC", "primary_execution_signature": "Primary execution signature",
}

TABLE3_HEADINGS = {
    "behaviour": "Behaviour",
    "classic_O_P_signature": "Classic O_P signature",
    "classic_O_NW_effect": "Classic O_NW effect",
    "usid_O_P_signature": "uSID O_P signature",
    "usid_O_NW_effect": "uSID O_NW effect",
    "main_observable_difference": "Main observable difference",
}

LEVEL_ORDER = LEVELS
