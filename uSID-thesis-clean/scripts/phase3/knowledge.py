"""knowledge.py — Knowledge Loader: the single gateway to Phase 1 knowledge.

Deliberately dumb. Phase 1 already parsed the topology, the FRR configs,
and the provisioning scripts, verified the deployment, and synthesized the
per-policy expected journeys into expected_state.json. This module loads
that file, checks that it carries everything Phase 3 depends on, and hands
it downstream unchanged. No other Phase 3 module ever opens
expected_state.json, and nothing in Phase 3 re-derives network knowledge.
"""

from pathlib import Path

from common import EXPECTED_STATE_PATH, log, read_json

# Sections every downstream stage relies on. expected_journeys is the
# Phase 1 extension that replaced Phase 3's former discovery/inference
# stages — refuse to run against a stale file that predates it.
REQUIRED_SECTIONS = ("experiment", "sources", "topology", "routers",
                     "hosts", "expected_journeys")


def load(path: Path | None = None) -> dict:
    """Load and sanity-check expected_state.json; return it unchanged."""
    path = Path(path) if path else EXPECTED_STATE_PATH
    state = read_json(path)

    missing = [s for s in REQUIRED_SECTIONS if s not in state]
    if missing:
        raise SystemExit(
            f"{path} is missing section(s) {missing} — regenerate it with "
            "scripts/phase1/Info_collector.py (the expected_journeys section "
            "is synthesized by Phase 1, never by Phase 3)")

    unresolved = [jid for jid, j in state["expected_journeys"].items()
                  if not j["resolved"]]
    if unresolved:
        raise SystemExit(
            f"expected journey(s) {unresolved} did not resolve to a "
            "decapsulating behavior in Phase 1 — fix the deployment inputs "
            "and regenerate expected_state.json before observing")

    journeys = state["expected_journeys"]
    log.info("knowledge: %s — %d routers, %d hosts, %d expected journeys (%s)",
             state["experiment"]["scenario"], len(state["routers"]),
             len(state["hosts"]), len(journeys), ", ".join(journeys))
    return state


def interfaces_of(state: dict, node: str) -> list[str]:
    """Data interfaces of a node, straight from the topology section."""
    return state["topology"]["nodes"][node]["interfaces"]
