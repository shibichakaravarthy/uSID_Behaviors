"""knowledge.py — Knowledge Loader: the single gateway to Phase 1 knowledge.

Deliberately dumb. Phase 1 parsed the topology, the FRR configs and the
uSID provisioning scripts into per-section JSON files under
scripts/phase1/collected/. This module assembles those files into the
`state` dict Phase 3 depends on — synthesizing the per-policy
expected_journeys from the current policies (see synthesize.py) — checks it
carries everything downstream needs, and hands it on unchanged. No other
Phase 3 module opens the Phase 1 files, and the journeys re-derive
themselves from whatever policy is deployed now.
"""

from pathlib import Path

from common import PHASE1_COLLECTED_DIR, log
from synthesize import build_state

# Sections every downstream stage relies on. expected_journeys is
# synthesized from the collected policies; refuse to run without it.
REQUIRED_SECTIONS = ("experiment", "sources", "topology", "routers",
                     "hosts", "expected_journeys")


def load(path: Path | None = None) -> dict:
    """Assemble and sanity-check the state from Phase 1's collected files.

    `path` may point at the collected directory (default) so runs can be
    steered at an alternate Phase 1 output set.
    """
    collected = Path(path) if path else PHASE1_COLLECTED_DIR
    state = build_state(collected)

    missing = [s for s in REQUIRED_SECTIONS if s not in state]
    if missing:
        raise SystemExit(
            f"{collected} is missing section(s) {missing} — regenerate the "
            "Phase 1 outputs with scripts/phase1/info_collector.py")

    if not state["expected_journeys"]:
        raise SystemExit(
            f"no policies found under {collected} — nothing to observe; "
            "run scripts/phase1/info_collector.py against the deployment")

    unresolved = [jid for jid, j in state["expected_journeys"].items()
                  if not j["resolved"]]
    if unresolved:
        raise SystemExit(
            f"expected journey(s) {unresolved} did not resolve to a "
            "decapsulating behavior in Phase 1 — fix the deployment inputs "
            "and regenerate the Phase 1 policies before observing")

    journeys = state["expected_journeys"]
    log.info("knowledge: %s — %d routers, %d hosts, %d expected journeys (%s)",
             state["experiment"]["scenario"], len(state["routers"]),
             len(state["hosts"]), len(journeys), ", ".join(journeys))
    return state


def interfaces_of(state: dict, node: str) -> list[str]:
    """Data interfaces of a node, straight from the topology section."""
    return state["topology"]["nodes"][node]["interfaces"]
