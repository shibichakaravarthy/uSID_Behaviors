"""registry/loader.py — behavior registry loader.

Single source of truth is the repo-root registry `behaviors/behaviors.json`
(shared with Phase 3); this package never keeps its own copy. The loader
validates structure only — semantic expectations are derived later by the
expected-state generator, never here.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import REGISTRY_PATH, read_json

REQUIRED_FIELDS = [
    "behavior_id", "behavior", "full_name", "rfc", "locator",
    "linux_route_type", "frr_keyword", "expected_packet_action",
]


class RegistryError(Exception):
    pass


def load_registry(path: Path = REGISTRY_PATH) -> dict:
    """Returns {'meta': {...}, 'behaviors': {behavior_id: entry}} after
    structural validation."""
    if not path.exists():
        raise RegistryError(f"registry not found: {path}")
    doc = read_json(path)
    for key in ("schema_version", "locator_block", "behaviors"):
        if key not in doc:
            raise RegistryError(f"registry missing top-level key '{key}'")

    behaviors, seen_locators = {}, {}
    for entry in doc["behaviors"]:
        missing = [f for f in REQUIRED_FIELDS if f not in entry]
        if missing:
            raise RegistryError(
                f"{entry.get('behavior_id', '<no id>')}: missing {missing}")
        bid = entry["behavior_id"]
        if bid in behaviors:
            raise RegistryError(f"duplicate behavior_id {bid}")
        loc = entry["locator"]
        if loc in seen_locators:
            raise RegistryError(
                f"{bid}: locator {loc} already used by {seen_locators[loc]}")
        seen_locators[loc] = bid
        behaviors[bid] = entry

    meta = {k: v for k, v in doc.items() if k != "behaviors"}
    meta["registry_path"] = str(path)
    return {"meta": meta, "behaviors": behaviors}


def get_behavior(behavior_id: str, path: Path = REGISTRY_PATH) -> dict:
    reg = load_registry(path)
    if behavior_id not in reg["behaviors"]:
        raise RegistryError(
            f"unknown behavior {behavior_id}; registry has "
            f"{sorted(reg['behaviors'])}")
    return reg["behaviors"][behavior_id]


if __name__ == "__main__":
    reg = load_registry()
    print(f"registry ok: schema {reg['meta']['schema_version']}, "
          f"block {reg['meta']['locator_block']}, "
          f"{len(reg['behaviors'])} behaviors")
    for bid, b in sorted(reg["behaviors"].items()):
        print(f"  {bid}  {b['behavior']:<12} {b['locator']}")
