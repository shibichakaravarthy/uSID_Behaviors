import json
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[3] / "data"

PATH_FILE      = DATA_DIR / "best_paths.json"
INVENTORY_FILE = DATA_DIR / "usid_inventory.json"
OUTPUT_FILE    = DATA_DIR / "usid_policy.json"

USID_LOCATOR = "fcbb:3000"
# uSID block is /32 (2 × 16-bit groups) and each node-ID occupies 16 bits.
# An IPv6 address has 8 × 16-bit groups = 128 bits total.
# Groups available for uSIDs = 8 - 2 = 6.
MAX_USID_COUNT = 6
BLOCK_GROUPS   = 2   # number of 16-bit groups consumed by USID_LOCATOR
IPV6_GROUPS    = 8   # total 16-bit groups in a 128-bit IPv6 address


class USIDSynthesizer:

    def __init__(self):
        self.inventory = self.load_inventory()

    def load_inventory(self):
        with open(INVENTORY_FILE) as f:
            return json.load(f)

    def load_path(self):
        with open(PATH_FILE) as f:
            return json.load(f)

    def build_usid(self, path, source=None):
        """
        Construct the uSID container for the given ordered node list.

        The source (ingress encapsulating) node is excluded: it installs the
        encap route but its own SID does not appear as a waypoint.
        Nodes absent from the inventory (switches, CE routers, hosts) are
        silently omitted — they have no SRv6 locator and cannot carry a SID.
        Raises ValueError if the resulting container would exceed MAX_USID_COUNT.
        """
        segments = []
        for node in path:
            if source and node == source:
                continue   # encapsulating node — not a waypoint in the SID list
            node_id = self.inventory.get(node)
            if node_id is None:
                continue
            segments.append(node_id)

        if not segments:
            return None, 0

        if len(segments) > MAX_USID_COUNT:
            raise ValueError(
                f"Path requires {len(segments)} uSIDs but container limit is "
                f"{MAX_USID_COUNT}.  Split into multiple SRv6 policies."
            )

        # Only append :: when the address is shorter than 128 bits.
        # With 6 segments: 2 + 6 = 8 groups = 128 bits — :: would overflow.
        # With <6 segments: :: fills the remaining zero groups correctly.
        total_groups = BLOCK_GROUPS + len(segments)
        suffix = "::" if total_groups < IPV6_GROUPS else ""
        usid = USID_LOCATOR + ":" + ":".join(segments) + suffix
        return usid, len(segments)

    def create_policy(self):
        best_path = self.load_path()
        source = best_path.get("source")
        usid, usid_count = self.build_usid(best_path["path"], source=source)

        return {
            "source":      best_path["source"],
            "destination": best_path["destination"],
            "path":        best_path["path"],
            "cost":        best_path["cost"],
            "usid":        usid,
            # usid_count = actual SRv6 segment count (excludes non-SRv6 nodes).
            # Previously this was len(path), which counted all hops including
            # switches and CE routers that have no SRv6 locator.
            "usid_count":  usid_count,
        }

    def save(self, policy):
        with open(OUTPUT_FILE, "w") as f:
            json.dump(policy, f, indent=2)


def run():
    synthesizer = USIDSynthesizer()
    policy = synthesizer.create_policy()
    synthesizer.save(policy)
    print(json.dumps(policy, indent=2))


if __name__ == "__main__":
    run()
