#!/usr/bin/env python3
"""Tests for Stage 1's classification of the three lab variants.

The mode is what a comparison keys on: it decides which SRH contract Stage 3
holds a hop to, and which two runs are worth placing side by side. Getting it
wrong is worse than not having it, because a plan would then assert a variant it
does not describe. These tests run the classifier against the three real
topologies in the repository, and against hand-built configurations for the
disagreements a half-provisioned lab produces.

Run:  python3 scripts/tests/test_mode.py
"""

import sys
import unittest
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parents[1]
_ROOT = _SCRIPTS.parent
sys.path.insert(0, str(_SCRIPTS))
sys.path.insert(0, str(_SCRIPTS / "stage1"))

import info_collector as stage1  # noqa: E402

TOPOLOGIES = {
    "usid": _ROOT / "topology" / "uSID.yml",
    "srv6": _ROOT / "topology" / "SRv6_lab.yml",
    "ipv6": _ROOT / "topology" / "IPv6 only.yml",
}
CATALOGUE = _SCRIPTS / "stage1" / "behaviour_catalogue.yaml"


def _plan(variant):
    return stage1.build_plan(TOPOLOGIES[variant], CATALOGUE)


@unittest.skipUnless(all(p.exists() for p in TOPOLOGIES.values()) and CATALOGUE.exists(),
                     "needs the three lab topologies and the behaviour catalogue")
class ClassifiesTheRealLabs(unittest.TestCase):
    """One collector, three variants - the point of making Stage 1 mode-aware."""

    def test_usid_lab(self):
        mode = _plan("usid")["environment"]["mode"]
        self.assertEqual(mode["name"], "usid")
        self.assertEqual(mode["encoding"], "NEXT-CSID")
        self.assertGreater(mode["compressed_localsids"], 0)
        self.assertGreater(mode["usid_locators_declared"], 0)
        self.assertNotIn("inconsistency", mode)

    def test_srv6_lab(self):
        mode = _plan("srv6")["environment"]["mode"]
        self.assertEqual(mode["name"], "srv6")
        self.assertEqual(mode["encoding"], "uncompressed")
        self.assertGreater(mode["locators_declared"], 0)
        self.assertEqual(mode["usid_locators_declared"], 0)

    def test_ipv6_lab(self):
        mode = _plan("ipv6")["environment"]["mode"]
        self.assertEqual(mode["name"], "ipv6")
        self.assertIsNone(mode["encoding"])
        self.assertEqual(mode["locators_declared"], 0)

    def test_the_three_variants_are_distinguished(self):
        names = {v: _plan(v)["environment"]["mode"]["name"] for v in TOPOLOGIES}
        self.assertEqual(names, {"usid": "usid", "srv6": "srv6", "ipv6": "ipv6"})

    def test_the_variants_describe_the_same_topology(self):
        # A mode comparison is only meaningful across labs that differ in their
        # network programming and nothing else. If this ever fails, the
        # comparison has acquired a confound.
        shapes = {}
        for variant in TOPOLOGIES:
            topology = _plan(variant)["environment"]["topology"]
            shapes[variant] = (topology["node_count"], topology["link_count"])
        self.assertEqual(len(set(shapes.values())), 1, shapes)

    def test_the_srv6_lab_is_fully_provisioned(self):
        # Every router that declares a locator also installs a local SID for it.
        # This lab was previously half-provisioned - several deployment scripts
        # were empty or absent - so the assertion is that the gap stayed closed,
        # not merely that the classifier ran.
        plan = _plan("srv6")
        mode = plan["environment"]["mode"]
        self.assertNotIn("inconsistency", mode)
        self.assertEqual(len(plan["environment"]["srv6"]["localsids"]),
                         mode["locators_declared"])


class ClassifiesFromDeclaredIntent(unittest.TestCase):
    """The classifier reads configuration, not filenames or directory names."""

    def setUp(self):
        self.catalogue, _t, _a, _e = stage1.load_catalogue(CATALOGUE)

    def _routers(self, count, locator=None):
        routers = {}
        for index in range(count):
            router = {"protocols": ["isis"]}
            if locator is not None:
                router["locator"] = dict(locator)
            routers["R" + str(index)] = router
        return routers

    def _localsids(self, behaviour, count=2):
        localsids = {}
        for index in range(count):
            localsids["R" + str(index)] = {
                "source": "x.sh",
                "localsids": [{"sid": "fcbb:3000::/48", "behaviour": behaviour}],
            }
        return localsids

    def test_no_locator_anywhere_is_the_ipv6_baseline(self):
        mode = stage1.derive_mode(self._routers(5), {}, self.catalogue)
        self.assertEqual(mode["name"], "ipv6")

    def test_compressed_local_sids_make_it_usid(self):
        mode = stage1.derive_mode(
            self._routers(3, {"prefix": "fcbb:3000:1::/48", "block_len": 32,
                              "node_len": 16, "behavior": "usid"}),
            self._localsids("uN"),
            self.catalogue,
        )
        self.assertEqual(mode["name"], "usid")
        self.assertEqual(mode["encoding"], "NEXT-CSID")

    def test_uncompressed_local_sids_make_it_srv6(self):
        mode = stage1.derive_mode(
            self._routers(3, {"prefix": "fc00:2000:1::/48"}),
            self._localsids("End"),
            self.catalogue,
        )
        self.assertEqual(mode["name"], "srv6")
        self.assertEqual(mode["encoding"], "uncompressed")

    def test_a_usid_locator_with_no_compressed_sid_is_flagged(self):
        # The control plane announces uSID; the data plane installs plain End.
        # The lab converges and then forwards uncompressed.
        mode = stage1.derive_mode(
            self._routers(3, {"prefix": "fcbb:3000:1::/48", "block_len": 32,
                              "node_len": 16, "behavior": "usid"}),
            self._localsids("End"),
            self.catalogue,
        )
        self.assertEqual(mode["name"], "srv6")
        self.assertIn("inconsistency", mode)
        self.assertIn("announces uSID", mode["inconsistency"])

    def test_a_locator_with_no_local_sid_at_all_is_flagged(self):
        # Every router announces a locator and nothing installs a SID for any of
        # them: the lab converges and then runs no program whatsoever.
        mode = stage1.derive_mode(
            self._routers(3, {"prefix": "fc00:2000:1::/48"}),
            {},
            self.catalogue,
        )
        self.assertIn("inconsistency", mode)
        self.assertIn("no provisioning script installs a single local SID",
                      mode["inconsistency"])

    def test_partial_provisioning_is_reported_as_partial(self):
        # Half the scripts install a SID and half do not. This must not be
        # described as the total-absence case above: SIDs *are* installed and a
        # program does execute, just not on every node that advertises a locator.
        # Naming the silent nodes is the whole value of the check.
        mode = stage1.derive_mode(
            self._routers(4, {"prefix": "fc00:2000:1::/48"}),
            self._localsids("End", count=2),          # R0, R1 only
            self.catalogue,
            provisioning_nodes=["R0", "R1", "R2", "R3"],
        )
        self.assertEqual(mode["name"], "srv6")
        self.assertIn("inconsistency", mode)
        message = mode["inconsistency"]
        # The nodes that install nothing are named ...
        self.assertIn("R2", message)
        self.assertIn("R3", message)
        # ... and the message does not claim nothing was installed anywhere.
        self.assertNotIn("no provisioning script installs a single local SID",
                         message)

    def test_compressed_sids_without_a_usid_locator_are_flagged(self):
        mode = stage1.derive_mode(
            self._routers(3, {"prefix": "fcbb:3000:1::/48", "block_len": 32,
                              "node_len": 16}),
            self._localsids("uN"),
            self.catalogue,
        )
        self.assertEqual(mode["name"], "usid")
        self.assertIn("inconsistency", mode)
        self.assertIn("no locator declares", mode["inconsistency"])


class LocatorParsing(unittest.TestCase):
    """An uncompressed locator declares no block-len; it is still a locator."""

    def _parse(self, text):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as handle:
            handle.write(text)
            path = Path(handle.name)
        try:
            return stage1.parse_frr_config(path)
        finally:
            path.unlink()

    def test_reads_a_usid_locator(self):
        parsed = self._parse(
            "segment-routing\n srv6\n  locators\n   locator loc1\n"
            "    prefix fcbb:3000:1::/48 block-len 32 node-len 16\n"
            "    behavior usid\n   exit\n")
        self.assertEqual(parsed["locator"]["prefix"], "fcbb:3000:1::/48")
        self.assertEqual(parsed["locator"]["block_len"], 32)
        self.assertEqual(parsed["locator"]["node_len"], 16)
        self.assertEqual(parsed["locator"]["behavior"], "usid")

    def test_reads_an_uncompressed_locator_without_lengths(self):
        # This is the form configs/SRv6/*.conf actually use. Requiring block-len
        # made every one of them invisible, and a lab of invisible locators read
        # as plain IPv6.
        parsed = self._parse(
            "segment-routing\n srv6\n  locators\n   locator loc1\n"
            "    prefix fc00:2000:1::/48\n   exit\n")
        self.assertIsNotNone(parsed["locator"])
        self.assertEqual(parsed["locator"]["prefix"], "fc00:2000:1::/48")
        self.assertNotIn("block_len", parsed["locator"])

    def test_locator_block_falls_back_to_the_prefix_without_a_block_length(self):
        routers = {"R1": {"locator": {"prefix": "fc00:2000:1::/48"}}}
        self.assertEqual(stage1.derive_locator_block(routers), "fc00:2000:1::/48")

    def test_locator_block_is_the_supernet_when_a_block_length_is_declared(self):
        routers = {"R1": {"locator": {"prefix": "fcbb:3000:1::/48", "block_len": 32}}}
        self.assertEqual(stage1.derive_locator_block(routers), "fcbb:3000::/32")


class ProvisioningBindDiscovery(unittest.TestCase):
    """Scripts are found by what they are, not by where a lab mounts them."""

    def test_finds_the_usid_lab_mount_point(self):
        node = {"binds": ["../deployment/usid/R1.sh:/deployment/usid/R1.sh"]}
        self.assertEqual(stage1.find_provisioning_bind(node),
                         "../deployment/usid/R1.sh")

    def test_finds_the_srv6_lab_mount_point(self):
        # A different container-side directory entirely. The old marker-based
        # lookup returned None here, which is why the SRv6 lab collected no
        # local SIDs even once its scripts are written.
        node = {"binds": ["../deployment/srv6_bash/R1.sh:/bash/srv6_bash/R1.sh"]}
        self.assertEqual(stage1.find_provisioning_bind(node),
                         "../deployment/srv6_bash/R1.sh")

    def test_ignores_configuration_binds(self):
        node = {"binds": [
            "../configs/Ipv6/R1.conf:/etc/frr/frr.conf",
            "../configs/Ipv6/daemons:/etc/frr/daemons",
        ]}
        self.assertIsNone(stage1.find_provisioning_bind(node))

    def test_handles_a_node_with_no_binds(self):
        self.assertIsNone(stage1.find_provisioning_bind({}))
        self.assertIsNone(stage1.find_provisioning_bind({"binds": None}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
