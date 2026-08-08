#!/usr/bin/env python3
"""Tests for the preflight checks that do not need a running lab.

The lab-facing checks are exercised by running the tool; what is pinned here is
the reasoning underneath them, because that is where a check can be wrong in a
way that is invisible - a matcher that reports a SID as installed when the node
merely learned the prefix by IS-IS would turn preflight into a rubber stamp.

Run:  python3 scripts/tests/test_preflight.py
"""

import sys
import tempfile
import unittest
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parents[1]
_ROOT = _SCRIPTS.parent
for _path in (_SCRIPTS, _SCRIPTS / "stage1", _SCRIPTS / "stage2", _SCRIPTS / "setup"):
    sys.path.insert(0, str(_path))

import preflight  # noqa: E402

# What R1 actually holds: its neighbours' locators, learned by IS-IS, and no
# local SID of its own. Taken from the running lab.
LEARNED_ONLY = [
    "fcbb:3000:2::/48 nhid 29 via fe80::a8c1:abff:fe4b:8707 dev eth2 proto isis metric 20",
    "fcbb:3000:1::/48 nhid 31 via fe80::a8c1:abff:fee0:e54d dev eth3 proto isis metric 20",
    "fc00:1000:1101::/64 nhid 20 via fe80::a8c1:abff:fe9f:69e9 dev eth1 proto isis metric 20",
]

INSTALLED = [
    "fcbb:3000:1::/48  encap seg6local action End.X nh6 fc00:1000:208::2 "
    "flavors next-csid lblen 32 nflen 16 dev eth4 metric 1024",
    "fc00:1000:1213::10 encap seg6 mode encap segs 1 [ fcbb:3000:1:7:8:10:100:: ] dev eth2",
]


class RouteMatching(unittest.TestCase):

    def test_a_learned_prefix_is_not_an_installed_local_sid(self):
        # The failure this guards against. R1 learns fcbb:3000:1::/48 by IS-IS
        # in the lab's own recorded state; a matcher that only asked whether the
        # prefix appeared in the table would call the SID installed and pass a
        # lab that programs nothing.
        self.assertIsNone(
            preflight._route_for(LEARNED_ONLY, "fcbb:3000:1::/48", "seg6local"))

    def test_finds_an_installed_local_sid(self):
        entry = preflight._route_for(INSTALLED, "fcbb:3000:1::/48", "seg6local")
        self.assertIsNotNone(entry)
        self.assertIn("action End.X", entry)

    def test_finds_a_policy_route(self):
        entry = preflight._route_for(INSTALLED, "fc00:1000:1213::10/128", "encap seg6 ")
        self.assertIsNotNone(entry)
        self.assertIn("mode encap", entry)

    def test_matches_with_or_without_a_prefix_length(self):
        # The plan may declare fcbb:3000:11:100::/128 where the kernel prints
        # the bare address, and either spelling must find the same route.
        entries = ["fcbb:3000:11:100:: encap seg6local action End.DX6 nh6 fc00::2 dev eth1"]
        self.assertIsNotNone(
            preflight._route_for(entries, "fcbb:3000:11:100::/128", "seg6local"))
        self.assertIsNotNone(
            preflight._route_for(entries, "fcbb:3000:11:100::", "seg6local"))

    def test_does_not_match_a_different_destination(self):
        self.assertIsNone(
            preflight._route_for(INSTALLED, "fcbb:3000:9::/48", "seg6local"))

    def test_does_not_match_the_encapsulation_of_another_route(self):
        # Two entries, only one of which carries the encapsulation. Asking about
        # the other must not be satisfied by its neighbour.
        entries = [
            "fcbb:3000:2::/48 nhid 29 via fe80::1 dev eth2 proto isis",
            "fcbb:3000:1::/48 encap seg6local action End flavors next-csid dev eth4",
        ]
        self.assertIsNone(preflight._route_for(entries, "fcbb:3000:2::/48", "seg6local"))

    def test_ignores_an_empty_destination(self):
        self.assertIsNone(preflight._route_for(INSTALLED, None, "seg6local"))
        self.assertIsNone(preflight._route_for(INSTALLED, "", "seg6local"))


class Severity(unittest.TestCase):

    def test_worst_of_nothing_is_pass(self):
        self.assertEqual(preflight.worst([]), preflight.PASS)

    def test_fail_outranks_warn_outranks_pass(self):
        self.assertEqual(preflight.worst([preflight.PASS, preflight.WARN]), preflight.WARN)
        self.assertEqual(
            preflight.worst([preflight.PASS, preflight.WARN, preflight.FAIL]),
            preflight.FAIL)
        self.assertEqual(preflight.worst([preflight.PASS, preflight.PASS]), preflight.PASS)


class DeclaredFiles(unittest.TestCase):
    """The check that would have caught the empty srv6_bash scripts."""

    def _topology(self, directory, binds):
        path = Path(directory) / "lab.yml"
        lines = ["name: t", "topology:", "  nodes:", "    R1:", "      binds:"]
        for bind in binds:
            lines.append("        - " + bind)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

    def test_an_empty_bind_is_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "R1.sh"
            script.write_text("", encoding="utf-8")
            path = self._topology(directory, ["R1.sh:/deployment/R1.sh"])
            check = preflight.check_declared_files(preflight.read_topology(path), path)

        self.assertEqual(check.status, preflight.FAIL)
        self.assertIn("empty file", check.summary)
        self.assertIn("program nothing", check.summary)

    def test_a_missing_bind_is_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._topology(directory, ["absent.sh:/deployment/absent.sh"])
            check = preflight.check_declared_files(preflight.read_topology(path), path)

        self.assertEqual(check.status, preflight.FAIL)
        self.assertIn("does not exist", check.summary)

    def test_a_populated_bind_passes(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "R1.sh"
            script.write_text("ip -6 route add fcbb:3000:1::/48 ...\n", encoding="utf-8")
            path = self._topology(directory, ["R1.sh:/deployment/R1.sh"])
            check = preflight.check_declared_files(preflight.read_topology(path), path)

        self.assertEqual(check.status, preflight.PASS)


@unittest.skipUnless((_ROOT / "topology" / "SRv6_lab.yml").exists(),
                     "needs the SRv6 lab topology")
class AgainstTheRealTopologies(unittest.TestCase):

    def test_the_srv6_lab_declares_no_empty_or_missing_file(self):
        # deployment/srv6_bash/R3.sh was zero bytes and R2/R4/R5/R6/R9 had no
        # script at all, so the lab mounted cleanly and programmed nothing. Now
        # that every locator is provisioned, this guards the repair: an empty or
        # absent script here means the SRv6 comparison arm has silently rotted
        # back to announcing locators no node can act on.
        #
        # The detection itself is covered synthetically above; this is about the
        # real lab's state.
        path = _ROOT / "topology" / "SRv6_lab.yml"
        check = preflight.check_declared_files(preflight.read_topology(path), path)
        self.assertEqual(check.status, preflight.PASS, check.summary)

    def test_the_usid_lab_declares_no_empty_or_missing_file(self):
        path = _ROOT / "topology" / "uSID.yml"
        check = preflight.check_declared_files(preflight.read_topology(path), path)
        self.assertEqual(check.status, preflight.PASS, check.summary)

    def test_reads_a_topology_carrying_a_second_yaml_document(self):
        # uSID.yml holds the fiber model in a second document. Reading only the
        # first is what the topology reader is for.
        path = _ROOT / "topology" / "uSID.yml"
        document = preflight.read_topology(path)
        self.assertEqual(document["name"], "uSID-lab")
        self.assertGreater(len(document["topology"]["nodes"]), 20)


if __name__ == "__main__":
    unittest.main(verbosity=2)
