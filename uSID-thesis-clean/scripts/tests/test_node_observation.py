#!/usr/bin/env python3
"""Tests for the per-node observation extension to Stage 2.

Two claims are worth defending here, and neither needs a laboratory.

The first is that the extension adapts. The evidence a node is asked for is
derived from the observation plan, so the same code has to ask an SRv6 node
about locators, ask an IPv6-only node nothing of the kind, and ask about
whichever routing protocol the plan happens to name. These tests build the
questions from real plans for all three lab variants and check what was and was
not asked.

The second is that the counters mean what the evidence says they mean. A
counter that wrapped, an interface that appeared mid-run, or a kernel that
prints its columns in a different order would each turn a plausible number into
a wrong one, so the parser reads its columns by name and the difference refuses
to report anything it cannot justify.

Run:  python3 scripts/tests/test_node_observation.py
"""

import sys
import unittest
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parents[1]
_ROOT = _SCRIPTS.parent
sys.path.insert(0, str(_SCRIPTS))
sys.path.insert(0, str(_SCRIPTS / "stage1"))
sys.path.insert(0, str(_SCRIPTS / "stage2"))

import info_collector as stage1  # noqa: E402
import node_collector  # noqa: E402
import node_profile  # noqa: E402
from journey_builder import PlanError, build_journeys  # noqa: E402

TOPOLOGIES = {
    "usid": _ROOT / "topology" / "uSID.yml",
    "srv6": _ROOT / "topology" / "SRv6_lab.yml",
    "ipv6": _ROOT / "topology" / "IPv6 only.yml",
}
CATALOGUE = _SCRIPTS / "stage1" / "behaviour_catalogue.yaml"

HAVE_LABS = all(path.exists() for path in TOPOLOGIES.values()) and CATALOGUE.exists()


def _plan(variant):
    return stage1.build_plan(TOPOLOGIES[variant], CATALOGUE)


def _journeys(plan):
    # The IPv6-only lab declares no experiments, and that is a valid plan to
    # profile: it is what an experiment with no SRv6 program looks like.
    try:
        return build_journeys(plan)
    except PlanError:
        return []


def _questions(profile):
    labels = []
    for question in node_collector.control_plane_questions(profile):
        labels.append(question[3])
    return labels


# A real `ip -s -d link show` reply, kept verbatim so the parser is tested
# against the spacing and column headings the kernel actually prints.
INTERFACE_LISTING = """\
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    RX:  bytes packets errors dropped  missed   mcast
             0       0      0       0       0       0
    TX:  bytes packets errors dropped carrier collsns
             0       0      0       0       0       0
1211: eth1@if1210: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9500 qdisc noqueue state UP mode DEFAULT group default
    link/ether aa:c1:ab:23:44:f0 brd ff:ff:ff:ff:ff:ff link-netnsid 4
    RX:  bytes packets errors dropped  missed   mcast
      27965605    4164      0       0       0       0
    TX:  bytes packets errors dropped carrier collsns
      27968732    4184      0       1       0       0
    altname clab-o-aa08e611675e3f7d
"""


@unittest.skipUnless(HAVE_LABS, "needs the three lab topologies and the behaviour catalogue")
class AsksWhatThePlanJustifies(unittest.TestCase):
    """The question set is derived, so it differs between the variants."""

    def test_an_srv6_node_is_asked_about_locators(self):
        plan = _plan("usid")
        profiles = node_profile.build_node_profiles(plan, _journeys(plan))

        asked_somewhere = False
        for node in profiles:
            if not profiles[node].srv6:
                continue
            asked = _questions(profiles[node])
            self.assertIn("show segment-routing srv6 locator", asked)
            asked_somewhere = True

        self.assertTrue(asked_somewhere, "the uSID plan declares no SRv6 node")

    def test_a_node_without_srv6_is_not_asked_about_it(self):
        plan = _plan("ipv6")
        profiles = node_profile.build_node_profiles(plan, _journeys(plan))

        self.assertTrue(profiles, "the IPv6-only plan profiles no nodes")
        for node in profiles:
            self.assertFalse(profiles[node].srv6)
            for command in _questions(profiles[node]):
                self.assertNotIn("segment-routing", command)

    def test_the_protocol_questions_follow_the_plan(self):
        # The plan names the protocol; the collector spells the command from
        # that name rather than from a list of its own.
        profile = node_profile.NodeProfile("anything")
        profile.protocols = ("ospf6",)
        profile.config_source = "somewhere.conf"

        asked = _questions(profile)
        self.assertIn("show ospf6 neighbor", asked)
        self.assertIn("show ipv6 route ospf6", asked)
        self.assertNotIn("show isis neighbor", asked)

    def test_a_node_with_no_configuration_is_asked_nothing(self):
        profile = node_profile.NodeProfile("bridge-or-host")
        self.assertEqual(_questions(profile), [])


@unittest.skipUnless(HAVE_LABS, "needs the three lab topologies and the behaviour catalogue")
class ProfilesEachVariant(unittest.TestCase):
    """The same code describes three labs, because it reads all three plans."""

    def test_the_compressed_lab_reports_a_carrier_capacity(self):
        lab = node_profile.lab_profile(_plan("usid"))
        self.assertEqual(lab["encoding"], "NEXT-CSID")
        # floor((128 - 32) / 16) - the geometry the routers declare, not a
        # constant written into the framework.
        self.assertEqual(lab["carrier_capacity"], 6)

    def test_the_uncompressed_lab_reports_no_carrier_capacity(self):
        lab = node_profile.lab_profile(_plan("srv6"))
        self.assertEqual(lab["encoding"], "uncompressed")
        self.assertIsNone(lab["carrier_capacity"])

    def test_path_nodes_are_profiled_in_the_order_traffic_met_them(self):
        plan = _plan("usid")
        journeys = _journeys(plan)
        self.assertTrue(journeys, "the uSID plan builds no journeys")

        profiles = node_profile.build_node_profiles(plan, journeys)
        on_path = []
        for node in profiles:
            if profiles[node].on_path:
                on_path.append(node)

        expected = []
        for hop in journeys[0].hops:
            if hop["node"] not in expected:
                expected.append(hop["node"])

        self.assertEqual(on_path[:len(expected)], expected)

    def test_a_node_no_journey_reaches_is_still_profiled(self):
        plan = _plan("usid")
        profiles = node_profile.build_node_profiles(plan, _journeys(plan))

        off_path = []
        for node in profiles:
            if not profiles[node].on_path:
                off_path.append(node)

        self.assertTrue(off_path, "every node is on a path; nothing to check")
        for node in off_path:
            self.assertIn(node_profile.OFF_PATH_ROLE, profiles[node].roles)

    def test_a_headend_is_labelled_from_its_declared_policy(self):
        plan = _plan("usid")
        profiles = node_profile.build_node_profiles(plan, _journeys(plan))

        labelled = 0
        for node in profiles:
            if profiles[node].policies:
                self.assertIn(node_profile.HEADEND_ROLE, profiles[node].roles)
                labelled = labelled + 1

        self.assertTrue(labelled, "no node in the uSID plan declares a policy")


class ComputesCarrierCapacity(unittest.TestCase):
    """RFC 9800 floor((128 - LBL) / LNFL), and nothing when it does not apply."""

    def test_the_standard_geometry(self):
        self.assertEqual(node_profile.carrier_capacity("NEXT-CSID", 32, 16), 6)

    def test_a_wider_block_carries_fewer_sids(self):
        self.assertEqual(node_profile.carrier_capacity("NEXT-CSID", 48, 16), 5)

    def test_an_uncompressed_encoding_has_no_carrier(self):
        self.assertIsNone(node_profile.carrier_capacity("uncompressed", 32, 16))

    def test_an_unstated_geometry_gives_no_answer(self):
        self.assertIsNone(node_profile.carrier_capacity("NEXT-CSID", None, 16))
        self.assertIsNone(node_profile.carrier_capacity("NEXT-CSID", 32, None))
        self.assertIsNone(node_profile.carrier_capacity(None, 32, 16))


class ReadsInterfaceCounters(unittest.TestCase):
    """The columns are read by name, because their order is not guaranteed."""

    def setUp(self):
        self.interfaces = node_collector.parse_interface_stats(INTERFACE_LISTING)

    def test_every_interface_is_found(self):
        self.assertEqual(sorted(self.interfaces.keys()), ["eth1", "lo"])

    def test_the_peer_suffix_is_not_part_of_the_name(self):
        # "eth1@if1210" is one interface, not an interface called "eth1@if1210".
        self.assertIn("eth1", self.interfaces)

    def test_the_counters_are_read_against_their_own_headings(self):
        eth1 = self.interfaces["eth1"]
        self.assertEqual(eth1["rx_bytes"], "27965605")
        self.assertEqual(eth1["rx_packets"], "4164")
        self.assertEqual(eth1["tx_packets"], "4184")
        self.assertEqual(eth1["tx_dropped"], "1")
        self.assertEqual(eth1["rx_dropped"], "0")

    def test_the_link_attributes_are_kept(self):
        eth1 = self.interfaces["eth1"]
        self.assertEqual(eth1["mtu"], "9500")
        self.assertEqual(eth1["state"], "UP")

    def test_output_that_is_not_a_listing_yields_nothing(self):
        self.assertEqual(node_collector.parse_interface_stats(""), {})
        self.assertEqual(node_collector.parse_interface_stats("command not found"), {})


class DifferencesCounters(unittest.TestCase):
    """A difference is only reported when it can be justified."""

    def test_the_ordinary_case(self):
        before = {"rx_packets": "100"}
        after = {"rx_packets": "125"}
        self.assertEqual(node_collector.counter_delta(before, after, "rx_packets"), 25)

    def test_a_missing_baseline_is_not_a_zero(self):
        self.assertIsNone(node_collector.counter_delta({}, {"rx_packets": "5"}, "rx_packets"))
        self.assertIsNone(node_collector.counter_delta(None, {"rx_packets": "5"}, "rx_packets"))

    def test_a_counter_that_went_backwards_is_not_reported(self):
        # A wrapped counter, or an interface recreated mid-run, gives a
        # negative difference. That is not a measurement.
        before = {"rx_packets": "500"}
        after = {"rx_packets": "3"}
        self.assertIsNone(node_collector.counter_delta(before, after, "rx_packets"))

    def test_a_value_that_is_not_a_number_is_not_guessed_at(self):
        before = {"rx_packets": "-"}
        after = {"rx_packets": "12"}
        self.assertIsNone(node_collector.counter_delta(before, after, "rx_packets"))


class RecognisesAnUnsupportedFrrCommand(unittest.TestCase):
    """vtysh exits 0 for a command it did not understand, so text is checked."""

    def test_an_unknown_command_is_a_rejection(self):
        self.assertTrue(node_collector._frr_rejected("% Unknown command: show nothing\n"))

    def test_an_incomplete_command_is_a_rejection(self):
        self.assertTrue(node_collector._frr_rejected("% Command incomplete: show x\n"))

    def test_a_real_answer_is_not_a_rejection(self):
        self.assertFalse(node_collector._frr_rejected("Locator:\nName   Prefix\n"))

    def test_an_empty_answer_is_not_a_rejection(self):
        # A node that correctly reports it has no locators answered the
        # question; that is not the same as not understanding it.
        self.assertFalse(node_collector._frr_rejected(""))
        self.assertFalse(node_collector._frr_rejected("\n\n"))

    def test_a_percent_sign_later_in_the_output_is_not_a_rejection(self):
        answer = "Memory statistics\n% Unknown command appears in this data line\n"
        self.assertFalse(node_collector._frr_rejected(answer))


if __name__ == "__main__":
    unittest.main(verbosity=2)
