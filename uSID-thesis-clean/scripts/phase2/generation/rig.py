"""generation/rig.py — declarative model of the BVE rig.

Mirrors topology/behavior_lab.clab.yml (keep in sync). The generators read
this model instead of parsing the clab file, so every generated experiment
carries an explicit, self-contained picture of the environment it assumes.
"""

RIG = {
    "lab_name": "bve",
    "lab_prefix": "clab-bve-",
    "topology_file": "topology/behavior_lab.clab.yml",
    "image": "frr-usid:10.6.0",
    "roles": {
        "tester": "traffic injection",
        "dut": "behavior under test",
        "helper": "downstream next-hop",
        "sink": "inner-packet destination",
    },
    "nodes": {
        "tester": {"interfaces": {"eth1": {"ipv6": "2001:db8:100::10/64",
                                           "peer": "dut:eth1"}}},
        "dut": {"interfaces": {"eth1": {"ipv6": "2001:db8:100::1/64",
                                        "peer": "tester:eth1"},
                               "eth2": {"ipv6": "2001:db8:101::1/64",
                                        "peer": "helper:eth1"}}},
        "helper": {"interfaces": {"eth1": {"ipv6": "2001:db8:101::2/64",
                                           "peer": "dut:eth2"},
                                  "eth2": {"ipv6": "2001:db8:102::1/64",
                                           "peer": "sink:eth1"}},
                   "loopback": "fcbb:3000:2::/128"},
        "sink": {"interfaces": {"eth1": {"ipv6": "2001:db8:102::2/64",
                                         "peer": "helper:eth2"}}},
    },
    # Where the behavior executes and where evidence is collected.
    "dut": {
        "node": "dut",
        "ingress_iface": "eth1",   # tester-facing; seg6local dev binding
        "egress_iface": "eth2",    # helper-facing
    },
    "injection": {"node": "tester", "iface": "eth1"},
    "capture_points": ["dut:eth1", "dut:eth2"],
    "addresses": {
        "tester": "2001:db8:100::10",
        "dut_ingress": "2001:db8:100::1",
        "dut_egress": "2001:db8:101::1",
        "helper_upstream": "2001:db8:101::2",
        "helper_next_usid": "fcbb:3000:2::",
        "sink": "2001:db8:102::2",
    },
    "required_sysctls": {
        "net.ipv6.conf.all.forwarding": "1",
        "net.ipv6.conf.all.seg6_enabled": "1",
        "net.ipv6.conf.eth1.seg6_enabled": "1",
    },
}
