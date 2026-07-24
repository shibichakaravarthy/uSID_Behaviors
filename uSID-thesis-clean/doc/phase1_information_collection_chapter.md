# Chapter Y — Phase 1: Information Collection and Platform Readiness

## Y.1 Terminological Note

Three numbering schemes coexist in this thesis and should not be confused. The **research phases** (Phase 1, Phase 2, Phase 3) are the top-level stages of the overall methodology: Phase 1 establishes and validates the platform, while Phases 2 and 3 (implemented under'scripts/phase2' and'scripts/phase3') observe and analyse SRv6 forwarding behaviour at runtime. Within Phase 1, the platform-readiness gate is divided into **validation stages A, B, and C**, which are labelled rather than numbered to avoid confusion with the research phases. Finally, the observation-toolchain audit component of Phase 1 is internally labelled **Stage 4** in its own source code ('observer.py', constant 'PHASE = 4') to maintain consistency with an earlier chapter's six-phase validation narrative (infrastructure, control-plane, data-plane, observation-infrastructure, reproducibility, framework-verification), of which Phase 1 as implemented realises the first four. This chapter refers to code as "Stage A/B/C" and "Stage 4" throughout, while "Phase 1" is reserved for the entire research phase.

This chapter documents three source files and one data artefact, all under `scripts/phase1/`:

| File | Role |
|---|---|
| `info_collector.py` | Extracts the *declared* configuration of the lab from static sources |
| `validator.py` | Compares declared configuration against *live* deployed state (Stages A/B/C) |
| `observer.py` | Audits the *observation toolchain* itself over stored packet captures (Stage 4) |
| `observation_plan.json` | A hand-authored, richer specification of the experiment (topology, routers, expected per-hop SRv6 rewrites, capture points) consumed by `observer.py` and by the traffic-generation/capture module of the execution phase |

---

## Y.2 Purpose of the Phase

### Y.2.1 The problem this phase solves

There is only evidence worth in an SRv6 behavioural experiment if two conditions are true regardless of the behaviour being studied. First, the platform where the experiment takes place must be in the state that the experimenter thinks it is in. This means that the correct containers must be present, the correct interfaces must be up, the correct addresses must be assigned, the control plane must have connected, and the correct SRv6 LocalSIDs must be installed in the kernel. Second, the equipment used to watch the experiment must be reliable. Packet captures must include all fields that will be talked about in later chapters, such as the IPv6 Destination Address and the Segment Routing Header's Segments. Left and segment list must be able to be decoded, and every tool that reads them must be able to decode them the same way.

Phase 1 only fixes these two issues. In addition, it doesn't imitate SRv6 forwarding, figure out expected routes from scratch, or check to see if an SRv6 behaviour worked as expected. This narrow goal guides every design choice in the three modules that follow. The module docstring for `info_collector.py` makes the discipline clear: it "does no routing computation, no traffic simulation, and no packet planning" and "answers only one question: What was configured?" The docstring for `validator.py` is also clear: it is "a quality gate for the experiment, not part of the experiment itself." The docstring for `observer.py` does the same thing for the observation toolchain: "No conclusion about SRv6 behaviour is drawn here; the packets only exercise the instruments."

### Y.2.2 Why this phase is necessary

Before writing a statement in **Phase 2** or **Phase 3**, such as "Node R7 changed the IPv6 Destination Address from `fcbb:3000:7:6:10:300::` to `fcbb:3000:6:10:300::`," we must first verify that this observation is correct instead of assuming it is true. During **Phase 1**, the Linux kernel on **R7** is checked to confirm that the correct LocalSID is installed, the packet path is verified to ensure it reached **R7** through the expected **IS-IS** route, and the packet capture is validated to confirm that the IPv6 header was captured and decoded correctly. By verifying these conditions in advance, the observations made in **Phase 2** and **Phase 3** are supported by evidence rather than assumptions. This is similar to calibrating scientific instruments before an experiment, where the measuring tool is tested and confirmed to work correctly before it is used to collect reliable results.
### Y.2.3 The question this phase answers

Phase 1 answers three distinct questions, one per module:

1. `info_collector.py` — *"What was configured?"* A static snapshot of the intended network configuration, collected directly from the configuration files instead of being documented manually.

2. `validator.py` — *"Does the running platform match what was configured?"* Verifies that the running environment matches the intended configuration by checking every important layer, from container creation to SRv6 LocalSID installation.

3. `observer.py` — *"Can the capture-and-dissection toolchain be trusted?"* Confirms that the packet capture and analysis tools can correctly capture and decode the protocol fields that will be used in the later observation and analysis phases.

### Y.2.4 Why this phase must precede the next

The dependency is a strict precondition, not a convenience. Phase 2/Phase 3 behavioural observations are only interpretable if the reader can rule out three confounds: a misconfigured platform, a control plane that has not converged, and lossy or inconsistent instrumentation. Phase 1 rules out all three before a single behavioural conclusion is drawn. If Phase 1 is skipped or its verdict is `FAIL`, any subsequent behavioural claim is confounded by an unverified infrastructure premise, exactly as an uncalibrated instrument invalidates a physical measurement regardless of how carefully the measurement itself was recorded.

---

## Y.3 Overall Architecture

### Y.3.1 The three modules and their relationship

The phase is composed of three independent command-line tools that share data through the filesystem, not through direct function calls between `info_collector.py` and the other two (the one exception being `observer.py`'s explicit reuse of topology-graph helpers from the execution phase's `packet_capture.py`, discussed in §Y.4.3). Each tool can be invoked, and re-invoked, on its own:

```
$ python3 info_collector.py --topology topology/uSID.yml --outdir ./collected
$ python3 validator.py --config-dir ./collected --stages A B C
$ python3 observer.py --pcap-dir results/observation_packets/pcaps
```

### Y.3.2 Complete workflow (execution sequence)

```
 ┌─────────────────────────────────────────────────────────────────────┐
 │  STATIC SOURCES (checked into the repository)                       │
 │  topology/uSID.yml   configs/uSID/*.conf   deployment/usid/*.sh      │
 └───────────────────────────────┬─────────────────────────────────────┘
                                  │  read once, no live queries
                                  ▼
                     ┌────────────────────────┐
                     │   info_collector.py    │   "What was configured?"
                     └────────────┬───────────┘
                                  │ writes
                                  ▼
        collected/{experiment,topology,routers,localsids,hosts}.json
                                  │
                                  │ read as the expected-state reference
                                  ▼
                     ┌────────────────────────┐        docker exec
                     │      validator.py      │◄──────────────────────┐
                     │   Stage A → B → C      │                       │
                     └────────────┬───────────┘            running containerlab
                                  │ writes                      lab (live state)
                                  ▼                                   │
        results/validation_<UTC>/stage{A,B,C}_report.json             │
        results/validation_<UTC>/platform_readiness.json               
                                                                       
 ┌─────────────────────────────────────────────────────────────────────┐
 │  observation_plan.json  (hand-authored: topology + expected SRv6     │
 │  per-hop rewrites ["journeys"] + capture-point list)                 │
 └───────────────────────────────┬─────────────────────────────────────┘
                                  │ read by
                     ┌────────────┴───────────┐
                     ▼                        ▼
        scripts/final/packet_capture.py   observer.py  (imports helpers
        (generates traffic, writes PCAPs   from packet_capture.py)
         — outside Phase 1)                     │
                                  ┌──────────────┘
                                  │ reads stored PCAPs (writes none)
                                  ▼
                     results/observation_audit/{field_audit.csv,
                                                 observer_checks.json}
```

### Y.3.3 Why the architecture is organised this way

The Phase 1 toolkit is divided into three separate scripts instead of one large tool so that the purpose and failure of each script remain clear. If the platform readiness check reports `FAIL`, the problem is known to be in the deployed network configuration because `observer.py` has not yet been executed during a normal run. Likewise, `observer.py` works only on previously captured PCAP files and does not create packet captures itself. This allows the packet analysis to be repeated, for example after updating `tshark`, without repeating the entire experiment. The scripts also exchange information through JSON files instead of an in-memory pipeline, making every intermediate result a permanent and inspectable record. As a result, files such as `collected/*.json` can be used as evidence of the intended configuration for a specific experiment, while `stageX_report.json` provides a documented readiness assessment for that same run, even if the software is later modified or no longer available.

---

## Y.4 Inputs

### Y.4.1 Inputs to `info_collector.py`

| Input | Source | Generator | Why needed | How used |
|---|---|---|---|---|
| Containerlab topology YAML (default `topology/uSID.yml`) | Repository, hand-authored lab definition | The experimenter, when designing the lab | The single declarative source of node/link/bind-mount structure | `read_topology_file()` loads the first YAML document; `collect_topology()` derives node roles, per-node interface sets (from link endpoints), and the link list directly from it |
| FRR configuration files (`configs/uSID/*.conf`) | Referenced indirectly, via each node's `binds` list in the topology YAML | The experimenter, per-router | Carries the IS-IS NET, per-interface IS-IS enablement, and the SRv6 locator declaration (`prefix`/`block-len`/`node-len`/`behavior`) | Located via `find_bind()` matching the container-side path `/etc/frr/frr.conf`; parsed line-by-line by `parse_frr_config()` |
| uSID provisioning shell scripts (`deployment/usid/*.sh`) | Same bind-mount mechanism, container-side marker `/deployment/usid/` | The experimenter, per-router | Carries the declared LocalSID installation commands (`ip -6 route add ... encap seg6local ...`) | Parsed by `parse_provisioning_script()` using a single anchored regex, `SEG6LOCAL_ROUTE_REGEX` |
| Topology node `exec:` command lists | Same YAML file | The experimenter | Host address assignment is expressed as shell commands run at container start, not as a first-class YAML field | `parse_host_exec()` regex-matches `ip -6 addr add <addr> dev <iface>` |

Why this set of inputs is sufficient: every fact `info_collector.py` claims about "what was configured" is textually present in one of these four sources, and the collector performs no inference beyond straightforward text extraction and structural folding (e.g. deriving per-node interface sets from the link list rather than requiring them to be declared twice). This is a deliberate single-source-of-truth design: nothing is collected that is not already committed to the repository as configuration, so the collected JSON can never assert a fact the deployment does not already declare.

### Y.4.2 Inputs to `validator.py`

| Input | Source | Generator | Why needed | How used |
|---|---|---|---|---|
| `experiment.json`, `topology.json`, `routers.json`, `localsids.json`, `hosts.json` | `--config-dir` (default `./collected`) | `info_collector.py`, run beforehand | The declarative expected-state reference against which live state is compared | `load_spec()` reads all five, fails closed (`sys.exit`) if any is missing or malformed, and folds `localsids.json` back onto each router entry so the rest of the code sees one per-router record |
| Live container/kernel/routing state | The running Containerlab deployment | Docker / FRRouting / the Linux kernel, queried at validation time | The "observed" side of every comparison | Retrieved exclusively through read-only `docker exec` calls (`ip -6 route show`, `ip link show`, `ip -6 addr show`, `vtysh -c "show isis ..."`, `nft list ruleset`, `sysctl -n <key>`), wrapped and cached by the `Lab` class |

Why this is sufficient: the validator's stated methodological contract (its module docstring) is to compare Phase 1's declared configuration against live state "and never against the running network itself" as an independent source of truth — i.e. there is deliberately no second, independently-derived notion of "correct" state; `collected/*.json` *is* the specification. This keeps the validator's job narrow and its failure mode attributable: a `FAIL` always means live state diverged from what was declared, not from some external and unstated expectation.

### Y.4.3 Inputs to `observer.py`

| Input | Source | Generator | Why needed | How used |
|---|---|---|---|---|
| `observation_plan.json` | `scripts/phase1/observation_plan.json`, hand-authored | The experimenter (no generator script exists in this codebase; the file is authored data, structurally analogous to the topology YAML but scoped to the experiment's expected packet journeys rather than raw container topology) | Defines which node:interface pairs must have been captured, and what is expected at each (which host addresses, whether SRv6 encapsulation should be present, whether the point sits after a decapsulating egress, whether the point is an ECMP-optional alternate branch) | `load_plan()`; `iter_journeys()`, `journey_capture_interfaces()`, `build_topology_links()`, `build_journey_validation()` — all four imported directly from `scripts/final/packet_capture.py` rather than re-implemented |
| Stored PCAP files | `--pcap-dir` (default `results/observation_packets/pcaps`) | `scripts/final/packet_capture.py`, run beforehand (outside Phase 1) | The physical evidence to be audited | `locate_pcaps()` maps files to `node:interface` keys by the `{node}_{interface}.pcap` naming contract |
| `nicolaka/netshoot` Docker image (bundled `tshark`) | Pulled/available Docker image | Third-party (Wireshark project, packaged by netshoot) | An independent, industry-standard dissection engine to check the from-scratch parser against | `tshark_extract()` runs it as a disposable sidecar container per PCAP; `preflight_tshark()` verifies availability before any check runs |

Why observer.py imports rather than re-derives: `packet_capture.py` (which performs the actual traffic generation and capture) already has to solve the problem of telling an unselected ECMP branch apart from a genuine capture gap, because it must decide which interfaces to open captures on in the first place. `observer.py` needs the identical classification — a point that legitimately saw zero packets because an equal-cost path was not selected must not be scored as a capture failure — and re-deriving that logic a second time would risk the two tools silently disagreeing about which points are optional. Importing the four helper functions makes that disagreement structurally impossible rather than merely unlikely.

Why observation_plan.json is a *separate* input from `collected/*.json` rather than the same file: `info_collector.py` extracts only what is mechanically recoverable from static configuration text — it has no way to know, for instance, that a packet from `client1` to `webserver` is expected to be encapsulated at `edge1` with SID list `fcbb:3000:7:6:10:300::` and decapsulated at `edge4`, because that "journey" is a property of the SR-TE policy's *intended semantics*, not of any single node's configuration file. `observation_plan.json` therefore carries strictly more information than the collector could ever derive automatically: `sr_policies` with concrete resolved segment lists, `isis_neighbors` with resolved neighbor identities, `bridges`, and — centrally — `journeys` (per-flow waypoint-by-waypoint expected Destination-Address rewrites and the concrete PCAP capture points that would evidence them). Within Phase 1 itself this richer file is consumed for exactly one narrow purpose: telling `observer.py` which capture points must exist and what is expected at each. It is not used in Phase 1 to judge whether the SRv6 rewrites it describes actually occurred — that comparison, if performed at all, belongs to the analysis code in `scripts/phase3`.

---

## Y.5 Internal Modules

### Y.5.1 `info_collector.py`

**Helpers** (`classify_node_role`, `join_continued_lines`, `relative_to_root`, `bind_source`, `bind_target`, `find_bind`, `derive_locator_block`) — Small helper functions, each designed to perform one specific task without modifying any data.

**`classify_node_role(node_name, node_spec)`** — Determines the role of a node by first checking whether it is configured as a bridge. If not, it uses the node name to identify common roles such as provider edge (`edge*`), customer edge (`ce*`), IDS (`ids*`), firewall (`firewall`), router (`R\d+`), or host. In `info_collector.py`, this role is mainly used to make the collected topology easier to read, although `validator.py` later uses the `"bridge"` role when deciding which link-local Neighbor Discovery checks should be skipped.

**`join_continued_lines(script_path)`** — Reconstructs shell commands that are split across multiple lines using the backslash (`\`) continuation character. This ensures that each provisioning command is processed as a single logical line before pattern matching is performed.

**`bind_source()`, `bind_target()`, and `find_bind()`** — Process Containerlab bind-mount entries in the format `host_path:container_path[:ro]` and locate files inside a container, such as `/etc/frr/frr.conf` or provisioning scripts under `/deployment/usid/`. Matching is performed using the container path instead of the host path, allowing the code to work even if the repository layout changes.

**`derive_locator_block(routers)`** — Calculates the experiment-wide SRv6 locator block from the parsed router locators instead of using a hard-coded value. It takes the first router locator and derives the corresponding supernet based on the configured block length. This value is used to populate `experiment.locator_block`, ensuring that any change to the addressing plan is automatically reflected in the collected information.


**Readers** (`read_topology_file`, `parse_frr_config`, `parse_provisioning_script`, `parse_host_exec`) — Each function is responsible for reading and extracting information from one specific file format.

* **`read_topology_file`** loads the Containerlab topology from a YAML file and reads only the first document, as Containerlab topologies use a single YAML document. If the file is missing or contains invalid YAML, it prints an error message and returns an empty topology (`{"nodes": {}, "links": []}`) instead of stopping the program. This allows `info_collector.py` to complete its collection process even when the topology cannot be loaded.

* **`parse_frr_config`** reads the `frr.conf` file line by line and extracts only the information required for the experiment. It keeps track of the current interface section and the current SRv6 locator section while scanning the file, resetting both whenever a section ends. From the configuration, it collects the router NET, the interfaces running IS-IS, and the SRv6 locator information. The pattern used to detect the start of a locator block is intentionally written to match only the block header and not the lines inside the block.

* **`parse_provisioning_script`** scans the provisioning script for `ip -6 route add` commands that install SRv6 LocalSIDs. It identifies the SID, its behavior, and the associated interface from each matching command. Duplicate entries are removed so that each SID is recorded only once. The function also determines whether a SID is installed using the normal `seg6local` method or through a declared fallback mechanism. If the script already specifies a fallback, the collector records this information so that `validator.py` can later distinguish between an expected fallback and an actual deployment problem.

* **`parse_host_exec`** reads the `exec:` commands of a host node and extracts the configured IPv6 address from the `ip -6 addr add` command. If multiple address commands exist, the last configured address is returned.


**Collectors** (`collect_topology`, `collect_routers`, `collect_localsids`, `collect_hosts`) — Each collector is responsible for creating one section of the final output. All collectors use the same `topology_data`, and those that need configuration files also use the same `config_dir`. They work independently, making it easy to add new collectors without changing the existing ones. Each collector processes only the nodes that are relevant to its purpose. For example, `collect_routers` and `collect_localsids` skip nodes that do not have the required FRR configuration, while `collect_hosts` skips router nodes and bridge nodes. As a result, routers, hosts, and Layer-2 switches are automatically collected by the appropriate collector without requiring a separate node-type selection step.

**Orchestration** (`collect`) — Calls all four collectors after reading the topology once and combines their results into a single five-section data structure.

**Output** (`write_json`, `write_state`, `print_summary`) — Saves the collected information either as separate JSON files for each section or as a single `collected_info.json` file when the `--single-file` option is used. It also prints a summary showing the number of nodes, routers, hosts, locators, and LocalSIDs collected, allowing the user to quickly verify that the collection completed successfully.

### Y.5.2 `validator.py`

**`Check`** — A dataclass that stores the result of a single validation check. Each `Check` contains the stage, check name, node, description, expected value, observed value, and final result. Every validation method in this module creates one or more `Check` objects by comparing the expected value from the specification (`spec`) with the observed value from the running lab (`Lab`).

**`load_spec(config_dir)`** — Loads the JSON files created by `info_collector.py` and combines them into a single `spec` dictionary used by the validator. It merges the LocalSID information into the corresponding router entries and provides default values for optional fields such as `sr_policies`, `sysctls`, and `locator` when they are not present. If any required file is missing or cannot be read, the function stops the program immediately to prevent validation from running with incomplete or missing input.

**`Lab`** — Provides the interface between `validator.py` and the running Containerlab environment. All information is collected by executing commands inside containers using `docker exec`, while the returned command output is parsed with simple regular expressions. To improve performance, the class stores previously collected route, address, and link information in temporary caches. These caches are cleared before each validation retry so that every new attempt uses the latest state of the running network.


**`Validator`** — Manages the complete validation process by storing the collected specification (`spec`), a `Lab` instance connected to the correct Containerlab topology, and the list of generated `Check` objects. Each stage compares the expected configuration with the running network and records the result as evidence.

* **Stage A** (`_check_containers`, `_check_interfaces`, `_check_router_addresses`, `_check_host_config`, `_check_links`) — Verifies that all containers are running, all declared interfaces are active, router loopback addresses match the collected configuration, host IPv6 addresses are correctly configured, and neighboring nodes can communicate over link-local IPv6 addresses. Bridge interfaces, which do not have link-local addresses, are recorded as `SKIP`, and the link-local ping test can also be skipped using the `--quick` option, with the reason clearly recorded.

* **Stage B** (`_check_adjacencies`, `_check_lsdb_locators`, `_check_isis_rib`) — Validates the IS-IS control plane by checking neighbor adjacencies, confirming that every router advertises its SRv6 locator in the IS-IS Link State Database, and verifying that each router has IS-IS routes to the locators of all other routers.

* **Stage C** (`_check_localsid_manifest`, `_check_no_surplus_seg6local`, `_check_sr_policies`, `_check_locator_fib`, `_check_sysctls`, and `_check_no_seg6local` with `--pre-provisioning`) — Verifies that the installed SRv6 LocalSIDs match the collected specification. For `uN` behaviors, it checks the `next-csid` flavor together with the expected locator parameters, while `End.DX6` entries are checked for the correct action and next-hop configuration. If a LocalSID is intentionally installed using a fallback method, the validator checks the corresponding nftables rule instead of reporting a failure. The stage also validates SR policies and required system settings, recording `SKIP` when these values were not collected instead of incorrectly treating them as successfully verified.

**Convergence retries** (`run_stage`) — Repeats an entire validation stage when one or more checks fail, waiting for the configured retry interval between attempts. Before each retry, the cached information collected from the running lab is cleared so that the validator retrieves the latest network state. This allows temporary conditions, such as IS-IS convergence or delayed kernel route installation, to complete before the final result is reported.

**Reporting** (`write_report`, `write_readiness`, and the `STAGES` metadata table) — Generates a separate `stageX_report.json` file for each validation stage, including execution details, PASS/FAIL/SKIP/ERROR counts, the overall stage result, and every recorded check. After all stages have completed, a final `platform_readiness.json` file is created to provide a single PASS/FAIL readiness decision together with a summary of all failed checks, making it the primary validation result referenced by the thesis.

### Y.5.3 `observer.py`

**The pure-Python parser** (`parse_pcap`, `_parse_ipv6`) — Provides an independent implementation for reading PCAP files without relying on `tshark` or `libpcap`. `parse_pcap` reads the PCAP file format directly, determines the file's byte order from the global header, and processes each packet. Packets that are truncated are identified and excluded from detailed field validation. `_parse_ipv6` parses IPv6 headers, follows extension headers, supports IPv6-in-IPv6 encapsulation, and extracts both outer and inner IPv6 addresses. It also decodes SRv6 Routing Header (SRH) type 4, providing the protocol information required for the later SRv6 behavior analysis.

**The tshark path** (`tshark_extract`, `preflight_tshark`) — Uses `tshark` inside a temporary `nicolaka/netshoot` container to extract the same packet fields as the Python parser, ensuring that `observer.py` does not depend on a host installation of `tshark`. Before processing any PCAP files, `preflight_tshark` verifies that the tool is available so that any setup problem is reported once before the audit begins.

**The observation-plan folding logic** (`journey_traffic`, `journey_is_negative_control`, `post_decap_points`, `build_point_plan`) — Converts the observation plan into a list of physical capture points and automatically derives additional information needed for validation. The `negative_control` flag identifies journeys that never enter the SRv6 domain, `post_decap` marks capture points after packet decapsulation, and `optional` identifies capture points located on unselected ECMP paths. When multiple journeys share the same capture point, these values are combined according to the validation rules so that the final capture-point plan remains consistent.

**The `Observer` class** — Performs the packet observation audit using the generated capture-point plan and the expected number of captured packets. It records every validation result as a `Check` object, using the same reporting format as `validator.py` to provide consistent evidence throughout Phase 1.

**Reporting** (`write_field_audit`, `write_checks`, `print_summary`) — Generates `field_audit.csv`, which records the extracted packet fields from both parsers, and `observer_checks.json`, which stores all validation results using the shared `Check` format. A summary is also printed to the console, including any failed or error checks that require further investigation.

**`audit()`** — Coordinates the complete observation audit by loading the observation plan, generating the capture-point plan, locating the stored PCAP files, and verifying that the planned capture points match the available packet captures. It then performs the packet capture audit, packet dissection audit, and cross-tool comparison for every valid capture point, while collecting all parsed packet information for inclusion in the final CSV report.

---

## Y.6 Data Flow

This section follows three example pieces of information from their source to the final validation result.

### Y.6.1 A LocalSID: From provisioning script to readiness verdict

```text
Source
  deployment/usid/R7.sh:
    ip -6 route add fcbb:3000:7::/48 encap seg6local action End flavors \
        next-csid lblen 32 nflen 16 dev eth0
    ↓  collected by info_collector.py
  join_continued_lines() combines the multi-line command into a single logical line.
    ↓  parsed
  SEG6LOCAL_ROUTE_REGEX extracts the SID, action, and interface:
    ("fcbb:3000:7::/48", "End flavors next-csid", "eth0")
    ↓  processed
  The behavior is identified as "uN" because the action uses "End flavors next-csid".
  The installation method is recorded as "seg6local" because the command has no fallback condition.
    ↓  stored
  collected/localsids.json stores the LocalSID information for R7.
    ↓  loaded by validator.py
  load_spec() adds the LocalSID entry to spec["routers"]["R7"]["localsids"].
    ↓  validated against the running network
  Lab.routes("R7") retrieves the kernel routing table using:
    docker exec clab-uSID-lab-R7 ip -6 route show table all

  _check_localsid_manifest() verifies that the LocalSID exists, uses the
  "next-csid" flavor, and that its lblen and nflen values match R7's locator configuration.
    ↓  final output
  stageC_report.json records the PASS or FAIL result for the LocalSID check.

    ↓  readiness summary
  platform_readiness.json includes this result in the overall platform readiness verdict.
```



### Y.6.2 A Packet Capture: From PCAP file to observation audit

```text
Source
  An ICMPv6 echo request or reply passes through observation point "R6:eth3" and is
  captured by `packet_capture.py`.
    ↓  stored
  results/observation_packets/pcaps/R6_eth3.pcap
    ↓  located
  observer.py: locate_pcaps() identifies the capture point from the filename
  using the "{node}_{interface}.pcap" naming format.
    ↓  parsed by two independent tools
  parse_pcap() extracts the IPv6 and SRv6 fields using the built-in Python parser.
  tshark_extract() extracts the same fields using `tshark` inside the netshoot container.
    ↓  validated against the observation plan
  build_point_plan() confirms that "R6:eth3" is a transit observation point,
  with `post_decap = False` and `negative_control = False`.
    ↓  three audit levels
  audit_capture_level() checks that the expected packets are present, complete,
  and have valid timestamps.
  audit_dissection_level() verifies that the SRH and its required fields are
  correctly decoded.
  audit_toolchain_agreement() compares the outputs of the Python parser and
  `tshark` to ensure both report the same packet fields.
    ↓  final output
  results/observation_audit/field_audit.csv stores the extracted packet fields.
  results/observation_audit/observer_checks.json stores the PASS, FAIL, and SKIP
  validation results.
```

### Y.6.3 Phase 1 Validation Flow

```text id="m4r8qs"
topology/uSID.yml, configs/uSID/*.conf, deployment/usid/*.sh
(declared network configuration)
   │
   ▼  info_collector.py
collected/*.json
(five JSON files describing the collected configuration)
   │
   ▼  validator.py
Stage A → Stage B → Stage C
(each stage runs only after the previous stage has passed)
   │
   ▼
stageA_report.json → stageB_report.json → stageC_report.json
(individual validation reports for each stage)
   │
   ▼  write_readiness()
platform_readiness.json
(final platform readiness result with PASS/FAIL and reasons)
   │
   ▼
Used by the experimenter as the readiness gate before starting
Phase 2 and Phase 3 of the experiment.
```


---

## Y.7 Processing Mechanism

**Collection.** `info_collector.py` collects information only from configuration files and never queries the running network. Its purpose is to record **what was configured**, so all required information is extracted directly from the topology, FRR configuration, and provisioning files. Because it relies only on static files, the collector can run even when the lab is not deployed, making it possible to compare configuration changes between different versions of the experiment.

**Parsing.** Different parsing methods are used depending on the file format. FRR configuration files are block-based, so they are parsed using a simple state machine that tracks the current interface and locator sections. In contrast, provisioning scripts and topology `exec` commands contain predictable command patterns, so they are parsed using regular expressions. This approach keeps each parser simple while remaining suitable for the structure of its input.

**Discovery.** `find_bind()` locates each router's FRR configuration and provisioning script by reading the bind mounts defined in the topology file. It searches using the container-side path, allowing the same logic to work for every router regardless of where the files are stored on the host. Similarly, `collect_topology()` determines the interfaces of each node by examining the topology links instead of relying on a separate interface list, making the link definitions the single source of truth.

**Validation.** In `validator.py`, validation is based on comparison rather than inference. Each check compares an expected value from the collected specification (`spec`) with the observed value from the running network (`Lab`) and records whether they match. The validator does not create new information; it only confirms whether the deployed system matches the collected configuration.

**Comparison mechanisms.** Different comparison methods are used depending on the type of data being validated. Router IPv6 addresses are checked using exact address matching, LocalSID properties are verified by checking for the required attributes in the kernel route information, and surplus LocalSIDs are detected using set comparison. Each method is selected according to the type of information being validated.

**Analysis mechanisms.** `observer.py` performs three independent levels of analysis: packet capture validation, packet dissection validation, and cross-tool comparison. Separating these stages makes it possible to identify whether a problem is caused by packet capture, protocol decoding, or disagreement between the two analysis tools.

**Decision mechanisms.** Both `validator.py` and `observer.py` use the same decision rules for reporting results. `PASS` indicates that the observed state matches the expected state, `FAIL` indicates that the comparison does not match, `SKIP` indicates that a meaningful check could not be performed because its precondition was not satisfied, and `ERROR` indicates that the check could not be completed because of an execution problem. Every `SKIP` is recorded together with its reason so that skipped checks are clearly distinguished from successful ones.

---

## Y.8 Output Artifacts
| File                                                                                      | Generator           | Purpose                                          | Contents                                                                 | Consumed by                                           |
| ----------------------------------------------------------------------------------------- | ------------------- | ------------------------------------------------ | ------------------------------------------------------------------------ | ----------------------------------------------------- |
| `collected/experiment.json`                                                               | `info_collector.py` | Stores experiment-wide information               | `routing_protocol`, `locator_block`                                      | `validator.py` (`load_spec`)                          |
| `collected/topology.json`                                                                 | `info_collector.py` | Stores the declared network topology             | Node roles, interfaces, links, and topology summary                      | `validator.py` Stage A                                |
| `collected/routers.json`                                                                  | `info_collector.py` | Stores router configuration                      | IS-IS NET, loopback address, SRv6 locator, and IS-IS interfaces          | `validator.py` Stages A, B, and C                     |
| `collected/localsids.json`                                                                | `info_collector.py` | Stores the declared LocalSID configuration       | List of LocalSIDs with SID, behavior, interface, and installation method | `validator.py` Stage C                                |
| `collected/hosts.json`                                                                    | `info_collector.py` | Stores host network configuration                | Host IPv6 addresses and interfaces                                       | `validator.py` Stage A                                |
| `collected/collected_info.json` *(optional)*                                              | `info_collector.py` | Combines all collected information into one file | Complete contents of all collection files                                | Manual inspection and archival                        |
| `results/validation_<UTC>/stageA_report.json`, `stageB_report.json`, `stageC_report.json` | `validator.py`      | Records the results of each validation stage     | Stage details, execution information, summary, and all validation checks | Thesis appendix and `write_readiness()`               |
| `results/validation_<UTC>/platform_readiness.json`                                        | `validator.py`      | Stores the final readiness decision              | Overall PASS/FAIL result, stage summaries, and failure reasons           | Used as the readiness gate before Phase 2 and Phase 3 |
| `results/observation_audit/field_audit.csv`                                               | `observer.py`       | Stores extracted packet fields                   | Packet fields collected by both parsers for every packet                 | Manual inspection and thesis evidence                 |
| `results/observation_audit/observer_checks.json`                                          | `observer.py`       | Stores observation audit results                 | List of `Check` records produced during the observation audit            | Thesis appendix and console summary                   |

Each output file has a specific purpose in the Phase 1 workflow. The five files in `collected/` provide the declared configuration that `validator.py` uses as its reference during validation. Without these files, the validator would have no expected configuration against which to compare the running network. The stage reports record the detailed results of every validation check, including the expected value, observed value, and final outcome, providing complete evidence for troubleshooting and thesis documentation. The `platform_readiness.json` file summarizes these results into a single readiness decision, making it the main artefact used to determine whether the experiment can proceed to Phase 2 and Phase 3. Finally, `field_audit.csv` and `observer_checks.json` demonstrate that the packet capture and packet analysis process is reliable, providing evidence that the protocol fields used in later behavioral analysis were captured and decoded correctly.

---

## Y.9 Relationship Between Components

```text
 info_collector.py
        │
        │  collected/*.json
        │  (declared configuration used as the expected state)
        ▼
   validator.py
        │
        ├── Stage A (Infrastructure Validation)
        ├── Stage B (Control Plane Validation)
        └── Stage C (SRv6 Validation)
        │
        │  Each stage performs its own validation checks independently.
        │  All selected stages are executed, while retries apply only
        │  to the current stage if temporary convergence is required.
        ▼
 platform_readiness.json
 (final readiness decision before Phase 2 and Phase 3)


 observation_plan.json ───────────────┐
        │                              │
        │                              │ (uses helper functions)
        ▼                              ▼
 packet_capture.py               observer.py
 (generates traffic and             │
  stores PCAP files)                │  reads the generated PCAP files
        │                            │
        └────────► PCAP files ───────┘
                                     ▼
                  observer_checks.json
                     field_audit.csv
```

The three Phase 1 components have a one-way dependency and execution order. `info_collector.py` has no dependency on the other modules and is normally executed first to collect the declared network configuration. Since it reads only static configuration files, it can even be run before the network is deployed. `validator.py` depends on the JSON files generated by `info_collector.py` as its expected configuration and also requires a running Containerlab deployment to validate the live network. `observer.py` is independent of both `info_collector.py` and `validator.py`. It requires `observation_plan.json` and the PCAP files generated by `packet_capture.py`, but it does not use the validator's results. Its only connection to `validator.py` is that both modules use the same `Check` structure and the same `PASS`, `FAIL`, `SKIP`, and `ERROR` result types. The modules do not call each other directly, and no module reads the outputs produced by a later stage. As a result, information flows in a single direction, from configuration collection to validation and then to observation, matching the execution order shown in the system architecture.

---

## Y.10 Design Decisions

**Five small JSON files instead of one large specification.** `info_collector.py` stores the collected information in five separate JSON files, with each file representing one part of the network configuration. This allows individual sections, such as topology or LocalSID information, to be inspected, compared, or regenerated without affecting the others. Although a `--single-file` option is available for convenience, `validator.py` always uses the five-file structure as its standard input.

**Deriving information instead of manually defining it.** Whenever possible, the toolkit calculates information automatically instead of relying on manually configured flags. For example, node interfaces are derived from the topology links, the locator block is calculated from the router locator, and `observer.py` derives values such as `negative_control`, `post_decap`, and `optional` from the observation plan. This approach prevents manually maintained values from becoming inconsistent with the actual network configuration.

**Failing safely when required information is missing.** The toolkit does not continue validation when essential input is unavailable. For example, `load_spec()` stops execution if a required collection file is missing, while other checks record an explicit `SKIP` when meaningful validation cannot be performed. Similarly, `observer.py` does not continue if no observation points are available. This ensures that missing data cannot be mistaken for a successful validation result.

**Reusing common helper functions.** `observer.py` imports helper functions directly from `packet_capture.py` instead of implementing the same logic again. By sharing the same functions, both modules always interpret journeys, capture points, and ECMP paths in the same way, reducing maintenance effort and preventing inconsistent behavior.

**Using an independent packet parser.** `observer.py` includes a pure Python packet parser in addition to `tshark`. Because the two parsers are implemented independently, their results can be compared to verify that packet fields are decoded correctly. This provides stronger evidence that the observation toolchain is reliable than relying on a single packet analysis tool.

**Using `docker exec` for all live queries.** `validator.py` interacts with the running Containerlab environment only through `docker exec` commands. This approach avoids additional communication mechanisms such as SSH and allows every validation command to be reproduced manually by the experimenter if required.

**Retrying only the current validation stage.** When a validation stage fails because of temporary network convergence, only that stage is repeated after clearing the cached lab information. Earlier stages are not executed again, reducing unnecessary work while allowing temporary conditions, such as IS-IS convergence or delayed route installation, to complete before the validation result is finalized.


---

## Y.11 Research Methodology

**Scientific validity.** Phase 1 separates configuration collection, platform validation, and observation into independent components. `info_collector.py` collects the expected configuration from static, version-controlled files, while `validator.py` verifies the running network by querying the live deployment. Similarly, `observer.py` validates packet observations using two independent parsers. This separation ensures that the collected configuration is not used to verify itself, making the validation process objective and scientifically reliable.

**Reproducibility.** Every validation report records the Git revision of the collected configuration together with the execution time. Since `info_collector.py` reads only version-controlled configuration files and does not depend on the running network, repeating the collection for the same Git revision produces the same output. This makes the collection process repeatable and allows experiments to be reproduced using the same configuration.

**Determinism.** The validation process is deterministic because every check compares the expected configuration with the observed network state using fixed rules. There is no random sampling or probabilistic decision-making. The only exception is the retry mechanism, which repeats a validation stage when temporary network convergence is still in progress.

**Modularity.** The Phase 1 toolkit is divided into three independent modules that exchange information using JSON and CSV files. This design allows each stage to be executed, inspected, archived, and verified independently, making the validation process easier to understand and reproduce.

**Repeatable experiments.** Both `validator.py` and `observer.py` perform only read-only validation and do not modify the running network. As a result, Phase 1 can be executed repeatedly after changes such as updating the topology, modifying provisioning scripts, or redeploying the network, without affecting the experiment itself.

**Suitability for an SRv6 observation framework.** The methodology is well suited for SRv6 because it validates the configuration that defines SRv6 behavior rather than only testing basic network connectivity. By comparing the LocalSIDs and other SRv6 configuration collected from the provisioning files with the LocalSIDs installed in the running kernel, the framework verifies that the intended SRv6 behavior has been deployed correctly before any packet observations are performed.


---

## Y.12 Integration with the Complete Framework

```text id="p8n4tx"
  (Phase 1 is the starting point of the framework)
        │
        ▼
┌───────────────────────────────────────────────────────────────┐
│  PHASE 1 (This Chapter)                                       │
│                                                               │
│  info_collector.py  → collected/*.json                        │
│  validator.py       → platform_readiness.json                 │
│  observer.py        → observer_checks.json                    │
│                        field_audit.csv                        │
└───────────────────────────────┬───────────────────────────────┘
                                │
                                │  Outputs passed to the next phases:
                                │  • platform_ready = true
                                │  • collected/*.json
                                │  • observation_plan.json
                                │  • Verified PCAP files
                                ▼
┌───────────────────────────────────────────────────────────────┐
│  PHASE 2 / PHASE 3                                            │
│  Runtime observation and analysis of SRv6 behavior            │
│  using the validated platform and verified packet captures    │
└───────────────────────────────────────────────────────────────┘
```

Phase 1 is the first stage of the framework and does not require input from any previous phase. Instead, it prepares the environment for the later phases by producing validated configuration and observation evidence. The most important output is the `platform_ready` verdict, which confirms that the network platform has been correctly configured and validated before runtime observations begin. Phase 1 also provides the `collected/*.json` files, which serve as the reference configuration for later analysis, the shared `observation_plan.json` that defines the observation journeys and capture points, and the verified PCAP files whose packet fields have already been validated. These outputs are then used by Phase 2 and Phase 3 to analyze the actual SRv6 forwarding behavior, allowing the later results to be interpreted with confidence because both the platform and the observation toolchain have already been verified.

---

## Y.13 Critical Evaluation

**Strengths.** The Phase 1 toolkit clearly separates configuration collection, platform validation, and observation auditing into three independent modules. This prevents the expected configuration from being used to verify itself and provides a reliable validation process. The shared `Check` structure and the common `PASS`, `FAIL`, `SKIP`, and `ERROR` result types also provide a consistent reporting format across both `validator.py` and `observer.py`. In addition, the toolkit avoids misleading results by explicitly reporting `SKIP` whenever a meaningful validation cannot be performed instead of treating missing information as a successful check.

**Limitations.** Some validation features are implemented in `validator.py` but cannot currently be exercised because the required information is not collected by `info_collector.py`. For example, `sr_policies` and `sysctls` are not included in the collected router information, causing the corresponding Stage C checks to always report `SKIP`. Similarly, the validation reports expect a Git revision in `experiment.json`, but this information is not currently written by the collector, resulting in an empty provenance field in the generated reports. The presence of an unused `behaviors.json` file in the collected output also suggests that it is a leftover file from an earlier version of the toolkit rather than part of the current workflow.

**Assumptions.** The toolkit assumes that provisioning scripts install LocalSIDs using the expected `ip -6 route add ... encap seg6local` command format and that FRR configuration files follow the current block structure used by FRRouting. It also assumes that each router has one relevant global loopback address for validation. Changes to these assumptions would require updates to the corresponding parsing or validation logic.

**Scalability.** The toolkit validates the network by checking each node and link individually, with live information collected through separate `docker exec` commands. This approach works well for the experimental topology used in this research but would become less efficient for much larger deployments containing hundreds of nodes.

**Maintainability.** The modular architecture makes the toolkit easy to maintain because each collector and each validation stage performs a well-defined task. New collected information or additional validation checks can be added with minimal changes to the existing code. The main dependency that must remain consistent is the structure of the JSON files exchanged between `info_collector.py` and `validator.py`.

**Extensibility.** The architecture has been designed to support future extensions. For example, if `info_collector.py` is extended to collect SR policies or system configuration parameters, the corresponding validation logic already present in `validator.py` can immediately begin validating those values without major architectural changes.

**Possible future improvements.** The current implementation could be enhanced by collecting SR policies and system configuration parameters so that the existing Stage C checks are fully exercised. Recording the Git revision in `experiment.json` would improve experiment traceability, and introducing a formal schema for the JSON files exchanged between the collector and validator would help detect inconsistencies between the two modules before validation begins.
