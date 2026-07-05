# Chapter X — Platform Validation

## X.1 Introduction and Scope of Validation

Before experimental observations of SRv6 network programming behaviour can carry evidentiary weight, the laboratory platform on which those observations are made must itself be shown to be trustworthy. This chapter establishes that trust. It does not describe the experimental environment, which was presented in Chapter [ref], and it does not analyse SRv6 behaviour, which is the subject of the experiments in Chapter [ref]. Its purpose is narrower and methodologically prior: to demonstrate that the implemented platform is correctly deployed, that its control and data planes reach the intended pre-experimental state, that its observation instrumentation captures the protocol fields on which later analysis depends, and that the entire arrangement can be reconstructed deterministically.

The distinction between platform validation and behaviour analysis is deliberate and is maintained throughout the chapter. A conclusion drawn later in the thesis — for example, concerning the transformation of the IPv6 Destination Address during uSID shift operations — is only as credible as the platform on which the packet was captured. If the topology were inconsistently deployed, if the IS-IS control plane converged on an unintended state, or if the capture tooling failed to decode the Segment Routing Header (SRH), behavioural observations would be confounded by infrastructure artefacts. Platform validation therefore serves the same role that instrument calibration serves in experimental physics: it separates properties of the measurement apparatus from properties of the phenomenon under study.

A further consideration specific to this platform motivates an additional validation obligation. As described in Chapter [ref], the FRRouting implementation used in this work was modified in `isis_zebra.c` to suppress automatic LocalSID installation, so that IS-IS continues to advertise SRv6 locators while SRv6 endpoint behaviours are installed exclusively through explicit iproute2 commands executed by provisioning scripts. This separation of concerns is the mechanism that gives the later experiments explicit control over behaviour provisioning; consequently, the separation itself must be validated. The validation process must confirm both that the control plane operates normally (Phase 2) and that the data plane contains only the state that was deliberately installed (Phase 3).

The validation is deliberately bounded. Forwarding performance, throughput, latency, scalability, and protocol optimisation are outside its scope, as is any judgement on the correctness of SRv6 behaviour execution. Where packets are transmitted during validation — notably in Phase 4 — they serve solely to exercise the observation infrastructure, not to characterise SRv6 semantics.

The validation is organised into six phases, ordered so that each phase presupposes only the outcomes of the phases before it:

1. Infrastructure validation — the containerised topology exists as declared.
2. Control-plane validation — IS-IS adjacencies form and locators are advertised.
3. Data-plane validation — routes and manually provisioned LocalSIDs are installed as intended.
4. Observation infrastructure validation — packet captures expose the protocol fields required by later analysis.
5. Reproducibility validation — repeated deployments converge to an identical canonical state.
6. Validation framework verification — the validation tooling itself detects injected faults.

This ordering reflects a layered dependency argument. Control-plane state is meaningless if the underlying links do not exist; data-plane verification presupposes a converged control plane; observation of packets presupposes a functioning data plane; reproducibility claims presuppose a definition of the state being reproduced; and, finally, the negative testing of Phase 6 establishes that the preceding positive results are not artefacts of a vacuous validation procedure. Each of the following sections presents, for one phase, its purpose, methodology, the data collected, the acceptance criteria, and the expected outcome.

---

## X.2 Phase 1 — Infrastructure Validation

### Purpose

Phase 1 establishes that the physical substrate of the laboratory — containers, virtual links, interfaces, and IPv6 addressing — exists exactly as declared in the Containerlab topology definition. Every subsequent validation phase interrogates state that lives on this substrate; an undetected discrepancy at this layer (a missing link, an interface that failed to come up, a mis-bound configuration file) would propagate upward and masquerade as a control-plane or data-plane anomaly. Validating the infrastructure first therefore localises faults to the layer at which they occur.

### Validation Methodology

The methodology compares the deployed state against the declarative topology specification, treating the YAML topology file as the single source of truth. The topology declares 37 container nodes — four provider-edge routers, six leaf routers, three spine routers, three IDS nodes and one firewall forming the service-function chain, four customer-edge routers, twelve end hosts, and four Layer-2 bridge nodes — interconnected by 48 point-to-point virtual links.

Validation proceeds in four steps. First, container deployment is verified by enumerating running containers and comparing the set of names, images, and states against the node list of the topology definition; the Containerlab inspection output provides this enumeration directly. Second, per-node interface existence and operational state are verified by listing network interfaces inside each container and confirming that every interface referenced by a link endpoint in the topology file is present and administratively and operationally up. Third, IPv6 addressing is verified by comparing the addresses configured on each interface — including loopback addresses that anchor SRv6 locators and the host-facing prefixes of the customer sites — against the addressing plan. Fourth, link-level topology consistency is verified by confirming bidirectional Layer-2 reachability across each declared link using link-local IPv6 neighbour discovery, which exercises the veth pair itself without depending on any routing state.

Because these checks are numerous and mechanical, they are executed by a Python validation script that parses the topology definition, derives the expected state, queries each container, and emits a per-check pass/fail record. Manual execution of the same commands is used only for fault diagnosis when a check fails.

### Data Collected

The following artefacts are collected on each validation run: the Containerlab inspection output in JSON form; per-node interface listings (`ip -6 addr show` and `ip link show`) for all 37 nodes; the neighbour-discovery results for all 48 links; and the structured pass/fail report produced by the validation script, including the expected and observed value for every failed check.

### Acceptance Criteria

Phase 1 is accepted when (i) all 37 containers are in the running state with the images declared in the topology file; (ii) every interface named in a link endpoint exists in the corresponding container and reports an `UP` operational state; (iii) every configured IPv6 address matches the addressing plan exactly, with no unexpected additional global addresses; and (iv) link-local reachability is confirmed in both directions on all 48 links. Any deviation constitutes failure of the phase; there is no partial acceptance, because later phases assume the substrate in its entirety.

### Expected Outcome

The expected outcome is a complete positive report: [placeholder — N/37 containers verified, N/48 links verified] demonstrating one-to-one correspondence between the declared and deployed topologies. This outcome licenses the interpretation, used throughout the remainder of the thesis, that the topology diagram presented in Chapter [ref] is an accurate depiction of the running system.

### Recommended Supporting Material

- **Figure:** the topology diagram annotated with validation status (all nodes/links green), or a compact heat-map matrix of nodes × checks.
- **Table:** node inventory (name, role, image, interface count, verification result); a second table summarising link verification (endpoint A, endpoint B, reachability A→B, B→A).
- **Commands to cite:** `containerlab inspect -t uSID.yml --format json`, `docker exec <node> ip -6 addr show`, `docker exec <node> ip link show`, `ping -6 -c 3 <link-local>%<iface>`.
- **Evidence to archive:** `clab-inspect.json`, per-node `interfaces_<node>.txt`, `phase1_report.json`, and the exact topology file (`uSID.yml`) with its git commit hash.

---

## X.3 Phase 2 — Control Plane Validation

### Purpose

Phase 2 establishes that the IS-IS control plane has converged to the intended state: adjacencies are established on every routed link, each SRv6-capable node advertises its configured locator, and the resulting link-state computation populates routing tables with routes toward all remote locators. This phase is required for two reasons. First, the experiments in later chapters rely on the control plane to deliver locator reachability, so any experiment-time forwarding observation implicitly depends on the correctness of this state. Second, in the modified FRRouting implementation used here, locator advertisement is the only SRv6 function the control plane is expected to perform; Phase 2 therefore verifies the "advertise" half of the platform's control/data separation, while Phase 3 verifies the "install" half.

### Validation Methodology

Adjacency validation enumerates, for each of the FRRouting routers participating in the IS-IS domain, the set of expected adjacencies derived from the routed links of the topology, and compares it with the adjacency table reported by the IS-IS daemon. Each adjacency must be in the `Up` state on the correct interface toward the correct system identifier. The expected adjacency set is derived mechanically from the topology definition rather than written by hand, so that the check cannot silently drift from the topology.

Locator advertisement validation inspects the IS-IS link-state database from the vantage point of at least two topologically distant routers. For every SRv6-capable node, the link-state database must contain that node's LSP carrying the SRv6 Locator TLV with the configured locator prefix, algorithm, and flags. Inspecting the database from multiple vantage points confirms not merely that locators are configured but that they are flooded throughout the domain.

Routing-table population validation confirms, on each router, the presence of an IS-IS-derived IPv6 route toward every remote locator prefix, with a next hop that lies on an interface consistent with the topology. This step deliberately verifies presence and provenance (protocol of origin) of routes, not optimality of paths; path selection under engineered conditions belongs to the experiments.

Because IS-IS convergence is time-dependent, the methodology defines a convergence window: validation queries are issued only after a fixed settling period following deployment, and a check that fails is retried at intervals within a bounded timeout before being recorded as a failure. This distinguishes genuine misconfiguration from incomplete convergence without contaminating the reproducibility analysis of Phase 5, which operates only on post-convergence state.

### Data Collected

For each router the following outputs are collected through the FRRouting VTY shell: the IS-IS neighbour table (`show isis neighbor`), the link-state database in detailed form (`show isis database detail`), the SRv6-specific IS-IS state (`show isis segment-routing srv6`), and the IPv6 routing table restricted to IS-IS routes (`show ipv6 route isis`). The validation script additionally records, for every expected adjacency and every expected locator, a structured pass/fail entry with the observed value.

### Acceptance Criteria

Phase 2 is accepted when (i) every expected IS-IS adjacency is reported `Up` and no unexpected adjacencies exist; (ii) the link-state database on each sampled vantage point contains exactly one locator advertisement per SRv6-capable node, matching the configured locator prefix; and (iii) every router holds an IS-IS route toward every remote locator prefix via a topologically valid next hop. The criteria are exhaustive over nodes and locators; a single missing adjacency or absent locator fails the phase.

### Expected Outcome

The expected outcome is a fully converged IS-IS domain in which [placeholder — N/N adjacencies verified, N/N locators advertised, N×(N−1) locator routes present]. This outcome establishes that locator reachability at experiment time is supplied by a validated control plane, and that any SRv6 forwarding subsequently observed cannot be attributed to residual, unintended control-plane state.

### Recommended Supporting Material

- **Figure:** adjacency graph overlaid on the topology (routers as vertices, verified adjacencies as edges); optionally a flooding-scope illustration showing one locator LSP observed at distant vantage points.
- **Table:** per-router summary (router, expected adjacencies, established adjacencies, locator advertised, locator routes installed); a locator plan table (node, locator prefix) if not already given in the environment chapter.
- **Commands to cite:** `vtysh -c "show isis neighbor"`, `vtysh -c "show isis database detail"`, `vtysh -c "show isis segment-routing srv6"`, `vtysh -c "show ipv6 route isis"`.
- **Evidence to archive:** raw VTY outputs per router (`isis_neighbors_<node>.txt`, `isis_lsdb_<vantage>.txt`, `route_table_<node>.txt`) and `phase2_report.json`.

---

## X.4 Phase 3 — Data Plane Validation

### Purpose

Phase 3 establishes that the Linux kernel data plane on each node contains precisely the forwarding state that the platform design intends: IS-IS-derived IPv6 routes, locally installed locator routes, and — centrally — the manually provisioned SRv6 LocalSID entries. This phase verifies installation only. Whether an installed behaviour transforms packets in accordance with its specification is a question about SRv6 semantics and is answered by the experiments of Chapter [ref]; here, the object of verification is the state table, not the state's execution.

The phase carries particular weight on this platform because of the modified FRRouting build. With automatic LocalSID installation disabled in `isis_zebra.c`, the set of `seg6local` routes present in the kernel is expected to be exactly the set installed by the provisioning scripts — no more and no less. Phase 3 therefore validates the platform's central design property: that the data-plane SRv6 state is under exclusive, explicit experimental control.

### Validation Methodology

The methodology examines kernel state through iproute2 on every SRv6-capable node and compares it against an expected-state manifest derived from the provisioning scripts.

First, the separation property is verified by a two-point measurement. Immediately after IS-IS convergence but before execution of the provisioning scripts, the kernel routing tables of each node are inspected and are required to contain no `seg6local` entries; this confirms that the `isis_zebra.c` modification suppresses automatic installation in practice, not merely by code inspection. After the provisioning scripts have run, the inspection is repeated and the observed `seg6local` entries are compared with the manifest.

Second, LocalSID installation is verified entry by entry. For each provisioned behaviour, the validation confirms the SID value, the behaviour type as encoded by the kernel (for example `seg6local` actions corresponding to uN and uDX6 endpoint behaviours), the behaviour-specific attributes (such as the target interface and next hop of a decapsulation-and-forward entry), and the device against which the route is installed. The device check is included explicitly because kernel-level SRv6 processing is sensitive to the interface on which a SID route is anchored, and an entry installed against an unsuitable device can be present in the table yet inert.

Third, general IPv6 forwarding state is verified: the presence of kernel routes for all remote locators (the kernel-side counterpart of the Phase 2 FIB check, confirming that zebra has installed what IS-IS computed), the per-interface `seg6_enabled` sysctl values, and IPv6 forwarding flags on all router nodes.

All checks are executed by the validation script against machine-readable iproute2 output (`ip -6 route show -json` where available), avoiding fragile parsing of human-oriented text.

### Data Collected

The collected artefacts comprise: pre-provisioning and post-provisioning kernel routing table dumps for every SRv6-capable node; the filtered `seg6local` route listings; the sysctl state relevant to SRv6 (`net.ipv6.conf.*.seg6_enabled`, `net.ipv6.conf.all.forwarding`) per node; the expected-state manifest generated from the provisioning scripts; and the structured comparison report listing, for every manifest entry, the observed kernel entry or its absence.

### Acceptance Criteria

Phase 3 is accepted when (i) no `seg6local` entries exist on any node prior to manual provisioning; (ii) after provisioning, every manifest entry is present in the kernel with matching SID, behaviour, attributes, and device; (iii) no `seg6local` entries exist that are absent from the manifest; (iv) every node holds kernel routes for all remote locator prefixes; and (v) all required sysctl parameters hold their intended values on every node. Criterion (iii) — the absence of surplus state — is given equal standing with presence checks, since unintended residual SIDs would undermine the interpretability of later behavioural observations.

### Expected Outcome

The expected outcome is the confirmation of a clean two-phase state transition: an empty LocalSID table domain-wide before provisioning, and [placeholder — N/N] manifest-conformant `seg6local` entries after provisioning, with zero surplus entries. This outcome substantiates the claim that every SRv6 behaviour observed in later experiments was placed there deliberately, by an identifiable command, at an identifiable time.

### Recommended Supporting Material

- **Figure:** a before/after diagram of the LocalSID table state transition across provisioning; optionally a per-node map of installed behaviours over the topology.
- **Table:** the LocalSID manifest (node, SID, behaviour, attributes, device, verification result) — this table is likely to be referenced repeatedly by later chapters; a smaller sysctl compliance table.
- **Commands to cite:** `ip -6 route show`, `ip -6 route show table all | grep seg6local`, `ip -6 route show -json`, `sysctl net.ipv6.conf.all.seg6_enabled`.
- **Evidence to archive:** `routes_pre_<node>.json`, `routes_post_<node>.json`, `localsid_manifest.json`, `sysctl_<node>.txt`, `phase3_report.json`, and the provisioning scripts at their exact git revision.

---

## X.5 Phase 4 — Observation Infrastructure Validation

### Purpose

Phase 4 establishes that the platform's observation tooling — tcpdump for capture, tshark and Wireshark for dissection, and the Python scripts that extract fields programmatically — renders SRv6 packets with sufficient fidelity to support the behavioural analysis of later chapters. The later experiments argue from observed packet transformations: changes in the IPv6 Destination Address, the Segments Left field, and the presence or absence of the SRH across a node. Such arguments presuppose that the capture pipeline neither truncates, misparses, nor omits these fields. Phase 4 validates that presupposition, and only that presupposition: the SRv6 traffic used in this phase is a means of exercising the instruments, and no conclusion about SRv6 behaviour is drawn from it.

### Validation Methodology

A single canary path is defined across a small subset of the topology, consisting of an encapsulating ingress node, one transit node, and a decapsulating egress node, with an SRv6 policy provisioned by the same manual mechanism validated in Phase 3. Simultaneous captures are taken on the ingress-side, transit-side, and egress-side interfaces while a small number of ICMPv6 probe packets traverse the path. Full packet snapshots are captured (unrestricted snap length) so that no header field can be lost to truncation.

The captured traffic is then subjected to a field-exposure audit at three levels of the toolchain. At the capture level, the audit confirms that packets appear at all three observation points and that capture timestamps are monotonic along the path within each capture host. At the dissection level, tshark display filters are used to extract, from each captured packet, the outer IPv6 header fields (source, destination, Next Header), the SRH fields (routing type 4, Segments Left, Last Entry, the full segment list), and the inner payload type; the audit requires each of these fields to be decoded and non-empty where the packet format implies their presence. At the programmatic level, the Python extraction scripts used by later experiments are run against the same captures, and their field output is compared with the tshark dissection to confirm agreement between the interactive and automated analysis paths.

The audit deliberately includes a negative control: a capture of ordinary, non-SRv6 IPv6 traffic on the same interfaces, verifying that the extraction scripts do not report SRH fields where none exist. This guards against dissection defaults that could silently fabricate or misattribute fields.

### Data Collected

The artefacts collected are: the PCAP files from all observation points; the tshark field-extraction output in tabular form (one row per packet, one column per audited field); the corresponding output of the Python extraction scripts; the negative-control capture and its extraction output; and the structured audit report recording, per observation point and per field, whether the field was exposed and decodable.

### Acceptance Criteria

Phase 4 is accepted when (i) probe packets are captured at every observation point on the canary path; (ii) for every captured SRv6 packet, the IPv6 header, SRH (including routing type, Segments Left, Last Entry, and the complete segment list), Destination Address, and Next Header chain are fully decoded by tshark; (iii) the Python extraction scripts report field values identical to the tshark dissection for all packets; and (iv) the negative control yields no spurious SRH fields. Packet transformations visible across observation points are required only to be *observable* — that is, the relevant fields must be present and decodable at each point so that transformations could be characterised; whether the transformations are correct is expressly not evaluated.

### Expected Outcome

The expected outcome is a demonstration that every field on which later behavioural arguments rest is captured losslessly and decoded identically by both the interactive and the programmatic analysis paths [placeholder — field-exposure matrix, N packets × M fields, all exposed]. This outcome permits later chapters to treat capture evidence as a faithful record of on-wire packets, and to attribute observed differences between observation points to node behaviour rather than to instrumentation.

### Recommended Supporting Material

- **Figure:** the canary path with observation points marked; an annotated packet dissection screenshot (Wireshark) with the audited fields highlighted — a strong candidate for the thesis body.
- **Table:** the field-exposure matrix (observation point × field → exposed/decoded); a toolchain-agreement table (field, tshark value, Python-extracted value, match).
- **Commands to cite:** `tcpdump -i <iface> -s 0 -w <file>.pcap ip6`, `tshark -r <file>.pcap -T fields -e ipv6.src -e ipv6.dst -e ipv6.routing.type -e ipv6.routing.srh.left -e ipv6.nxt`, the invocation of the Python extraction script.
- **Evidence to archive:** all canary PCAPs, `field_audit.csv`, the negative-control PCAP, `phase4_report.json`, and the exact versions of tcpdump/tshark used (`tshark --version` output).

---

## X.6 Phase 5 — Reproducibility Validation

### Purpose

Phase 5 establishes that the platform reaches the same pre-experimental state on every deployment. Reproducibility is a foundational requirement of the thesis methodology: the experimental chapters present observations from multiple deployment sessions, and comparisons across those sessions are meaningful only if the underlying platform state is invariant. Reproducibility validation also underwrites the scientific verifiability of the work as a whole, since a third party rebuilding the laboratory from the published artefacts should arrive at a state that is not merely similar but demonstrably identical in every experimentally relevant respect.

### Validation Methodology

The platform is deployed from a clean state ten times. Each iteration comprises full teardown, redeployment from the topology definition, the convergence settling period defined in Phase 2, execution of the provisioning scripts, and the transmission of the Phase 4 canary probes. After each iteration, three categories of state are exported: the IPv6 routing tables of all routers, the LocalSID tables of all SRv6-capable nodes, and the field-level packet observations from the canary path.

Raw exports of such state are not directly comparable across deployments, because they contain elements that legitimately vary between runs without reflecting any meaningful difference in platform state. The methodology therefore defines a canonicalization procedure that maps each export to a normal form before comparison. Canonicalization removes timestamps and uptimes; removes protocol timers and age fields; removes kernel-assigned identifiers that are allocation-order-dependent (such as interface indices and route cache metadata); replaces capture-relative packet timing with sequence ordering; and sorts all unordered collections (routes, SIDs, segment lists within a table) into a deterministic order. What remains is, by construction, exactly the state the platform design asserts to be deterministic: which routes exist, which LocalSIDs exist with which attributes, and which header fields appear on the wire at each observation point.

Each canonical representation is serialised deterministically and hashed with SHA-256. Reproducibility is then assessed by comparing hashes across the ten iterations: identical hashes constitute proof of byte-identical canonical state, and any hash divergence triggers a structural diff of the corresponding canonical files to localise and classify the difference. Raw PCAP files are deliberately excluded from hashing, since they embed timestamps, capture metadata, and host-specific framing that would defeat comparison without indicating any platform-level irreproducibility; only their canonical field-level projections are compared.

### Data Collected

Each of the ten iterations contributes: the raw exports (routing tables, LocalSID tables, canary field extractions), the canonical form of each export, the SHA-256 digest of each canonical artefact, and a per-iteration deployment log recording software versions, image digests, and the git revision of the topology and scripts. Across iterations, a hash comparison matrix is produced for each artefact class.

### Acceptance Criteria

Phase 5 is accepted when, for every artefact class and every node, all ten deployments yield an identical canonical hash. Where a divergence occurs, the phase may be accepted only if the structural diff demonstrates that the divergent element was volatile state erroneously retained by the canonicalization procedure — in which case the procedure is corrected, documented, and the ten-iteration comparison repeated in full. Divergences in substantive state (differing route sets, differing SIDs, differing on-wire fields) are not admissible under any interpretation and fail the phase.

### Expected Outcome

The expected outcome is hash equality across all ten deployments for all artefact classes [placeholder — hash matrix, 10 iterations × K artefacts]. This outcome establishes deployment determinism as a measured property of the platform rather than an assumption, and defines precisely — through the canonicalization rules — which aspects of platform state are claimed to be reproducible.

### Recommended Supporting Material

- **Figure:** a schematic of the export → canonicalize → hash → compare pipeline; a 10×K hash-agreement matrix rendered as a grid.
- **Table:** the canonicalization rule set (element removed/normalised, rationale) — this table is essential for the defensibility of the method; a per-iteration summary (iteration, deployment duration, hash agreement).
- **Commands to cite:** the deployment cycle (`containerlab destroy` / `containerlab deploy`), the export and canonicalization script invocations, `sha256sum` over the canonical artefacts.
- **Evidence to archive:** all raw and canonical exports for the ten iterations, the hash matrix (`repro_hashes.csv`), the canonicalization script at its git revision, and the per-iteration deployment logs.

---

## X.7 Phase 6 — Validation Framework Verification

### Purpose

Phases 1 through 5 report positive results produced by an automated validation framework. Such results are epistemically incomplete on their own: a validation suite that cannot fail — because a check is vacuous, a parser silently matches nothing, or an error path is never exercised — would produce the same reassuring output over a broken platform. Phase 6 closes this gap by fault injection: known infrastructure faults are introduced deliberately, and the framework is required to detect them, attribute them to the correct node, and attribute them to the correct validation phase. The phase thus verifies the validation instrument itself, in the manner of a negative control in experimental science.

### Validation Methodology

A fault catalogue is defined in which each entry specifies the injected fault, the injection command, the node affected, and the expected detection signature — namely, which validation phase should fail, which specific checks should fail, and which should continue to pass. The catalogue covers each layer that the framework claims to validate. Representative faults include: removal of a locator from a router's IS-IS configuration (expected detection in Phase 2 locator advertisement and Phase 3 locator routes); administrative disabling of SRv6 processing via the `seg6_enabled` sysctl on one node (expected detection in Phase 3 sysctl compliance); deletion of a single provisioned LocalSID entry (expected detection in Phase 3 manifest comparison, localised to the affected node and SID); and suppression of a single IS-IS adjacency by administratively disabling one interface (expected detection in Phase 1 interface state and Phase 2 adjacency checks).

Each fault is injected in isolation into an otherwise validated deployment. The full validation suite is then executed, and its report is compared against the expected detection signature along four dimensions: whether the expected checks failed (sensitivity), whether unrelated checks continued to pass (specificity, subject to genuine cascade effects that the signature must declare in advance), whether the failing checks identified the affected node, and whether the failure was attributed to the expected phase. After each trial, the fault is reverted and a full re-validation confirms restoration of the reference state before the next injection, ensuring independence between trials.

Where a fault legitimately cascades — for example, a disabled interface necessarily disturbs both infrastructure and control-plane checks — the expected signature enumerates the full cascade, and the framework's output is required to match it. This prevents the assessment from conflating a correctly detected cascade with a loss of specificity.

### Data Collected

For each fault trial the following are recorded: the injection command and its timestamp; the complete validation report produced under the fault; the expected detection signature; a four-dimensional comparison record (detected / localised to node / attributed to phase / no spurious failures); and the post-reversion re-validation report confirming return to the reference state.

### Acceptance Criteria

Phase 6 is accepted when every fault in the catalogue is detected by the validation framework; when every detection identifies the affected node and the expected validation phase; when no trial produces failures outside its declared expected signature; and when the platform returns to a fully validated state after every reversion. An undetected fault is treated as a defect of the validation framework, requiring correction of the framework and repetition of the affected trial; the phase cannot be accepted while any catalogue entry remains undetected.

### Expected Outcome

The expected outcome is a complete detection record [placeholder — fault detection matrix, M faults × 4 assessment dimensions] demonstrating that the validation framework is sensitive to faults at every layer it claims to validate and precise in localising them. This outcome converts the positive results of Phases 1–5 from unfalsified reports into results produced by an instrument with demonstrated failure-detection capability.

### Recommended Supporting Material

- **Figure:** the fault-injection workflow (inject → validate → compare → revert → re-validate); the detection matrix as a grid (fault × dimension).
- **Table:** the fault catalogue (fault, injection command, affected node, expected failing phase/checks, detection result) — this is the central exhibit of the phase.
- **Commands to cite:** representative injections, e.g. removal of a locator stanza via `vtysh`, `sysctl -w net.ipv6.conf.all.seg6_enabled=0`, `ip -6 route del <SID> ...`, `ip link set <iface> down`.
- **Evidence to archive:** the fault catalogue (`fault_catalogue.yaml`), all validation reports under fault (`phase6_trial_<k>_report.json`), reversion confirmation reports, and the injection command log.

---

## X.8 Summary

The six validation phases together establish the properties on which the experimental chapters depend. Phase 1 confirmed the one-to-one correspondence between the declared and deployed topology; Phase 2 confirmed a fully converged IS-IS domain in which every SRv6 locator is advertised and reachable; Phase 3 confirmed that the data plane contains exactly the manually provisioned SRv6 state, thereby validating the platform's separation of control-plane advertisement from data-plane installation; Phase 4 confirmed that the observation toolchain exposes every packet field required for behavioural analysis; Phase 5 established, through canonicalized state hashing over ten deployments, that the platform state is reproducible; and Phase 6 demonstrated, through fault injection, that the validation framework producing these results is capable of detecting failures at every validated layer.

No conclusion about SRv6 behaviour has been drawn in this chapter, and none of the validation results constrains the outcomes of the experiments that follow. What the chapter establishes is narrower and foundational: the packet transformations reported in Chapter [ref] can be attributed to the SRv6 behaviours deliberately installed on identified nodes, observed through instrumentation of verified fidelity, on a platform whose state is deterministic across deployments. The experimental results presented in the following chapters rest on this basis.

[Placeholder — consolidated validation summary table: phase, checks executed, checks passed, evidence archive reference.]
