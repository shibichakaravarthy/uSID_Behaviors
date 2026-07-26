# Chapter X — Platform Validation

## X.1 Introduction and Scope of Validation

Before experimental observations of SRv6 network programming behaviour can carry evidentiary weight, the laboratory platform on which those observations are made must itself be shown to be trustworthy. This chapter establishes that trust. It does not describe the experimental environment, which was presented in Chapter [ref], and it does not analyse SRv6 behaviour, which is the subject of the experiments in Chapter [ref]. Its purpose is narrower and methodologically prior: to demonstrate that the implemented platform is correctly deployed, that its control and data planes reach the intended pre-experimental state, that its observation instrumentation captures the protocol fields on which later analysis depends, and that the entire arrangement can be reconstructed deterministically.

The distinction between platform validation and behaviour analysis is deliberate and is maintained throughout the chapter. A conclusion drawn later in the thesis — for example, concerning the transformation of the IPv6 Destination Address during uSID shift operations — is only as credible as the platform on which the packet was captured. If the topology were inconsistently deployed, if the IS-IS control plane converged on an unintended state, or if the capture tooling failed to decode the Segment Routing Header (SRH), behavioural observations would be confounded by infrastructure artefacts. Platform validation therefore serves the same role that instrument calibration serves in experimental physics: it separates properties of the measurement apparatus from properties of the phenomenon under study.

A further consideration specific to this platform motivates an additional validation obligation. As described in Chapter [ref], the FRRouting implementation used in this work was modified in `isis_zebra.c` to suppress automatic LocalSID installation, so that IS-IS continues to advertise SRv6 locators while SRv6 endpoint behaviours are installed exclusively through explicit iproute2 commands executed by provisioning scripts. This separation of concerns is the mechanism that gives the later experiments explicit control over behaviour provisioning; consequently, the separation itself must be validated. The validation process must confirm both that the control plane operates normally (Stage B) and that the data plane contains only the state that was deliberately installed (Stage C).

The validation is deliberately bounded. Forwarding performance, throughput, latency, scalability, and protocol optimisation are outside its scope, as is any judgement on the correctness of SRv6 behaviour execution. Where packets are transmitted during validation — notably in Stage D — they serve solely to exercise the observation infrastructure, not to characterise SRv6 semantics.

The validation is organised into six stages, ordered so that each stage presupposes only the outcomes of the stages before it:

- **Stage A** — Infrastructure validation: the containerised topology exists as declared.
- **Stage B** — Control-plane validation: IS-IS adjacencies form and locators are advertised.
- **Stage C** — Data-plane validation: routes and manually provisioned LocalSIDs are installed as intended.
- **Stage D** — Observation infrastructure validation: packet captures expose the protocol fields required by later analysis.
- **Stage E** — Reproducibility validation: repeated deployments converge to an identical canonical state.
- **Stage F** — Validation framework verification: the validation tooling itself detects injected faults.

Stages A to D have been executed; Stages E and F are specified but not yet run, and each is marked accordingly in its own section and in §X.9.

The stages are lettered rather than numbered to keep them distinct from the research phases of the thesis (Phase 1 — Environment Qualification, Phase 2 — Network Program Execution, Phase 3 — Execution Observation), and the lettering matches the identifiers emitted by the validation tooling, so that a reader can move from a claim in this chapter to the check that supports it:

| Stage | Section | Check identifiers | Evidence artefact |
|-------|---------|-------------------|-------------------|
| A | X.2 | `A.1-container`, `A.2-interface-state`, `A.3-ipv6-address`, `A.4-link-reachability` | `infrastructure_validation.json` |
| B | X.3 | `B.1-isis-adjacency`, `B.2-locator-flooding`, `B.3-locator-rib` | `control_plane_validation.json` |
| C | X.4 | `C.1-localsid`, `C.2-no-surplus-seg6local`, `C.3-sr-policy`, `C.4-locator-fib`, `C.5-sysctl` | `srv6_validation.json` |
| D | X.5 | `O.1`–`O.5` field-exposure checks | `observation_qualification.json`, `observation_field_audit.csv` |
| E | X.6 | — | not executed |
| F | X.7 | — | not executed |

**Relationship to Phase 1.** This chapter is the detailed account of the validation work that Phase 1 (Chapter Y) conducts as two of its three activities: Stages A–C constitute **Platform Validation**, and Stage D constitutes **Observation Qualification**. Chapter Y states the methodology and the verdict; this chapter states what each stage compares and why. Stages E and F are specified extensions to that methodology and are not yet executed.

This ordering reflects a layered dependency argument. Control-plane state is meaningless if the underlying links do not exist; data-plane verification presupposes a converged control plane; observation of packets presupposes a functioning data plane; reproducibility claims presuppose a definition of the state being reproduced; and, finally, the negative testing of Stage F establishes that the preceding positive results are not artefacts of a vacuous validation procedure. Each of the following sections presents, for one stage, its purpose, methodology, the data collected, the acceptance criteria, and the expected outcome.

---

## X.2 Stage A — Infrastructure Validation

### Purpose

Stage A establishes that the physical substrate of the laboratory — containers, virtual links, interfaces, and IPv6 addressing — exists exactly as declared in the Containerlab topology definition. Every subsequent validation stage interrogates state that lives on this substrate; an undetected discrepancy at this layer (a missing link, an interface that failed to come up, a mis-bound configuration file) would propagate upward and masquerade as a control-plane or data-plane anomaly. Validating the infrastructure first therefore localises faults to the layer at which they occur.

### Validation Methodology

The methodology compares the deployed state against the declarative topology specification, treating the YAML topology file as the single source of truth. The topology declares 23 container nodes — six leaf routers (`R1`, `R4`, `R5`, `R6`, `R8`, `R9`), three spine routers (`R2`, `R3`, `R7`), two provider-edge routers (`edge1`, `edge4`), one IDS node and one firewall forming the service-function chain, two customer-edge routers (`ce1`, `ce2`), six end hosts, and two Layer-2 bridge nodes (`sw1`, `sw2`) — interconnected by 34 point-to-point virtual links.

Validation proceeds in four steps. First, container deployment is verified by enumerating running containers and comparing the set of names, images, and states against the node list of the topology definition; the Containerlab inspection output provides this enumeration directly. Second, per-node interface existence and operational state are verified by listing network interfaces inside each container and confirming that every interface referenced by a link endpoint in the topology file is present and administratively and operationally up. Third, IPv6 addressing is verified by comparing the addresses configured on each interface — including loopback addresses that anchor SRv6 locators and the host-facing prefixes of the customer sites — against the addressing plan. Fourth, link-level topology consistency is verified by confirming bidirectional Layer-2 reachability across each declared link using link-local IPv6 neighbour discovery, which exercises the veth pair itself without depending on any routing state.

Because these checks are numerous and mechanical, they are executed by a Python validation script that parses the topology definition, derives the expected state, queries each container, and emits a per-check pass/fail record. Manual execution of the same commands is used only for fault diagnosis when a check fails.

### Data Collected

The following artefacts are collected on each validation run: the Containerlab inspection output in JSON form; per-node interface listings (`ip -6 addr show` and `ip link show`) for all 23 nodes; the neighbour-discovery results for all 34 links; and the structured pass/fail report produced by the validation script, including the expected and observed value for every failed check.

### Acceptance Criteria

Stage A is accepted when (i) all 23 containers are in the running state with the images declared in the topology file; (ii) every interface named in a link endpoint exists in the corresponding container and reports an `UP` operational state; (iii) every configured IPv6 address matches the addressing plan — the per-node loopback and interface addresses in `configs/uSID/*.conf` — exactly, with no unexpected additional global addresses; and (iv) link-local reachability is confirmed in both directions on all links except those terminating on a bridge member port, where neighbour discovery is not applicable and interface state under criterion (ii) is substituted. Apart from that declared exclusion there is no partial acceptance, because later stages assume the substrate in its entirety.

The exclusion under criterion (iv) is stated in advance rather than applied at run time. It covers the eight host-to-switch links terminating on `sw1` and `sw2`, whose member ports do not answer link-local neighbour discovery. Those links are therefore verified by interface state alone, and the substitution is recorded against each affected check in the stage report.

### Outcome

Stage A was accepted with 164 checks passed, 0 failed and 8 skipped: 23 container checks, 68 interface-state checks, 21 IPv6 address checks and 60 link-reachability checks, the 8 skips being exactly the bridge member ports declared above (`infrastructure_validation.json`). The result demonstrates one-to-one correspondence between the declared and deployed topologies, and licenses the interpretation, used throughout the remainder of the thesis, that the topology diagram presented in Chapter [ref] is an accurate depiction of the running system.

---

## X.3 Stage B — Control Plane Validation

### Purpose

Stage B establishes that the IS-IS control plane has converged to the intended state: adjacencies are established on every routed link, each SRv6-capable node advertises its configured locator, and the resulting link-state computation populates routing tables with routes toward all remote locators. This stage is required for two reasons. First, the experiments in later chapters rely on the control plane to deliver locator reachability, so any experiment-time forwarding observation implicitly depends on the correctness of this state. Second, in the modified FRRouting implementation used here, locator advertisement is the only SRv6 function the control plane is expected to perform; Stage B therefore verifies the "advertise" half of the platform's control/data separation, while Stage C verifies the "install" half.

### Validation Methodology

Adjacency validation enumerates, for each of the FRRouting routers participating in the IS-IS domain, the set of expected adjacencies derived from the routed links of the topology, and compares it with the adjacency table reported by the IS-IS daemon. Each adjacency must be in the `Up` state on the correct interface toward the correct system identifier. The expected adjacency set is derived mechanically from the topology definition rather than written by hand, so that the check cannot silently drift from the topology.

Locator advertisement validation inspects the IS-IS link-state database from the vantage point of at least two topologically distant routers. For every SRv6-capable node, the link-state database must contain that node's LSP carrying the SRv6 Locator TLV with the configured locator prefix, algorithm, and flags. Inspecting the database from multiple vantage points confirms not merely that locators are configured but that they are flooded throughout the domain.

Routing-table population validation confirms, on each router, the presence of an IS-IS-derived IPv6 route toward every remote locator prefix, with a next hop that lies on an interface consistent with the topology. This step deliberately verifies presence and provenance (protocol of origin) of routes, not optimality of paths; path selection under engineered conditions belongs to the experiments.

Because IS-IS convergence is time-dependent, the methodology defines a convergence window: validation queries are issued only after a fixed settling period following deployment, and a check that fails is retried at intervals within a bounded timeout before being recorded as a failure. This distinguishes genuine misconfiguration from incomplete convergence without contaminating the reproducibility analysis of Stage E, which operates only on post-convergence state.

### Data Collected

For each router the following outputs are collected through the FRRouting VTY shell: the IS-IS neighbour table (`show isis neighbor`), the link-state database in detailed form (`show isis database detail`), the SRv6-specific IS-IS state (`show isis segment-routing srv6`), and the IPv6 routing table restricted to IS-IS routes (`show ipv6 route isis`). The validation script additionally records, for every expected adjacency and every expected locator, a structured pass/fail entry with the observed value.

### Acceptance Criteria

Stage B is accepted when (i) every expected IS-IS adjacency is reported `Up` and no unexpected adjacencies exist; (ii) the link-state database on each sampled vantage point contains exactly one locator advertisement per SRv6-capable node, matching the configured locator prefix; and (iii) every router holds an IS-IS route toward every remote locator prefix via a topologically valid next hop. The criteria are exhaustive over nodes and locators; a single missing adjacency or absent locator fails the stage.

### Outcome

Stage B was accepted with 429 checks passed and none failed or skipped: 52 IS-IS adjacency checks, 195 locator-flooding checks and 182 locator-RIB checks across the 15 routing nodes (`control_plane_validation.json`). The IS-IS domain is therefore fully converged, establishing that locator reachability at experiment time is supplied by a validated control plane, and that any SRv6 forwarding subsequently observed cannot be attributed to residual, unintended control-plane state.

---

## X.4 Stage C — Data Plane Validation

### Purpose

Stage C establishes that the Linux kernel data plane on each node contains precisely the forwarding state that the platform design intends: IS-IS-derived IPv6 routes, locally installed locator routes, and — centrally — the manually provisioned SRv6 LocalSID entries. This stage verifies installation only. Whether an installed behaviour transforms packets in accordance with its specification is a question about SRv6 semantics and is answered by the experiments of Chapter [ref]; here, the object of verification is the state table, not the state's execution.

The stage carries particular weight on this platform because of the modified FRRouting build. With automatic LocalSID installation disabled in `isis_zebra.c`, the set of `seg6local` routes present in the kernel is expected to be exactly the set installed by the provisioning scripts — no more and no less. Stage C therefore validates the platform's central design property: that the data-plane SRv6 state is under exclusive, explicit experimental control.

### Validation Methodology

The methodology examines kernel state through iproute2 on every SRv6-capable node and compares it against an expected-state manifest derived from the provisioning scripts.

First, the separation property is verified by a two-point measurement. Immediately after IS-IS convergence but before execution of the provisioning scripts, the kernel routing tables of each node are inspected and are required to contain no `seg6local` entries; this confirms that the `isis_zebra.c` modification suppresses automatic installation in practice, not merely by code inspection. After the provisioning scripts have run, the inspection is repeated and the observed `seg6local` entries are compared with the manifest.

Second, LocalSID installation is verified entry by entry. For each provisioned behaviour, the validation confirms the SID value, the behaviour type as encoded by the kernel, the behaviour-specific attributes (such as the target interface and next hop of a decapsulation-and-forward entry), and the device against which the route is installed. The kernel encoding is checked as the kernel expresses it rather than by its uSID name: a uN endpoint appears as `action End flavors next-csid` with explicit locator-block and node-function lengths (`lblen 32 nflen 16`), and uDX6 as the terminal `End.DX6` behaviour, not as distinct `uN` or `uDX6` actions. The behaviour catalogue of Chapter [ref] uses the same convention (`BH001_End_NEXT_CSID`, `BH005_End_DX6_terminal_CSID`). The device check is included explicitly because kernel-level SRv6 processing is sensitive to the interface on which a SID route is anchored, and an entry installed against an unsuitable device can be present in the table yet inert.

Third, general IPv6 forwarding state is verified: the presence of kernel routes for all remote locators (the kernel-side counterpart of the Stage B FIB check, confirming that zebra has installed what IS-IS computed), the per-interface `seg6_enabled` sysctl values, and IPv6 forwarding flags on all router nodes.

All checks are executed by the validation script against machine-readable iproute2 output (`ip -6 route show -json` where available), avoiding fragile parsing of human-oriented text.

### Data Collected

The collected artefacts comprise: pre-provisioning and post-provisioning kernel routing table dumps for every SRv6-capable node; the filtered `seg6local` route listings; the sysctl state relevant to SRv6 (`net.ipv6.conf.*.seg6_enabled`, `net.ipv6.conf.all.forwarding`) per node; the expected-state manifest generated from the provisioning scripts; and the structured comparison report listing, for every manifest entry, the observed kernel entry or its absence.

### Acceptance Criteria

Stage C is accepted when (i) no `seg6local` entries exist on any node prior to manual provisioning; (ii) after provisioning, every manifest entry is present in the kernel with matching SID, behaviour, attributes, and device; (iii) no `seg6local` entries exist that are absent from the manifest; and (iv) every node holds kernel routes for all remote locator prefixes. Criterion (iii) — the absence of surplus state — is given equal standing with presence checks, since unintended residual SIDs would undermine the interpretability of later behavioural observations.

Sysctl compliance (`net.ipv6.conf.*.seg6_enabled`, `net.ipv6.conf.all.forwarding`) and SR-TE policy encapsulation routes are collected as supporting context but are **not** acceptance criteria of this stage, because the present `info_collector.py` does not gather them. Stating this explicitly is preferred to carrying a criterion the framework cannot evaluate; closing the gap is identified as further work in §X.9.

### Outcome

Stage C was accepted with 209 checks passed, 0 failed and 3 skipped (`srv6_validation.json`), confirming a clean two-stage state transition: an empty LocalSID table domain-wide before provisioning, and manifest-conformant `seg6local` entries afterwards. The stage comprised 13 LocalSID checks, 15 surplus-state checks and 182 locator-FIB checks. The three skips are recorded rather than absorbed: the `seg6_enabled`/forwarding sysctl check and the SR-TE policy check were not collected by the tooling, as noted above, and the optional uN install on `ids1` (`fcbb:3000:82::/48`) was found in neither `seg6local` nor nftables form. The `ids1` skip is a genuine limitation of coverage on the service-function node and is carried forward as such; it does not affect the transit and edge nodes on which the behavioural experiments are conducted.

Within that stated coverage, the outcome substantiates the claim that every SRv6 behaviour observed in later experiments was placed there deliberately, by an identifiable command, at an identifiable time.

---

## X.5 Stage D — Observation Infrastructure Validation

### Purpose

Stage D establishes that the platform's observation tooling — tcpdump for capture, tshark and Wireshark for dissection, and the Python scripts that extract fields programmatically — renders SRv6 packets with sufficient fidelity to support the behavioural analysis of later chapters. The later experiments argue from observed packet transformations: changes in the IPv6 Destination Address, the Segments Left field, and the presence or absence of the SRH across a node. Such arguments presuppose that the capture pipeline neither truncates, misparses, nor omits these fields. Stage D validates that presupposition, and only that presupposition: the SRv6 traffic used in this stage is a means of exercising the instruments, and no conclusion about SRv6 behaviour is drawn from it.

### Validation Methodology

A canary path is defined across a subset of the topology, running from an encapsulating ingress node through transit nodes to a decapsulating egress node, with an SRv6 policy provisioned by the same manual mechanism validated in Stage C. Simultaneous captures are taken at eight observation points — `edge1:eth1`, `edge1:eth2`, `edge4:eth1`, `edge4:eth2`, `R6:eth3`, `R6:eth4`, `R7:eth1` and `R7:eth4` — covering both interfaces of the ingress and egress nodes and of two transit routers, so that each node is observed on entry and on exit. ICMPv6 probe packets traverse the path while capture is in progress. Full packet snapshots are captured (unrestricted snap length) so that no header field can be lost to truncation.

The captured traffic is then subjected to a field-exposure audit at three levels of the toolchain. At the capture level, the audit confirms that packets appear at all three observation points and that capture timestamps are monotonic along the path within each capture host. At the dissection level, tshark display filters are used to extract, from each captured packet, the outer IPv6 header fields (source, destination, Next Header), the SRH fields (routing type 4, Segments Left, Last Entry, the full segment list), and the inner payload type; the audit requires each of these fields to be decoded and non-empty where the packet format implies their presence. At the programmatic level, the Python extraction scripts used by later experiments are run against the same captures, and their field output is compared with the tshark dissection to confirm agreement between the interactive and automated analysis paths.

The audit is specified to include a negative control: a capture of ordinary, non-SRv6 IPv6 traffic on the same interfaces, verifying that the extraction scripts do not report SRH fields where none exist. This guards against dissection defaults that could silently fabricate or misattribute fields. The control has not yet been executed; its absence from the current audit is recorded in the outcome below and in §X.9.

### Data Collected

The artefacts collected are: the PCAP files from all observation points; the tshark field-extraction output in tabular form (one row per packet, one column per audited field); the corresponding output of the Python extraction scripts; the negative-control capture and its extraction output; and the structured audit report recording, per observation point and per field, whether the field was exposed and decodable.

### Acceptance Criteria

Stage D is accepted when (i) probe packets are captured at every observation point on the canary path; (ii) for every captured SRv6 packet, the IPv6 header, SRH (including routing type, Segments Left, Last Entry, and the complete segment list), Destination Address, and Next Header chain are fully decoded by tshark; (iii) the Python extraction scripts report field values identical to the tshark dissection for all packets; and (iv) the negative control yields no spurious SRH fields. Packet transformations visible across observation points are required only to be *observable* — that is, the relevant fields must be present and decodable at each point so that transformations could be characterised; whether the transformations are correct is expressly not evaluated.

### Outcome

Criteria (i) to (iii) are met. The audit records 52 checks, all passing, across the eight observation points (`observation_qualification.json`): probe presence, absence of truncated frames, non-decreasing timestamps, SRH presence, SRH field decoding, segment-in-locator-block checks, post-decapsulation inspection, and toolchain agreement. The field-exposure matrix in `observation_field_audit.csv` contains 1201 rows over the same packets — 600 extracted by tshark and 600 by the Python path — with `O.4-tools-agree` passing at every observation point. Every field on which later behavioural arguments rest is therefore captured losslessly and decoded identically by both the interactive and the programmatic analysis paths.

Criterion (iv) is not yet met: no non-SRv6 control capture has been taken, so the guarantee that the extraction path does not fabricate SRH fields rests at present on code inspection rather than on measurement. Stage D is accordingly accepted for criteria (i)–(iii) and open on (iv).

Within that boundary, the outcome permits later chapters to treat capture evidence as a faithful record of on-wire packets, and to attribute observed differences between observation points to node behaviour rather than to instrumentation.

---

## X.6 Stage E — Reproducibility Validation

### Purpose

Stage E establishes that the platform reaches the same pre-experimental state on every deployment. Reproducibility is a foundational requirement of the thesis methodology: the experimental chapters present observations from multiple deployment sessions, and comparisons across those sessions are meaningful only if the underlying platform state is invariant. Reproducibility validation also underwrites the scientific verifiability of the work as a whole, since a third party rebuilding the laboratory from the published artefacts should arrive at a state that is not merely similar but demonstrably identical in every experimentally relevant respect.

### Validation Methodology

The platform is deployed from a clean state ten times. Each iteration comprises full teardown, redeployment from the topology definition, the convergence settling period defined in Stage B, execution of the provisioning scripts, and the transmission of the Stage D canary probes. After each iteration, three categories of state are exported: the IPv6 routing tables of all routers, the LocalSID tables of all SRv6-capable nodes, and the field-level packet observations from the canary path.

Raw exports of such state are not directly comparable across deployments, because they contain elements that legitimately vary between runs without reflecting any meaningful difference in platform state. The methodology therefore defines a canonicalization procedure that maps each export to a normal form before comparison. Canonicalization removes timestamps and uptimes; removes protocol timers and age fields; removes kernel-assigned identifiers that are allocation-order-dependent (such as interface indices and route cache metadata); replaces capture-relative packet timing with sequence ordering; and sorts all unordered collections (routes, SIDs, segment lists within a table) into a deterministic order. What remains is, by construction, exactly the state the platform design asserts to be deterministic: which routes exist, which LocalSIDs exist with which attributes, and which header fields appear on the wire at each observation point.

Each canonical representation is serialised deterministically and hashed with SHA-256. Reproducibility is then assessed by comparing hashes across the ten iterations: under the collision resistance of SHA-256, identical hashes are strong evidence of byte-identical canonical state, and any hash divergence triggers a structural diff of the corresponding canonical files to localise and classify the difference. Raw PCAP files are deliberately excluded from hashing, since they embed timestamps, capture metadata, and host-specific framing that would defeat comparison without indicating any platform-level irreproducibility; only their canonical field-level projections are compared.

### Data Collected

Each of the ten iterations contributes: the raw exports (routing tables, LocalSID tables, canary field extractions), the canonical form of each export, the SHA-256 digest of each canonical artefact, and a per-iteration deployment log recording software versions, image digests, and the git revision of the topology and scripts. Across iterations, a hash comparison matrix is produced for each artefact class.

### Acceptance Criteria

Stage E is accepted when, for every artefact class and every node, all ten deployments yield an identical canonical hash. Where a divergence occurs, the stage may be accepted only if the structural diff demonstrates that the divergent element was volatile state erroneously retained by the canonicalization procedure — in which case the procedure is corrected, documented, and the ten-iteration comparison repeated in full. Divergences in substantive state (differing route sets, differing SIDs, differing on-wire fields) are not admissible under any interpretation and fail the stage.

### Execution Status

**Stage E is specified but has not been executed.** No ten-iteration deployment cycle has been run, and no canonical exports, hash matrix, or per-iteration deployment logs exist in the evidence archive. Consequently this thesis makes **no measured claim of platform-level deployment determinism**. The canonicalization rules above define what such a claim would mean and are stated here so that the stage can be executed and assessed without redesign.

Two narrower reproducibility results are established elsewhere and should not be confused with this stage. Behaviour-level repeatability is measured for BH001 across five runs and BH002 across one (Chapter [ref]), and artefact integrity is established by SHA-256 evidence manifests per run. Both concern individual behaviour experiments, not the state of the platform across redeployments.

---

## X.7 Stage F — Validation Framework Verification

### Purpose

Stages A through E report positive results produced by an automated validation framework. Such results are epistemically incomplete on their own: a validation suite that cannot fail — because a check is vacuous, a parser silently matches nothing, or an error path is never exercised — would produce the same reassuring output over a broken platform. Stage F closes this gap by fault injection: known infrastructure faults are introduced deliberately, and the framework is required to detect them, attribute them to the correct node, and attribute them to the correct validation stage. The stage thus verifies the validation instrument itself, in the manner of a negative control in experimental science.

### Validation Methodology

A fault catalogue is defined in which each entry specifies the injected fault, the injection command, the node affected, and the expected detection signature — namely, which validation stage should fail, which specific checks should fail, and which should continue to pass. The catalogue covers each layer that the framework claims to validate. Representative faults include: removal of a locator from a router's IS-IS configuration (expected detection in Stage B locator advertisement and Stage C locator routes); administrative disabling of SRv6 processing via the `seg6_enabled` sysctl on one node (expected detection in Stage C sysctl compliance); deletion of a single provisioned LocalSID entry (expected detection in Stage C manifest comparison, localised to the affected node and SID); and suppression of a single IS-IS adjacency by administratively disabling one interface (expected detection in Stage A interface state and Stage B adjacency checks).

Each fault is injected in isolation into an otherwise validated deployment. The full validation suite is then executed, and its report is compared against the expected detection signature along four dimensions: whether the expected checks failed (sensitivity), whether unrelated checks continued to pass (specificity, subject to genuine cascade effects that the signature must declare in advance), whether the failing checks identified the affected node, and whether the failure was attributed to the expected stage. After each trial, the fault is reverted and a full re-validation confirms restoration of the reference state before the next injection, ensuring independence between trials.

Where a fault legitimately cascades — for example, a disabled interface necessarily disturbs both infrastructure and control-plane checks — the expected signature enumerates the full cascade, and the framework's output is required to match it. This prevents the assessment from conflating a correctly detected cascade with a loss of specificity.

### Data Collected

For each fault trial the following are recorded: the injection command and its timestamp; the complete validation report produced under the fault; the expected detection signature; a four-dimensional comparison record (detected / localised to node / attributed to stage / no spurious failures); and the post-reversion re-validation report confirming return to the reference state.

### Acceptance Criteria

Stage F is accepted when every fault in the catalogue is detected by the validation framework; when every detection identifies the affected node and the expected validation stage; when no trial produces failures outside its declared expected signature; and when the platform returns to a fully validated state after every reversion. An undetected fault is treated as a defect of the validation framework, requiring correction of the framework and repetition of the affected trial; the stage cannot be accepted while any catalogue entry remains undetected.

### Execution Status

**Stage F is specified but has not been executed.** No fault catalogue, trial report, or detection matrix exists in the evidence archive. The consequence must be stated plainly, because it bears on how the preceding stages should be read: the positive results of Stages A–D are, at present, **unfalsified reports rather than results produced by an instrument of demonstrated sensitivity**. Nothing yet rules out a vacuous check among the 801 that passed.

This is the most significant open item in the chapter, and the argument of the Purpose section above is precisely the reason it matters. The specification is retained in full so that the stage can be executed as designed.

---

## X.8 Summary

Four of the six validation stages have been executed; two are specified and remain open. Stage A confirmed the one-to-one correspondence between the declared and deployed topology. Stage B confirmed a fully converged IS-IS domain in which every SRv6 locator is advertised and reachable. Stage C confirmed that the data plane contains exactly the manually provisioned SRv6 state — within the coverage stated in §X.4 — thereby validating the platform's separation of control-plane advertisement from data-plane installation. Stage D confirmed that the observation toolchain exposes every packet field required for behavioural analysis and that its interactive and programmatic paths agree, with the negative control still outstanding. Stage E, which would establish platform-level deployment determinism by canonicalized state hashing, and Stage F, which would establish the sensitivity of the validation framework by fault injection, have not been executed.

| Stage | Object of validation | Checks executed | Passed | Skipped | Evidence |
|-------|---------------------|-----------------|--------|---------|----------|
| A | Infrastructure | 172 | 164 | 8 | `infrastructure_validation.json` |
| B | Control plane | 429 | 429 | 0 | `control_plane_validation.json` |
| C | Data plane | 212 | 209 | 3 | `srv6_validation.json` |
| D | Observation infrastructure | 52 | 52 | 0 | `observation_qualification.json`, `observation_field_audit.csv` |
| E | Reproducibility | — | — | — | not executed |
| F | Framework verification | — | — | — | not executed |

Overall verdict: `platform_validated: true` (`platform_validation.json`), covering Stages A–C. Together with Stage D this evidence is consolidated by Phase 1 into `qualification_verdict.json`, which states whether the environment is qualified (Chapter Y, §Y.8).

No conclusion about SRv6 behaviour has been drawn in this chapter, and none of the validation results constrains the outcomes of the experiments that follow. What the chapter establishes is narrower and foundational: the packet transformations reported in Chapter [ref] can be attributed to the SRv6 behaviours deliberately installed on identified nodes, and observed through instrumentation whose fidelity has been measured. The stronger claim — that the platform reaches an identical state on every deployment — is not established here and is not relied upon by the chapters that follow.

---

## X.9 Open Items

The following are recorded as open rather than resolved, so that the boundary of what has been validated is explicit:

| # | Open item | Consequence | Stage |
|---|-----------|-------------|-------|
| 1 | Fault injection not executed | Positive results are unfalsified rather than instrument-verified | F |
| 2 | Ten-deployment canonical hashing not executed | No measured claim of platform determinism | E |
| 3 | Negative control capture not taken | Fabricated-field guarantee rests on code inspection | D |
| 4 | `info_collector.py` does not collect sysctl or SR-TE policy state | Two intended checks cannot be evaluated | C |
| 5 | Optional uN install on `ids1` absent | Service-function node outside LocalSID coverage | C |

Items 3 and 4 are inexpensive; items 1 and 2 are the substantive remaining work.
