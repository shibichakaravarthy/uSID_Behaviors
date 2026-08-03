"""srv6observe — Phase 2 SRv6 behavior observation toolkit.

Seven small modules mirroring the methodology:
    deploy      install the behavior + confirm it is really installed
    traffic     OBSERVE   — capture the packet at DUT ingress and egress
    characterize CHARACTERIZE — describe the packet's evolution (blind)
    verify      VERIFY    — check the evolution against the RFC
    checks      the reusable verification helper (5 checks)
    report      evolution-first report + cross-behavior summary
    run_experiment  the orchestrator / entry point

Support (not analysis): lab.py (rig config + docker helpers),
_send.py (raw-socket transmit shim copied into the tester).
"""
