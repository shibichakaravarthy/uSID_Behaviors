#!/bin/bash

# Install End (uN) behavior for R4's uSID locator block.
# FRR IS-IS SRv6 does NOT auto-install the kernel End route — must be done manually.
# eth1 = link toward ids1 (ingress side) — use it as the "incoming" dev for the SID.
# Experiment local SIDs are installed by src/srv6obs/control.py.


# ── Local End.X SID ────────────────────────────────────────────────────────
# fcbb:3000:4:: → decapsulate and forward to Site A server subnet via ce1
#ip -6 route del fcbb:3000:4::/48 2>/dev/null || true



