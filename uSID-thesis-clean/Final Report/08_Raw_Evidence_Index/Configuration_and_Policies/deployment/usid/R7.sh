#!/bin/bash

# ── Local End (uN) micro-SID ────────────────────────────────────────────────
# 0007 is R7's NODE uSID; the next uSID in the container picks the next hop.
# See the long note in R1.sh — End.X on a node uSID forces one nexthop and
# breaks any program that asks for a different one. Here it pinned R7→R8, which
# silently rerouted:
#   • Policy 1               : ...0007 0006... wants R7→R6, went to R8 first.
#   • Policy 5 / C5 return   : ...0007 0004... wants R7→R4, went to R8 first.
# All the R7→R8 policies still take R7:eth5↔R8:eth3, chosen by IS-IS.
# Experiment local SIDs are installed by src/srv6obs/control.py.

# Superseded — uA (End.X with next-csid) pinned to R8 (eth5):