#!/bin/bash

# ── Local End SID (classic, uncompressed) ───────────────────────────────────
#ip -6 route del fcbb:2000:7:: 2>/dev/null || true
#ip -6 route add fcbb:2000:7:: encap seg6local action End dev eth4

# ── Local End.X SID (classic, uncompressed) ─────────────────────────────────
# fcbb:2000:7:: → cross-connect toward R8 (eth5)
ip -6 route del fcbb:2000:7:: 2>/dev/null || true
ip -6 route add fcbb:2000:7:: encap seg6local action End.X nh6 fc00:1000:0809::2 dev eth5