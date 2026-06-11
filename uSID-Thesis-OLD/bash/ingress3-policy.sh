
# Add uSID local SID behavior
ip -6 route del fcbb:3000:13::/48 2>/dev/null || true
ip -6 route add fcbb:3000:13::/48 encap seg6local action End dev lo
