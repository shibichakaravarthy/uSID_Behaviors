# R7-SRv6.sh — add uN entry
ip -6 route replace fcbb:3000:7::/48 \
  encap seg6local action End \
  flavors next-csid lblen 32 nflen 16 \
  dev eth2 metric 1
