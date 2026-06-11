# R6-SRv6.sh — add uN entry
ip -6 route replace fcbb:3000:6::/48 \
  encap seg6local action End \
  flavors next-csid lblen 32 nflen 16 \
  dev eth3 metric 1