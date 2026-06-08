FROM bmcdougall/frr-srv6-usid:1.4

USER root

RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        suricata \
        python3 \
        python3-pip \
        tcpdump \
        tshark

RUN python3 -m pip install scapy
