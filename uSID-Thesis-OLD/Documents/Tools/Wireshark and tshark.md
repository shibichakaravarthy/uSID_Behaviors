[[Tools for testing and Ideas]]


tshark commands

Capture the Packets
- tshark -i eth0

Save inside container
- tshark -i eth0 -w capture.pcap

Get the file OUT of the container
- docker cp <container_id>:/capture.pcap ./capture.pcap
example: docker cp 99cf7bcd9b98:/tmp/capture1.pcap ~/Downloads/ with correct path


Go inside the container:

- docker exec -it 99cf7bcd9b98 bash
get container Id from **docker ps** command

To find
- find / -name "*.pcap" 2>/dev/null 

To delete the file
- rm /root/capture1.pcap

Now we can use the that pcap file to analyse the packet and we can import on wireshark and use it with GUI.
