pass
Verified by script: header matches the 11 required columns, 14 flow rows, no empty required cells, 7,038 packets in flows vs 7,038 in the capture.
Extraction command: C:\Program Files\Wireshark\tshark.exe -r cases/case-0002-nfs-issues/input/nfs_bad_stalls.cap -T fields -E separator=, -E occurrence=f -e frame.time_epoch -e _ws.col.Protocol -e ip.src -e ip.dst -e ip.proto -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport -e frame.len -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4
