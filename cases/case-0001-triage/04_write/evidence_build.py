#!/usr/bin/env python3
"""Build 04_write/output/evidence.csv from the facts confirmed in 03_investigate.

    uv run --no-project python -I 04_write/evidence_build.py

Each row is one observable fact tied to a reopenable frame in the capture. Frames were
selected with tshark 4.6.10 and every one below was reopened and printed before this list was
written; timestamps are derived from frame.time_epoch here so they cannot drift from the packet.
"""
import csv
from datetime import datetime, timezone
from pathlib import Path

PCAP = "OLSNS_Ultimate_Pcap_v3.pcapng"

# (evidence_id, finding_id, epoch, src, dst, proto, sport, dport, packet_ref, observation, confidence)
ROWS = [
    ("EV-001", "F-001", 1241422456.122475, "-", "-", "RARP", "", "", "frame 1",
     "First frame in the capture: a 60-byte RARP packet on 2009-05-04.", "high"),
    ("EV-002", "F-001", 1355253962.658551, "10.0.0.1", "224.0.0.2", "LDP", "", "", "frame 5",
     "Earliest IP packet in the capture is an LDP hello on 2012-12-11, more than three years after frame 1.", "high"),
    ("EV-003", "F-001", 1488571031.492952, "192.168.10.1", "224.0.0.9", "RIPv2", "", "", "frame 2168",
     "2017-03-03 traffic uses 192.168.10.1 on VLAN 10, an address plan absent from the 2012 and 2022 packets.", "high"),
    ("EV-004", "F-001", 1669303511.489118, "194.247.5.23", "85.215.94.29", "ICMP", "", "", "frame 38144",
     "Last packet in the capture: an ICMP echo reply on 2022-11-24, 13.6 years after the first frame.", "high"),

    ("EV-005", "F-002", 1602605180.422000, "10.82.185.11", "5.35.226.136", "TCP", "51072", "21", "frame 25725",
     "FTP client sends PASS 98fDMjEHP6kV0D62WhK1 in cleartext.", "high"),
    ("EV-006", "F-002", 1602605181.440000, "5.35.226.136", "10.82.185.11", "TCP", "21", "51072", "frame 25727",
     "Server replies '230 User ftp1119456-nureintest logged in'.", "high"),
    ("EV-007", "F-002", 1602605188.134000, "10.82.185.11", "5.35.226.136", "TCP", "51078", "21", "frame 25808",
     "Client issues RETR for 'Lorem ipsum dolor sit amet.txt'.", "high"),
    ("EV-008", "F-002", 1602605188.160000, "5.35.226.136", "10.82.185.11", "TCP", "21", "51078", "frame 25812",
     "Server reports '150 Opening ASCII mode data connection' for the requested file.", "high"),
    ("EV-009", "F-002", 1602605951.449285, "2001:470:765b:0:1965:111f:4398:d558",
     "2a01:488:42:1000:50ed:8588:8a:c570", "TCP", "57613", "21", "frame 26162",
     "IPv6 FTP client sends the same PASS 98fDMjEHP6kV0D62WhK1.", "high"),
    ("EV-010", "F-002", 1602605952.354414, "2a01:488:42:1000:50ed:8588:8a:c570",
     "2001:470:765b:0:1965:111f:4398:d558", "TCP", "21", "57613", "frame 26164",
     "IPv6 server replies '230 User ftp1119456-nureintest logged in'.", "high"),
    ("EV-011", "F-002", 1602605961.620318, "2a01:488:42:1000:50ed:8588:8a:c570",
     "2001:470:765b:0:1965:111f:4398:d558", "TCP", "21", "57613", "frame 26252",
     "IPv6 server reports the retrieved file size as 56337 bytes (reply 213).", "high"),

    ("EV-012", "F-003", 1579701513.126053, "192.168.47.1", "172.16.23.2", "TCP", "23", "18716", "frame 23751",
     "Server presents 'User Access Verification' and a 'Username:' prompt.", "high"),
    ("EV-013", "F-003", 1579701520.114348, "172.16.23.2", "192.168.47.1", "TCP", "18716", "23", "frames 23760-23793",
     "Client types username 'telnetuser' and password L35jFNz0Z4Ao8X6x4Uic in cleartext, one character per packet.", "high"),
    ("EV-014", "F-003", 1579701529.533271, "192.168.47.1", "172.16.23.2", "TCP", "23", "18716", "frame 23829",
     "Server returns 'show ip route' output: gateway of last resort is not set, 10.0.0.0/8 variably subnetted.", "high"),
    ("EV-015", "F-003", 1579701536.864659, "192.168.47.1", "172.16.23.2", "TCP", "23", "18716", "frame 23877",
     "Server echoes 'R4#show ip ospf neighbor', confirming the command was entered at the prompt.", "high"),
    ("EV-016", "F-003", 1579701538.179084, "192.168.47.1", "172.16.23.2", "TCP", "23", "18716", "frame 23881",
     "Server returns the OSPF neighbour table with Neighbor ID, Pri, State, Dead Time, Address and Interface.", "high"),

    ("EV-017", "F-004", 1621410433.031161, "192.168.3.2", "192.168.3.85", "SNMP", "37745", "162", "frame 35364",
     "SNMP message carries the community string 'password1234'.", "high"),
    ("EV-018", "F-004", 1488571221.774628, "2003:51:6012:120::13", "2003:51:6012:121::2", "SNMP", "58684", "161",
     "frame 4073", "SNMP message over IPv6 carries the community string 'n5rAD1ig314IqfioYBWw'.", "high"),
    ("EV-019", "F-004", 1597831641.464547, "10.82.185.11", "192.168.11.10", "SNMP", "49671", "161", "frame 24313",
     "SNMP request carries the community string 'public'.", "high"),

    ("EV-020", "F-005", 1572433193.161590, "193.24.227.230", "9.9.9.9", "DNS", "", "53", "frame 14966",
     "DNS A query for '32aaaa-long.weberdns.de'.", "high"),
    ("EV-021", "F-005", 1572433208.386756, "193.24.227.230", "9.9.9.9", "DNS", "", "53", "frame 15127",
     "DNS A query for 'many-rrs.weberdns.de'.", "high"),
    ("EV-022", "F-005", 1572433222.853597, "193.24.227.230", "9.9.9.9", "DNS", "", "53", "frame 15159",
     "DNS query name is 253 characters: four labels of 62, 62, 62 and 52 alphabet-cycle characters ending in '.weberdns.de'.", "high"),

    ("EV-023", "F-006", 1602605179.011313, "10.82.185.11", "5.35.226.136", "TCP", "51072", "21", "frame 25717",
     "A single SYN from 10.82.185.11 to 5.35.226.136:21 opens one FTP control session.", "high"),
    ("EV-024", "F-006", 1355253974.763551, "10.200.200.202", "10.200.200.201", "TCP", "179", "23975", "frame 79",
     "Established BGP session between 10.200.200.202 and 10.200.200.201 on port 179.", "high"),

    ("EV-025", "F-007", 1606322606.082366, "192.168.42.11", "5.35.226.136", "ICMP", "", "", "frame 28942",
     "ICMP echo request (type 8) from 192.168.42.11 to 5.35.226.136.", "high"),
    ("EV-026", "F-007", 1606322606.087203, "5.35.226.136", "192.168.42.11", "ICMP", "", "", "frame 28943",
     "ICMP echo reply (type 0) from the same pair 5 ms later.", "high"),
    ("EV-027", "F-007", 1606322591.382324, "2001:470:7feb:0:29f2:2a20:e976:ba42",
     "2a01:488:42:1000:50ed:8588:8a:c570", "ICMPv6", "", "", "frame 28868",
     "ICMPv6 echo request (type 128) between the same two hosts.", "high"),
    ("EV-028", "F-007", 1606322591.400676, "2a01:488:42:1000:50ed:8588:8a:c570",
     "2001:470:7feb:0:29f2:2a20:e976:ba42", "ICMPv6", "", "", "frame 28869",
     "ICMPv6 echo reply (type 129) from the same pair.", "high"),

    ("EV-029", "F-008", 1573830009.387309, "84.146.135.221", "217.0.5.215", "RTP", "7078", "5690", "frame 15811",
     "RTP version 2, payload type 8 (PCMA), SSRC 0x6ccc5511.", "high"),
    ("EV-030", "F-008", 1573830009.535039, "217.0.5.215", "84.146.135.221", "RTP", "5690", "7078", "frame 15819",
     "Return RTP stream, payload type 8, different SSRC 0x76ec31b1.", "high"),
    ("EV-031", "F-008", 1509910579.404205, "192.168.7.26", "192.168.7.12", "RTP", "61863", "1303", "frame 8762",
     "UDP payload begins 80 60, an RTP v2 header with payload type 96 and SSRC 0.", "high"),

    ("EV-032", "F-009", 1621517453.696741, "194.247.5.1", "194.247.5.6", "TCP", "3292", "514", "frame 35719",
     "Payload is a syslog line with devname=\"fg2\" and devid=\"FWF61ETK18000066\".", "high"),
    ("EV-033", "F-009", 1621517361.701000, "2001:470:1f0b:16b0:6986:b8d4:3649:9cbe",
     "2001:470:1f0b:16b0:221:70ff:feb2:e6c", "TCP", "55600", "514", "frame 35682",
     "Payload is a syslog line from host 'pi05-random' (systemd).", "high"),
    ("EV-034", "F-009", 1621410433.031114, "192.168.3.2", "192.168.3.85", "IPv4", "", "", "frame 35363",
     "Initial IP fragment: offset 0, more-fragments set, 1480 payload bytes, no UDP header surfaced.", "high"),
    ("EV-035", "F-009", 1621410433.031161, "192.168.3.2", "192.168.3.85", "SNMP", "37745", "162", "frame 35364",
     "Continuation fragment (offset 185, last fragment) of the same datagram, dissected as SNMP.", "high"),
]

HEADER = ["evidence_id", "finding_id", "timestamp", "src_ip", "dst_ip", "proto", "src_port",
          "dst_port", "pcap", "packet_ref", "observation", "confidence"]


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    out = Path(__file__).resolve().parent / "output" / "evidence.csv"
    with out.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(HEADER)
        for eid, fid, epoch, src, dst, proto, sp, dp, ref, obs, conf in ROWS:
            w.writerow([eid, fid, iso(epoch), src, dst, proto, sp, dp, PCAP, ref, obs, conf])
    print(f"wrote {out} with {len(ROWS)} rows")


if __name__ == "__main__":
    main()
