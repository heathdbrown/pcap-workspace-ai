#!/usr/bin/env python3
"""Capture facts for 01_triage: sizes/times, protocol mix, talkers.

    uv run --no-project --with scapy python -I 01_triage/triage_stats.py input/<file>.pcapng

Writes JSON to stdout. Read-only: it does not alter the capture.
"""
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

from scapy.all import ARP, ICMP, IP, IPv6, Raw, TCP, UDP, rdpcap

APP_PORTS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http", 88: "kerberos", 110: "pop3",
    123: "ntp", 135: "msrpc", 137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 389: "ldap", 443: "tls/quic", 445: "smb", 465: "smtps",
    514: "syslog", 587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp", 5060: "sip",
    5353: "mdns", 5355: "llmnr", 5432: "postgres", 5985: "winrm", 8080: "http-alt",
    8443: "https-alt", 9001: "tor-orport",
}


def is_external(ip):
    try:
        a = ip_address(ip)
    except ValueError:
        return None
    if a.version == 6 and (a.is_link_local or a.is_multicast):
        return False
    return not (a.is_private or a.is_loopback or a.is_multicast or a.is_link_local)


def app_proto(pkt):
    if IP in pkt or IPv6 in pkt:
        l4 = pkt.getlayer(TCP) or pkt.getlayer(UDP)
        if l4 is None:
            return "other-l4"
        sport, dport = int(l4.sport), int(l4.dport)
        payload = bytes(l4.payload) if Raw in pkt else b""
        if payload[:3] in (b"GET", b"PUT") or payload[:4] in (b"POST", b"HEAD", b"OPTI", b"DELE"):
            return "http"
        if payload[:2] == b"\x16\x03":
            return "tls"
        for p in (dport, sport):
            if p in APP_PORTS:
                name = APP_PORTS[p]
                if name == "tls/quic":
                    return "tls" if TCP in pkt else "quic"
                return name
        return "tcp" if TCP in pkt else "udp"
    return "other"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    path = Path(sys.argv[1])
    pkts = rdpcap(str(path))
    if not pkts:
        sys.exit("capture holds no packets")

    times = [float(p.time) for p in pkts]
    first, last = min(times), max(times)

    l3, l4, app = Counter(), Counter(), Counter()
    src, dst = Counter(), Counter()
    src_bytes, dst_bytes = Counter(), Counter()
    conv = Counter()
    ext_peers = Counter()
    hosts = set()

    for p in pkts:
        n = len(p)
        if ARP in p:
            l3["arp"] += 1
            src[p.psrc] += 1
            dst[p.pdst] += 1
            src_bytes[p.psrc] += n
            dst_bytes[p.pdst] += n
            hosts.update((p.psrc, p.pdst))
            app["arp"] += 1
            continue
        if IP in p:
            l3["ipv4"] += 1
            s, d = p[IP].src, p[IP].dst
        elif IPv6 in p:
            l3["ipv6"] += 1
            s, d = p[IPv6].src, p[IPv6].dst
        else:
            l3["other"] += 1
            app["other"] += 1
            continue

        hosts.update((s, d))
        src[s] += 1
        dst[d] += 1
        src_bytes[s] += n
        dst_bytes[d] += n
        conv[(s, d)] += 1
        for h in (s, d):
            if is_external(h):
                ext_peers[h] += 1

        if TCP in p:
            l4["tcp"] += 1
        elif UDP in p:
            l4["udp"] += 1
        elif ICMP in p:
            l4["icmp"] += 1
        elif IPv6 in p and p[IPv6].nh == 58:
            l4["icmpv6"] += 1
        else:
            l4["other"] += 1
        app[app_proto(p)] += 1

    def top(counter, k=10):
        return [{"key": a if not isinstance(a, tuple) else list(a), "packets": b}
                for a, b in counter.most_common(k)]

    def top_bytes(counter, k=10):
        return [{"key": a, "bytes": b} for a, b in counter.most_common(k)]

    out = {
        "file": path.name,
        "bytes": path.stat().st_size,
        "packets": len(pkts),
        "first_utc": datetime.fromtimestamp(first, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f"),
        "last_utc": datetime.fromtimestamp(last, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f"),
        "duration_s": round(last - first, 3),
        "unique_hosts": len(hosts),
        "private_hosts": sorted(h for h in hosts if is_external(h) is False),
        "external_peers": sorted(h for h in hosts if is_external(h)),
        "l3": dict(l3),
        "l4": dict(l4),
        "app": dict(app.most_common()),
        "top_src_packets": top(src),
        "top_dst_packets": top(dst),
        "top_src_bytes": top_bytes(src_bytes),
        "top_dst_bytes": top_bytes(dst_bytes),
        "top_conversations": top(conv, 15),
        "top_external_peers": [{"ip": a, "packets": b} for a, b in ext_peers.most_common(10)],
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
