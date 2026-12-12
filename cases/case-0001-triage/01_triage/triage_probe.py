#!/usr/bin/env python3
"""Content probe for 01_triage: time clusters, frame types, app detail.

    uv run --no-project --with scapy python -I 01_triage/triage_probe.py input/<file>

Prints JSON to stdout. Read-only.
"""
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import ARP, DNS, IP, IPv6, TCP, UDP, Raw, rdpcap


def utc(ts):
    return datetime.fromtimestamp(float(ts), timezone.utc)


def payload_of(p, layer):
    try:
        return bytes(p[layer].payload)
    except Exception:
        return b""


def http_fields(raw):
    try:
        head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    except Exception:
        return None
    lines = head.split("\r\n")
    if not lines:
        return None
    out = {"request": lines[0][:120]}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        k = k.strip().lower()
        if k in ("host", "user-agent"):
            out[k] = v.strip()[:160]
    return out


def sni_of(raw):
    # TLS ClientHello: record 0x16 0x03, handshake 0x01, then extensions; find SNI (0x0000)
    try:
        if len(raw) < 45 or raw[0] != 0x16 or raw[1] != 0x03:
            return None
        i = 43 + raw[43]  # session id length at 43
        if i + 2 > len(raw):
            return None
        i += 2 + int.from_bytes(raw[i:i + 2], "big")  # cipher suites
        i += 1 + raw[i]  # compression
        if i + 2 > len(raw):
            return None
        i += 2  # extensions length
        while i + 4 <= len(raw):
            etype = int.from_bytes(raw[i:i + 2], "big")
            elen = int.from_bytes(raw[i + 2:i + 4], "big")
            if etype == 0:
                d = raw[i + 4:i + 4 + elen]
                if len(d) > 5:
                    nlen = int.from_bytes(d[3:5], "big")
                    return d[5:5 + nlen].decode("latin-1", "replace")
                return None
            i += 4 + elen
    except Exception:
        return None
    return None


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    path = Path(sys.argv[1])
    pkts = rdpcap(str(path))

    by_date, by_hour = Counter(), Counter()
    frames, nonip, ports = Counter(), Counter(), Counter()
    http, ua, hosts, dns_q, snis = Counter(), Counter(), Counter(), Counter(), Counter()
    dhcp_host = Counter()
    app_peers = {}

    prev = None
    backsteps = 0

    for p in pkts:
        t = float(p.time)
        d = utc(t)
        by_date[d.strftime("%Y-%m-%d")] += 1
        by_hour[d.strftime("%Y-%m-%d %H")] += 1
        if prev is not None and t < prev:
            backsteps += 1
        prev = t

        if p.haslayer("Ether"):
            et = p["Ether"].type
            frames[hex(et)] += 1
        else:
            frames["no-ether"] += 1

        has_ip = p.haslayer(IP) or p.haslayer(IPv6)
        if not has_ip and not p.haslayer(ARP):
            nonip[(p.__class__.__name__, p.summary()[:60])] += 1
            continue

        if p.haslayer(TCP):
            l4 = p[TCP]
        elif p.haslayer(UDP):
            l4 = p[UDP]
        else:
            continue
        sp, dp = int(l4.sport), int(l4.dport)
        ports[min(sp, dp)] += 1

        raw = payload_of(p, "TCP") or payload_of(p, "UDP")

        if p.haslayer(DNS) and (p[DNS].qd is not None):
            try:
                q = p[DNS].qd.qname.decode("latin-1", "replace").rstrip(".")
                dns_q[q] += 1
            except Exception:
                pass

        if raw[:3] in (b"GET", b"PUT") or raw[:4] in (b"POST", b"HEAD", b"OPTI", b"DELE"):
            f = http_fields(raw)
            if f:
                http[f["request"]] += 1
                if "host" in f:
                    hosts[f["host"]] += 1
                if "user-agent" in f:
                    ua[f["user-agent"]] += 1

        s = sni_of(raw)
        if s:
            snis[s] += 1

        if p.haslayer(UDP) and sp in (67, 68) and dp in (67, 68):
            try:
                from scapy.all import BOOTP
                if p.haslayer(BOOTP):
                    b = p[BOOTP]
                    hn = b.hostname
                    if hn:
                        dhcp_host[hn.decode("latin-1", "replace") if isinstance(hn, bytes) else str(hn)] += 1
            except Exception:
                pass

        for name, pt in (("telnet", 23), ("ftp", 21), ("ssh", 22), ("smtp", 25)):
            if pt in (sp, dp) and raw:
                key = name
                bucket = app_peers.setdefault(key, {"packets": 0, "samples": []})
                bucket["packets"] += 1
                if len(bucket["samples"]) < 6:
                    txt = raw[:100].decode("latin-1", "replace").replace("\r", " ").replace("\n", " ")
                    bucket["samples"].append(txt)
                break

    def top(c, k=15):
        return [[a, b] for a, b in c.most_common(k)]

    out = {
        "dates": top(by_date, 40),
        "hours": top(by_hour, 30),
        "time_backsteps": backsteps,
        "ethertypes": top(frames, 10),
        "undissected": top(nonip, 12),
        "low_ports": top(ports, 25),
        "http_requests": top(http, 12),
        "http_hosts": top(hosts, 20),
        "user_agents": top(ua, 12),
        "dns_queries": top(dns_q, 25),
        "tls_sni": top(snis, 20),
        "dhcp_hostnames": top(dhcp_host, 15),
        "plaintext_apps": app_peers,
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
