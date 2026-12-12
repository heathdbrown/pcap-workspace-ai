#!/usr/bin/env python3
"""Build 02_flows/output/flows.csv (+ l2 companion) from a tshark field dump.

    tshark -r input/<cap> -T fields -E separator=/t -E quote=n -E occurrence=f \
      -e frame.time_epoch -e frame.len -e eth.src -e eth.dst -e eth.type \
      -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst -e ip.proto -e ipv6.nxt \
      -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport \
      -e _ws.col.Protocol -e frame.protocols -e vlan.id \
      -e arp.opcode -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4 > packets.tsv

    python -I flows_build.py packets.tsv

Reads the TSV, writes flows.csv and l2-frames.csv beside this script's output/
and a facts JSON to stdout. Every packet lands in exactly one of the two files.
"""
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

COLS = ["ts", "len", "eth_src", "eth_dst", "eth_type", "ip_src", "ip_dst",
        "ipv6_src", "ipv6_dst", "ip_proto", "ipv6_nxt", "tcp_sport", "tcp_dport",
        "udp_sport", "udp_dport", "l7", "protocols", "vlan", "arp_op",
        "arp_src_ip", "arp_dst_ip"]

PROTO_NAMES = {"1": "icmp", "2": "igmp", "4": "ipip", "6": "tcp", "17": "udp",
               "41": "ipv6", "47": "gre", "50": "esp", "51": "ah", "58": "icmpv6",
               "89": "ospf", "103": "pim", "112": "vrrp", "132": "sctp"}

CONTROL_L7 = {"lldp", "cdp", "stp", "isis", "ospf", "bgp", "ldp", "bfd", "hsrp",
              "vrrp", "glbp", "rstp", "mstp"}
SERVICE_L7 = {"dns", "mdns", "llmnr", "ntp", "dhcp", "ssdp", "whois", "lpd",
              "dhcpv6", "bootp"}
OVERLAY_L7 = {"isakmp", "capwap", "capwap-data", "vxlan", "esp", "gre", "ah"}
WEB_L7 = {"tls", "http", "quic", "ocsp", "http2"}


def stamp(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def is_public(ip):
    try:
        from ipaddress import ip_address
        a = ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_multicast
                or a.is_link_local or a.is_unspecified or a.is_reserved)


def classify(l7, proto, sport, dport, src, dst, packets):
    ports = {p for p in (sport, dport) if p.isdigit()}
    pi = {int(p) for p in ports}
    if l7 == "ftp" or (pi & {21} and l7 != "ftp-data"):
        return "suspicious", "cleartext FTP control: USER/PASS on the wire"
    if l7 == "ftp-data" or 20 in pi:
        return "suspicious", "cleartext FTP data channel"
    if l7 == "telnet" or 23 in pi:
        return "suspicious", "cleartext Telnet login"
    if proto in ("icmp", "icmpv6"):
        if packets >= 100:
            return "unknown", f"sustained {proto} echo ({packets} packets); confirm intent"
        return "expected", "reachability / neighbour discovery"
    if l7 in SERVICE_L7 or pi & {53, 123, 67, 68, 5353, 5355, 1900}:
        return "expected", "name, time or discovery service"
    if l7 in CONTROL_L7 or pi & {179, 3784, 3785, 646}:
        return "expected", "L2 / routing control plane"
    if l7 in WEB_L7:
        return "expected", "web or TLS traffic"
    if l7 in ("smb", "smb2", "nbss", "dcerpc") or pi & {445, 139}:
        return "expected", "SMB file sharing"
    if 631 in pi:
        return "expected", "printer (IPP)"
    if l7 in ("smtp", "imf"):
        return "expected", "mail test; cleartext envelope"
    if l7 == "snmp":
        return "expected", "SNMP polling"
    if l7 in OVERLAY_L7:
        return "expected", "tunnel / overlay lab"
    if l7 in ("ssh",):
        return "expected", "remote shell (encrypted)"
    if l7 in ("rarp", "arp"):
        return "expected", "address resolution"
    if l7 == "data":
        note = "unclassified payload"
        if is_public(src) and is_public(dst):
            note += "; public-to-public"
        return "unknown", note
    if l7 == "airplay" or pi & {7000, 7001, 7078, 7100}:
        return "expected", "AirPlay media session"
    return "unknown", "no signature match"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    src = Path(sys.argv[1])
    rows = []
    with src.open(encoding="utf-8", errors="replace", newline="") as fh:
        for line in fh:
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) < len(COLS):
                parts += [""] * (len(COLS) - len(parts))
            rows.append(dict(zip(COLS, parts)))

    flows = {}
    l2 = {}
    l7_mix = Counter()
    transports = Counter()
    dates = Counter()
    totals = {"packets": 0, "bytes": 0, "ip": 0, "ipv4": 0, "ipv6": 0,
              "arp": 0, "non_ip": 0}

    for r in rows:
        ts, length = float(r["ts"]), int(r["len"])
        day = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
        dates[day] += 1
        totals["packets"] += 1
        totals["bytes"] += length
        l7 = (r["l7"] or "unknown").lower()
        l7_mix[l7] += 1

        if r["ip_src"] or r["ipv6_src"]:
            src_ip = r["ip_src"] or r["ipv6_src"]
            dst_ip = r["ip_dst"] or r["ipv6_dst"]
            totals["ip"] += 1
            totals["ipv4" if r["ip_src"] else "ipv6"] += 1
            protos = r["protocols"]
            if "tcp" in protos.split(":"):
                proto, sport, dport = "tcp", r["tcp_sport"], r["tcp_dport"]
            elif "udp" in protos.split(":"):
                proto, sport, dport = "udp", r["udp_sport"], r["udp_dport"]
            elif "icmpv6" in protos.split(":"):
                proto, sport, dport = "icmpv6", "", ""
            elif "icmp" in protos.split(":"):
                proto, sport, dport = "icmp", "", ""
            else:
                num = r["ip_proto"] or r["ipv6_nxt"] or ""
                proto = PROTO_NAMES.get(num, f"ip-{num}" if num else "ip")
                sport = dport = ""
            transports[proto] += 1
            key = (src_ip, dst_ip, proto, sport or "-", dport or "-")
            f = flows.setdefault(key, {"packets": 0, "bytes": 0, "first": ts,
                                       "last": ts, "days": set(), "l7": Counter()})
            f["packets"] += 1
            f["bytes"] += length
            f["first"] = min(f["first"], ts)
            f["last"] = max(f["last"], ts)
            f["days"].add(day)
            f["l7"][l7] += 1
            continue

        if r["eth_type"] == "0x0806" or l7 in ("arp", "rarp"):
            totals["arp"] += 1
            key = (r["eth_src"], r["eth_dst"], "arp",
                   f'{r["arp_src_ip"]}->{r["arp_dst_ip"]}', f'op{r["arp_op"]}')
            target = l2
            kind = "who-has" if r["arp_op"] == "1" else "is-at"
            note = f'{kind} {r["arp_dst_ip"]} / {r["arp_src_ip"]}'
        else:
            totals["non_ip"] += 1
            ethtype = r["eth_type"] or ("llc" if ":llc" in r["protocols"] else "?")
            kind = (r["l7"] or (r["protocols"].split(":")[-1]) or "raw").lower()
            key = (r["eth_src"], r["eth_dst"], kind, ethtype, r["vlan"])
            note = f"link-layer only; {r['protocols']}"
        g = target.setdefault(key, {"packets": 0, "bytes": 0, "first": ts,
                                    "last": ts, "note": note})
        g["packets"] += 1
        g["bytes"] += length
        g["first"] = min(g["first"], ts)
        g["last"] = max(g["last"], ts)

    out_dir = Path(__file__).resolve().parent / "output"
    out_dir.mkdir(exist_ok=True)

    flow_rows = []
    for (s, d, proto, sp, dp), f in flows.items():
        l7 = f["l7"].most_common(1)[0][0]
        cls, note = classify(l7, proto, sp, dp, s, d, f["packets"])
        if len(f["days"]) > 1:
            note += f'; spans {len(f["days"])} days'
        flow_rows.append({
            "src_ip": s, "dst_ip": d, "proto": proto, "src_port": sp, "dst_port": dp,
            "packets": f["packets"], "bytes": f["bytes"],
            "first_seen": stamp(f["first"]), "last_seen": stamp(f["last"]),
            "class": cls, "note": note,
        })
    flow_rows.sort(key=lambda r: (-r["packets"], -r["bytes"]))

    cols = ["src_ip", "dst_ip", "proto", "src_port", "dst_port", "packets", "bytes",
            "first_seen", "last_seen", "class", "note"]
    with (out_dir / "flows.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        w.writerows(flow_rows)

    l2_rows = []
    for (sm, dm, kind, ethtype, vlan), g in l2.items():
        l2_rows.append({
            "src_mac": sm or "-", "dst_mac": dm or "-", "proto": kind,
            "ethertype": ethtype, "vlan": vlan or "-", "packets": g["packets"],
            "bytes": g["bytes"], "first_seen": stamp(g["first"]),
            "last_seen": stamp(g["last"]),
            "class": "expected" if kind in ("arp", "stp", "lldp", "cdp", "isis") else "unknown",
            "note": g["note"],
        })
    l2_rows.sort(key=lambda r: -r["packets"])
    with (out_dir / "l2-frames.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["src_mac", "dst_mac", "proto", "ethertype",
                                           "vlan", "packets", "bytes", "first_seen",
                                           "last_seen", "class", "note"],
                           lineterminator="\n")
        w.writeheader()
        w.writerows(l2_rows)

    top_talkers = Counter()
    for (s, d, proto, sp, dp), f in flows.items():
        top_talkers[s] += f["packets"]
        top_talkers[d] += f["packets"]
    top_src = Counter()
    top_dst = Counter()
    for (s, d, proto, sp, dp), f in flows.items():
        top_src[s] += f["packets"]
        top_dst[d] += f["packets"]

    facts = {
        "totals": totals,
        "distinct_flows": len(flow_rows),
        "distinct_l2_rows": len(l2_rows),
        "flow_packets": sum(r["packets"] for r in flow_rows),
        "l2_packets": sum(r["packets"] for r in l2_rows),
        "multi_day_flows": sum(1 for r in flow_rows if "spans" in r["note"]),
        "class_counts": dict(Counter(r["class"] for r in flow_rows)),
        "l2_class_counts": dict(Counter(r["class"] for r in l2_rows)),
        "transports": dict(transports.most_common()),
        "l7_mix": dict(l7_mix.most_common(30)),
        "distinct_days": len(dates),
        "top_src": top_src.most_common(10),
        "top_dst": top_dst.most_common(10),
    }
    json.dump(facts, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
