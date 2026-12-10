#!/usr/bin/env python3
"""Minimal pcap analyser: TCP flow symmetry / duplicate seqs on tzsp0."""
import struct
import sys
from collections import defaultdict, Counter

path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/a.pcap"

with open(path, "rb") as fh:
    data = fh.read()

magic = data[:4]
if magic == b"\xd4\xc3\xb2\xa1":
    endian = "<"
elif magic == b"\xa1\xb2\xc3\xd4":
    endian = ">"
else:
    sys.exit(f"not a pcap: {magic!r}")

gh = struct.unpack(endian + "IHHiIII", data[0:24])
linktype = gh[6]
off = 24
pkts = []
while off + 16 <= len(data):
    ts_s, ts_us, incl, orig = struct.unpack(endian + "IIII", data[off:off + 16])
    off += 16
    frame = data[off:off + incl]
    off += incl
    pkts.append((ts_s + ts_us / 1e6, incl, orig, frame))

eth = Counter()
flows = defaultdict(lambda: {"dirs": Counter(), "seqs": Counter(), "pkts": 0, "bytes": 0})
tcp_total = 0
truncated = 0

for ts, incl, orig, fr in pkts:
    if len(fr) < 14:
        eth["short"] += 1
        continue
    et = struct.unpack(">H", fr[12:14])[0]
    eth[f"0x{et:04x}"] += 1
    if et != 0x0800:
        continue
    ip = fr[14:]
    if len(ip) < 20:
        continue
    ihl = (ip[0] & 0x0F) * 4
    proto = ip[9]
    if proto != 6:
        continue
    tcp = ip[ihl:]
    if len(tcp) < 20:
        continue
    sport, dport = struct.unpack(">HH", tcp[0:4])
    seq = struct.unpack(">I", tcp[4:8])[0]
    flags = tcp[13]
    a, b = ip[12:16], ip[16:20]
    key = tuple(sorted([(a, sport), (b, dport)]))
    f = flows[key]
    f["dirs"][("fwd" if (a, sport) == key[0] else "rev")] += 1
    f["seqs"][(a, seq)] += 1
    f["pkts"] += 1
    f["bytes"] += len(ip)
    tcp_total += 1
    if incl < orig:
        truncated += 1

print(f"packets={len(pkts)} tcp={tcp_total} truncated_frames={truncated}")
print("ethertypes:", ", ".join(f"{k}:{v}" for k, v in eth.most_common(6)))
one_dir = [k for k, f in flows.items() if len(f["dirs"]) == 1]
dups = {k: sum(c - 1 for c in f["seqs"].values() if c > 1) for k, f in flows.items()}
dup_total = sum(dups.values())
print(f"tcp_flows={len(flows)} one_direction={len(one_dir)} duplicate_(ip,seq)_packets={dup_total}")
for k in one_dir[:5]:
    f = flows[k]
    print("  one-way:", k, dict(f["dirs"]), "pkts", f["pkts"])
top = sorted(flows.items(), key=lambda kv: -kv[1]["pkts"])[:5]
for k, f in top:
    d = dict(f["dirs"])
    print(f"  flow {k[0][0]}:{k[0][1]} <-> {k[1][0]}:{k[1][1]} pkts={f['pkts']} dirs={d} dups={dups[k]}")
