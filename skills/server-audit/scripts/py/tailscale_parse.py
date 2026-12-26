import json, sys

raw = sys.stdin.read()
parts = raw.split("\n@@SA_TS_VERBOSE@@\n", 1)
jtxt = parts[0]
vtxt = parts[1] if len(parts) > 1 else ""
try:
    data = json.loads(jtxt)
except ValueError:
    sys.exit(1)

ver = str(data.get("Version") or "").strip().split()[0] if data.get("Version") else ""
state = str(data.get("BackendState") or "").strip()
peers = data.get("Peer") or {}
active_n = 0
pq_n = 0
cl_n = 0
saw_proto = False
if isinstance(peers, dict):
    for p in peers.values():
        if not isinstance(p, dict) or not p.get("Active"):
            continue
        active_n += 1
        proto = str(p.get("Protocol") or p.get("HandshakeProtocol") or "").lower()
        if proto:
            saw_proto = True
        if "pq" in proto or "hybrid" in proto or "mlkem" in proto:
            pq_n += 1
        else:
            cl_n += 1

if pq_n == 0 and not saw_proto and vtxt:
    v_active = 0
    v_pq = 0
    v_cl = 0
    for line in vtxt.splitlines():
        if "active;" in line:
            v_active += 1
            if "hybrid-pq" in line.lower():
                v_pq += 1
            else:
                v_cl += 1
    if v_active > 0:
        active_n, pq_n, cl_n = v_active, v_pq, v_cl

print(f"{ver}\t{state}\t{active_n}\t{pq_n}\t{cl_n}")
