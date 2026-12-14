#!/usr/bin/env bash
# D-24 test 10: after all the rekeys, look for network names (hv-…) and secrets where they
# must not be: agent logs, desk log, desk audit + notifications, /ui/v1 answers, `hive
# status`, the process list (ps.list). Prints only counts and where; never the values.
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
W=$(mktemp -d); chmod 700 "$W"
for n in vps a1 b1 c1; do cp "$H/$n/agent.log" "$W/agent-$n.log" 2>/dev/null; done
cp "$H/desk/desk.log" "$W/desk.log"
for p in /summary /devices /activity /inbox /grants; do ui "$p" >"$W/ui$(echo "$p" | tr / _).json"; done
for id in $(hive a1 --json devices | jq -r '.[].device_id'); do ui "/devices/$id" >"$W/ui_device_$id.json"; done
for n in vps a1 b1 c1; do hive "$n" --json status >"$W/status-$n.json" 2>&1; done
for id in $(hive a1 --json devices | jq -r '.[] | select(.role=="S" or .role=="B") | .device_id'); do
  hive a1 --json ps "$id" --limit 200 >"$W/ps-$id.json" 2>&1
done
python3 -I - "$H" "$W" <<'PY'
import sqlite3, json, sys, os, re, glob
H, W = sys.argv[1:3]
secrets, names = set(), set()
db = sqlite3.connect(os.path.join(H, "desk/hive.db"))
row = db.execute("select doc from records where bucket='system' and id='main'").fetchone()
if row:
    n, s = json.loads(row[0]); names.add(n); secrets.add(s)
# every name/secret/card the agents hold now (assignments files) and the line secret
for f in glob.glob(os.path.join(H, "*/state/assignments.json")):
    try:
        for a in json.load(open(f)):
            names.add(a.get("network_name", ""))
            auth = a.get("auth", {})
            for v in (auth.get("Secret", {}) or {}).values() if isinstance(auth.get("Secret"), dict) else []:
                secrets.add(v)
            for k in ("network_secret", "credential"):
                if isinstance(auth, dict) and k in auth: secrets.add(auth[k])
    except Exception as e:
        print("could not read", os.path.basename(os.path.dirname(os.path.dirname(f))), e)
names.discard(""); secrets.discard("")
print(f"looking for {len(names)} network names, {len(secrets)} secrets/cards, and any 'hv-' + 10 chars")
dump = os.path.join(W, "db-audit-notifications.txt")
with open(dump, "w") as out:
    for (e,) in db.execute("select event from audit"): out.write(e + "\n")
    for (d,) in db.execute("select doc from notifications"): out.write(d + "\n")
# heartbeats as the desk stored them (the device records also hold the assignment, which
# carries the secret by design; only the heartbeat part is checked here)
with open(os.path.join(W, "db-heartbeats.txt"), "w") as out:
    for (d,) in db.execute("select doc from records where bucket='device'"):
        out.write(json.dumps(json.loads(d).get("hb")) + "\n")
pat = re.compile(r"hv-[A-Za-z0-9]{10}")
total = 0
for f in sorted(glob.glob(os.path.join(W, "*"))):
    t = open(f, errors="replace").read()
    hits = {"names": sum(t.count(n) for n in names), "secrets": sum(t.count(s) for s in secrets), "hv-pattern": len(pat.findall(t))}
    total += sum(hits.values())
    flag = "LEAK" if any(hits.values()) else "clean"
    print(f"{flag:5} {os.path.basename(f):40} {hits}")
print("TOTAL hits:", total)
PY
rm -rf "$W"
