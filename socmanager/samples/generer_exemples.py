"""Génère des fichiers de laboratoire datés d'aujourd'hui, à importer dans SOCManager.
Usage : python samples/generer_exemples.py   ->  auth.log, alerts.json, agents.json (dans samples/)"""
import json, os
from datetime import datetime, timedelta, timezone

ici = os.path.dirname(os.path.abspath(__file__))
now = datetime.now(timezone.utc).replace(microsecond=0)
iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S+00:00")

# --- auth.log : brute force SSH (scénario 1) puis connexion réussie + activité normale
L = []
t0 = now - timedelta(minutes=40)
for i in range(14):
    t = t0 + timedelta(seconds=20 * i)
    u = "root" if i % 3 else "admin"
    pre = "invalid user " if u == "admin" else ""
    L.append(f"{iso(t)} srv-linux-01 sshd[{2100+i}]: Failed password for {pre}{u} from 192.168.56.20 port {40000+i} ssh2")
L.append(f"{iso(t0 + timedelta(minutes=6))} srv-linux-01 sshd[2200]: Invalid user test from 192.168.56.20 port 40100")
L.append(f"{iso(t0 + timedelta(minutes=7))} srv-linux-01 sshd[2201]: Accepted password for root from 192.168.56.20 port 40101 ssh2")
L.append(f"{iso(now - timedelta(hours=6))} srv-linux-01 sshd[1800]: Accepted publickey for deploy from 192.168.56.5 port 51000 ssh2")
L.append(f"{iso(now - timedelta(hours=5))} srv-linux-01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/apt update")
L.append(f"{iso(now - timedelta(hours=5))} srv-linux-01 sshd[1801]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)")
open(os.path.join(ici, "auth.log"), "w").write("\n".join(L) + "\n")

# --- alerts.json Wazuh (un JSON par ligne)
def alerte(dt, rid, level, desc, agent, ip=None, user=None, mitre=None):
    j = {"timestamp": dt.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
         "rule": {"id": rid, "level": level, "description": desc},
         "agent": {"id": agent[0], "name": agent[1], "ip": agent[2]},
         "data": {}, "full_log": desc}
    if ip: j["data"]["srcip"] = ip
    if user: j["data"]["dstuser"] = user
    if mitre: j["rule"]["mitre"] = {"id": [mitre]}
    return json.dumps(j)
A1, A2 = ("001", "srv-linux-01", "192.168.56.10"), ("005", "srv-db-05", "192.168.56.15")
W = [alerte(now - timedelta(minutes=33), "5710", 5, "sshd: Attempt to login using a non-existent user", A1, "192.168.56.20", "admin", "T1110"),
     alerte(now - timedelta(minutes=30), "5763", 10, "sshd: brute force trying to get access to the system", A1, "192.168.56.20", "root", "T1110"),
     alerte(now - timedelta(minutes=25), "5503", 5, "PAM: User login failed", A1, "192.168.56.20", "root", "T1110"),
     alerte(now - timedelta(hours=3), "550", 7, "Integrity checksum changed: /etc/passwd", A2, None, "root", "T1098"),
     alerte(now - timedelta(hours=1), "87105", 13, "VirusTotal: fichier malveillant détecté", A2, None, None, "T1204"),
     "ligne invalide volontaire"]
open(os.path.join(ici, "alerts.json"), "w").write("\n".join(W) + "\n")

# --- agents Wazuh (format API GET /agents)
ag = lambda i, n, ip, os_, st, ka: {"id": i, "name": n, "ip": ip, "os": {"name": os_[0], "version": os_[1]},
                                    "status": st, "lastKeepAlive": ka}
agents = {"data": {"affected_items": [
    ag("001", "srv-linux-01", "192.168.56.10", ("Ubuntu", "22.04"), "active", iso(now - timedelta(minutes=1))),
    ag("005", "srv-db-05", "192.168.56.15", ("Debian", "12"), "active", iso(now - timedelta(minutes=2))),
    ag("006", "pc-dir-06", "192.168.56.40", ("Windows 11", "Pro"), "disconnected", iso(now - timedelta(days=2))),
    ag("007", "srv-backup-07", "192.168.56.50", ("Ubuntu", "20.04"), "never_connected", None)]}}
json.dump(agents, open(os.path.join(ici, "agents.json"), "w"), indent=2)
print("Fichiers générés dans", ici)
