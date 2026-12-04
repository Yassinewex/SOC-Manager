"""Génère les fichiers de laboratoire (dates d'aujourd'hui) : lab.pcap, eve.json, windows_security.json.
Usage : python samples/generer_labo.py
Trafic 100 % fictif (plages de documentation RFC 5737) : aucun envoi réseau réel.
"""
import json
import os
import socket
import struct
from datetime import datetime, timedelta

ICI = os.path.dirname(os.path.abspath(__file__))
ATTAQUANT, SERVEUR_WEB, POSTE, C2 = "198.51.100.50", "192.168.56.11", "192.168.56.30", "203.0.113.45"


def _eth_ip(proto, src, dst, l4):
    total = 20 + len(l4)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + b"\x08\x00" + ip + l4


def tcp(src, dst, sport, dport, flags, data=b""):
    return _eth_ip(6, src, dst, struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 8192, 0, 0) + data)


def udp(src, dst, sport, dport, data):
    return _eth_ip(17, src, dst, struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data)


def dns(nom):
    q = b"".join(bytes([len(p)]) + p.encode() for p in nom.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)


def ecrire_pcap(chemin, paquets, debut):
    with open(chemin, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, p in enumerate(paquets):
            t = (debut + timedelta(milliseconds=40 * i) - datetime(1970, 1, 1)).total_seconds()
            f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(p), len(p)) + p)


def main():
    maintenant = datetime.utcnow().replace(microsecond=0)
    debut = maintenant - timedelta(minutes=15)
    pk = []
    for port in range(20, 60):                      # balayage SYN : 40 ports
        pk.append(tcp(ATTAQUANT, SERVEUR_WEB, 40000, port, 0x02))
    for i in range(6):                              # trafic web normal
        pk.append(tcp(POSTE, SERVEUR_WEB, 50000 + i, 80, 0x18, b"GET / HTTP/1.1\r\nHost: intranet.local\r\n\r\n"))
        pk.append(tcp(SERVEUR_WEB, POSTE, 80, 50000 + i, 0x18, b"HTTP/1.1 200 OK\r\n\r\nok"))
    for i in range(4):                              # DNS normal
        pk.append(udp(POSTE, "192.168.56.2", 53000 + i, 53, dns("www.univ-example.test")))
    pk.append(udp(POSTE, "192.168.56.2", 53100, 53, dns("a" * 40 + "." + "b" * 40 + ".exfil.malicious.example.test")))
    for i in range(5):                              # Telnet en clair
        pk.append(tcp(POSTE, SERVEUR_WEB, 51000, 23, 0x18, b"admin\r\nP@ssw0rd\r\n"))
    for i in range(8):                              # connexion vers un port d'attaque connu (C2)
        pk.append(tcp(POSTE, C2, 52000, 4444, 0x18, b"beacon-%d" % i))
    ecrire_pcap(os.path.join(ICI, "lab.pcap"), pk, debut)

    def alerte(delta, sig, sid, sev, src, dst, sport, dport):
        return json.dumps({"timestamp": (maintenant - timedelta(minutes=delta)).strftime("%Y-%m-%dT%H:%M:%S.000000+0000"),
                           "event_type": "alert", "src_ip": src, "src_port": sport, "dest_ip": dst, "dest_port": dport,
                           "proto": "TCP", "alert": {"signature": sig, "signature_id": sid, "severity": sev}})
    with open(os.path.join(ICI, "eve.json"), "w", encoding="utf-8") as f:
        f.write("\n".join([
            alerte(14, "ET SCAN Potential SSH/Port Scan", 2001219, 2, ATTAQUANT, SERVEUR_WEB, 40000, 22),
            alerte(13, "ET SCAN Nmap Scripting Engine User-Agent", 2009358, 2, ATTAQUANT, SERVEUR_WEB, 40000, 80),
            alerte(10, "ET POLICY Cleartext Telnet Login", 2002828, 3, POSTE, SERVEUR_WEB, 51000, 23),
            alerte(8, "ET MALWARE Possible C2 Beacon to Port 4444", 2024897, 1, POSTE, C2, 52000, 4444),
        ]) + "\n")

    def win(delta, eid, user, ip, logon=3):
        return {"EventID": eid, "TimeCreated": (maintenant - timedelta(minutes=delta)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "Computer": "pc-compta-03", "TargetUserName": user, "IpAddress": ip, "LogonType": logon}
    evts = [win(30 - i, 4625, "administrateur", "192.168.56.20") for i in range(9)]
    evts += [win(20, 4624, "administrateur", "192.168.56.20"), win(19, 4672, "administrateur", None),
             win(18, 4720, "support$tmp", None), win(12, 1102, "administrateur", None)]
    with open(os.path.join(ICI, "windows_security.json"), "w", encoding="utf-8") as f:
        json.dump(evts, f, indent=1)
    print("Générés : lab.pcap, eve.json, windows_security.json (dans", ICI, ")")


if __name__ == "__main__":
    main()
